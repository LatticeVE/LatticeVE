package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeOIDCStore struct {
	items map[string]catalog.OIDCProvider
}

func (f *fakeOIDCStore) ListOIDCProviders(_ context.Context) ([]catalog.OIDCProvider, error) {
	out := make([]catalog.OIDCProvider, 0, len(f.items))
	for _, p := range f.items {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeOIDCStore) CreateOIDCProvider(_ context.Context, spec catalog.OIDCProviderSpec) (catalog.OIDCProvider, error) {
	if spec.Name == "" || spec.Issuer == "" || spec.ClientSecret == "" {
		return catalog.OIDCProvider{}, catalog.ErrInvalidSpecification
	}
	id := "00000000-0000-4000-8000-000000000901"
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	p := catalog.OIDCProvider{
		ID: id, Name: spec.Name, DisplayName: spec.DisplayName, Preset: spec.Preset,
		Issuer: spec.Issuer, ClientID: spec.ClientID, HasClientSecret: true,
		RedirectURL: spec.RedirectURL, Scopes: spec.Scopes, Enabled: enabled,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	f.items[id] = p
	return p, nil
}

func (f *fakeOIDCStore) UpdateOIDCProvider(_ context.Context, id string, spec catalog.OIDCProviderSpec) (catalog.OIDCProvider, error) {
	p, ok := f.items[id]
	if !ok {
		return catalog.OIDCProvider{}, catalog.ErrNotFound
	}
	if spec.Enabled != nil {
		p.Enabled = *spec.Enabled
	}
	f.items[id] = p
	return p, nil
}

func (f *fakeOIDCStore) DeleteOIDCProvider(_ context.Context, id string) error {
	if _, ok := f.items[id]; !ok {
		return catalog.ErrNotFound
	}
	delete(f.items, id)
	return nil
}

func TestOIDCProviderRoutes(t *testing.T) {
	auth := allowAllProjectsAuth{}
	store := &fakeOIDCStore{items: map[string]catalog.OIDCProvider{}}
	reloaded := 0
	h := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		OIDCProviders:     store,
		OnOIDCChange: func(context.Context) error {
			reloaded++
			return nil
		},
	})

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer tok")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := req(http.MethodPost, "/api/v1/cluster/oidc-providers", map[string]any{
		"name":          "keycloak",
		"preset":        "keycloak",
		"issuer":        "https://idp.example.com/realms/main",
		"client_id":     "latticeve",
		"client_secret": "top-secret",
		"redirect_url":  "https://ctrl.example.com/auth/callback",
	}); w.Code != http.StatusCreated || bytes.Contains(w.Body.Bytes(), []byte("top-secret")) || !bytes.Contains(w.Body.Bytes(), []byte(`"has_client_secret":true`)) {
		t.Fatalf("POST /oidc-providers = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/cluster/oidc-providers", nil); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"keycloak"`)) {
		t.Fatalf("GET /oidc-providers = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPatch, "/api/v1/cluster/oidc-providers/00000000-0000-4000-8000-000000000901", map[string]any{"enabled": false}); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"enabled":false`)) {
		t.Fatalf("PATCH /oidc-providers = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/cluster/oidc-providers/test", map[string]any{"issuer": "http://insecure.example.com"}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST /oidc-providers/test invalid = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/cluster/oidc-providers/00000000-0000-4000-8000-000000000901", nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE /oidc-providers = %d %s", w.Code, w.Body.String())
	}
	if reloaded != 3 {
		t.Fatalf("expected 3 reloads, got %d", reloaded)
	}
}

type oidcRoundTripFunc func(*http.Request) (*http.Response, error)

func (f oidcRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOIDCDiscoveryHandler(t *testing.T) {
	client := &http.Client{Transport: oidcRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case "https://auth.example.com/t/123/.well-known/openid-configuration":
			body, _ := json.Marshal(map[string]string{
				"issuer":                 "https://auth.example.com/t/123",
				"authorization_endpoint": "https://auth.example.com/t/123/oauth2/authorize",
				"token_endpoint":         "https://auth.example.com/t/123/oauth2/token",
				"jwks_uri":               "https://auth.example.com/t/123/.well-known/jwks.json",
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
				Request:    r,
			}, nil
		case "https://gated.example.com/.well-known/openid-configuration":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://access.example.com/login?kid=secret"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader("not found")),
				Request:    r,
			}, nil
		}
	})}

	handler := testOIDCDiscovery(client)
	call := func(issuer string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"issuer": issuer})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/cluster/oidc-providers/test", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	if w := call("https://auth.example.com/t/123/.well-known/openid-configuration"); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"issuer":"https://auth.example.com/t/123"`)) {
		t.Fatalf("valid pasted discovery URL = %d %s", w.Code, w.Body.String())
	}

	if w := call("https://gated.example.com"); w.Code != http.StatusServiceUnavailable || !bytes.Contains(w.Body.Bytes(), []byte("HTTP 302 redirect to https://access.example.com/login")) || bytes.Contains(w.Body.Bytes(), []byte("kid=secret")) {
		t.Fatalf("redirect discovery = %d %s", w.Code, w.Body.String())
	}

	if w := call("https://missing.example.com"); w.Code != http.StatusServiceUnavailable || !bytes.Contains(w.Body.Bytes(), []byte("HTTP 404")) {
		t.Fatalf("404 discovery = %d %s", w.Code, w.Body.String())
	}
}
