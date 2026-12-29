package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type staticTokenAuth struct {
	principal authn.Principal
}

func (s staticTokenAuth) Authenticate(context.Context, string) (authn.Principal, error) {
	return s.principal, nil
}

type staticSessionStore struct {
	session authn.BrowserSession
}

func (s staticSessionStore) CreateBrowserSession(context.Context, []byte, authn.BrowserSession) error {
	return nil
}
func (s staticSessionStore) GetBrowserSession(context.Context, []byte) (authn.BrowserSession, error) {
	return s.session, nil
}
func (s staticSessionStore) RevokeBrowserSession(context.Context, []byte) error { return nil }

func TestLocalAccessDisabledRejectsLocalAdminPrincipal(t *testing.T) {
	h := HandlerWithOptions(HandlerOptions{
		Authenticator: staticTokenAuth{
			principal: authn.Principal{
				Issuer:  authn.LocalAdminIssuer,
				Subject: authn.LocalAdminSubject,
				Type:    "user",
			},
		},
		// LocalAccess is nil (LATTICEVE_LOCAL_ADMIN=false)
	})
	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.Header.Set("Authorization", "Bearer lve_ak_fake_local_admin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when local access is disabled, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestEmptyCSRFTokenIsRejected(t *testing.T) {
	sessions := staticSessionStore{
		session: authn.BrowserSession{
			Issuer:        "https://idp.example.com",
			Subject:       "alice",
			PrincipalType: "user",
			CSRFToken:     "",
		},
	}
	h := HandlerWithOptions(HandlerOptions{
		Sessions: sessions,
	})
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for empty CSRF token, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestConsoleWebSocketRejectsNilAuthorizer(t *testing.T) {
	hub := NewConsoleHub()
	defer hub.Close()
	handler := consoleWebSocket(nil, nil, hub)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/00000000-0000-4000-8000-000000000001/vms/00000000-0000-4000-8000-000000000002/console/ws?token=abc", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when authorizer is nil, got %d %s", rec.Code, rec.Body.String())
	}
}

type k3sNotFoundCallbackStore struct {
	catalog.K3sClusters
}

func (k3sNotFoundCallbackStore) RecordK3sKubeconfig(context.Context, string, string, string) error {
	return catalog.ErrNotFound
}

func TestK3sKubeconfigCallbackHidesNotFoundAsUnauthorized(t *testing.T) {
	h := HandlerWithOptions(HandlerOptions{
		K3sClusters: k3sNotFoundCallbackStore{},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/internal/k3s/00000000-0000-4000-8000-000000000001/kubeconfig", strings.NewReader("apiVersion: v1\n"))
	req.Header.Set("X-Cluster-Token", "bogus-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 (no cluster UUID enumeration), got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSecurityHeadersPresentOnAPIResponses(t *testing.T) {
	h := HandlerWithOptions(HandlerOptions{})
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: %q", rec.Header().Get("X-Content-Type-Options"))
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: %q", rec.Header().Get("X-Frame-Options"))
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: %q", rec.Header().Get("Referrer-Policy"))
	}
}

func TestValidNameRejectsControlCharacters(t *testing.T) {
	if _, ok := validName("good-vm-01"); !ok {
		t.Fatal("expected good-vm-01 to be valid")
	}
	for _, bad := range []string{"vm\nname", "vm\rname", "vm\x00name", "vm\tname", "vm\x7fname"} {
		if _, ok := validName(bad); ok {
			t.Fatalf("expected control-char name %q to be rejected", bad)
		}
	}
}
