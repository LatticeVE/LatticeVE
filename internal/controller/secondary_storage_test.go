package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/templates"
)

type secondaryStorageAuthz struct{ allowed bool }

func (a secondaryStorageAuthz) SystemAccess(context.Context, string, string, authz.Permission) (bool, error) {
	return a.allowed, nil
}

func TestGetSecondaryStorageStatusAndRBAC(t *testing.T) {
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "reader", Type: "user"}}

	// 1. Non-system user receives 403 Forbidden.
	denied := HandlerWithOptions(HandlerOptions{
		Authenticator: auth,
		Authorizer:    secondaryStorageAuthz{allowed: false},
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secondary-storage", nil)
	req.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	denied.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-system status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}

	// 2. Unconfigured store reports state=unconfigured.
	unconfigured := HandlerWithOptions(HandlerOptions{
		Authenticator: auth,
		Authorizer:    secondaryStorageAuthz{allowed: true},
	})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/secondary-storage", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	unconfigured.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("unconfigured status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		SecondaryStorage templates.StorageStats `json:"secondary_storage"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode unconfigured: %v", err)
	}
	if resp.SecondaryStorage.Configured || resp.SecondaryStorage.State != "unconfigured" {
		t.Fatalf("unexpected unconfigured payload: %+v", resp.SecondaryStorage)
	}

	// 3. Configured store reports live capacity and artifact counts.
	dir := t.TempDir()
	store, err := templates.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, _, _, err := store.ImportRaw(context.Background(), "11111111-1111-4111-8111-111111111111", bytes.NewReader(make([]byte, 2048)), 4096); err != nil {
		t.Fatal(err)
	}

	configured := HandlerWithOptions(HandlerOptions{
		Authenticator: auth,
		Authorizer:    secondaryStorageAuthz{allowed: true},
		TemplateStore: store,
	})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/secondary-storage", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	configured.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("configured status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	resp = struct {
		SecondaryStorage templates.StorageStats `json:"secondary_storage"`
	}{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode configured: %v", err)
	}
	if !resp.SecondaryStorage.Configured || resp.SecondaryStorage.State != "ready" || resp.SecondaryStorage.Path != dir {
		t.Fatalf("unexpected configured payload: %+v", resp.SecondaryStorage)
	}
	if resp.SecondaryStorage.TemplatesCount != 1 || resp.SecondaryStorage.TemplatesBytes != 2048 || resp.SecondaryStorage.TotalBytes <= 0 {
		t.Fatalf("unexpected configured metrics: %+v", resp.SecondaryStorage)
	}
}
