package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeBackupTargetStore struct {
	items   map[string]catalog.BackupTarget
	secrets map[string]string
	err     error
}

func newFakeBackupTargetStore() *fakeBackupTargetStore {
	return &fakeBackupTargetStore{
		items:   map[string]catalog.BackupTarget{},
		secrets: map[string]string{},
	}
}

func (f *fakeBackupTargetStore) ListBackupTargets(context.Context) ([]catalog.BackupTarget, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make([]catalog.BackupTarget, 0, len(f.items))
	for _, v := range f.items {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeBackupTargetStore) GetBackupTarget(_ context.Context, id string) (catalog.BackupTarget, error) {
	if f.err != nil {
		return catalog.BackupTarget{}, f.err
	}
	v, ok := f.items[id]
	if !ok {
		return catalog.BackupTarget{}, catalog.ErrNotFound
	}
	return v, nil
}

func (f *fakeBackupTargetStore) GetBackupTargetCredentials(_ context.Context, id string) (catalog.BackupTargetCredentials, error) {
	if f.err != nil {
		return catalog.BackupTargetCredentials{}, f.err
	}
	v, ok := f.items[id]
	if !ok {
		return catalog.BackupTargetCredentials{}, catalog.ErrNotFound
	}
	return catalog.BackupTargetCredentials{Target: v, S3SecretAccessKey: f.secrets[id]}, nil
}

func (f *fakeBackupTargetStore) CreateBackupTarget(_ context.Context, spec catalog.BackupTargetSpec) (catalog.BackupTarget, error) {
	if f.err != nil {
		return catalog.BackupTarget{}, f.err
	}
	id := "11111111-1111-4111-8111-111111111111"
	for _, existing := range f.items {
		if existing.Name == spec.Name {
			return catalog.BackupTarget{}, catalog.ErrConflict
		}
	}
	now := time.Now().UTC()
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	t := catalog.BackupTarget{
		ID:            id,
		Name:          spec.Name,
		Kind:          spec.Kind,
		Enabled:       enabled,
		IsDefault:     spec.IsDefault,
		S3Endpoint:    spec.S3Endpoint,
		S3Bucket:      spec.S3Bucket,
		S3AccessKeyID: spec.S3AccessKeyID,
		HasSecretKey:  spec.S3SecretAccessKey != "",
		NFSServer:     spec.NFSServer,
		NFSExportPath: spec.NFSExportPath,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	f.items[id] = t
	f.secrets[id] = spec.S3SecretAccessKey
	return t, nil
}

func (f *fakeBackupTargetStore) UpdateBackupTarget(_ context.Context, id string, spec catalog.BackupTargetUpdateSpec) (catalog.BackupTarget, error) {
	if f.err != nil {
		return catalog.BackupTarget{}, f.err
	}
	t, ok := f.items[id]
	if !ok {
		return catalog.BackupTarget{}, catalog.ErrNotFound
	}
	if spec.Name != nil {
		t.Name = *spec.Name
	}
	if spec.Enabled != nil {
		t.Enabled = *spec.Enabled
	}
	if spec.S3SecretAccessKey != nil && *spec.S3SecretAccessKey != "" {
		f.secrets[id] = *spec.S3SecretAccessKey
		t.HasSecretKey = true
	}
	f.items[id] = t
	return t, nil
}

func (f *fakeBackupTargetStore) DeleteBackupTarget(_ context.Context, id string) error {
	if f.err != nil {
		return f.err
	}
	if _, ok := f.items[id]; !ok {
		return catalog.ErrNotFound
	}
	delete(f.items, id)
	delete(f.secrets, id)
	return nil
}

func (f *fakeBackupTargetStore) RecordBackupTargetTest(_ context.Context, id string, ok bool, message string) (catalog.BackupTarget, error) {
	t, exists := f.items[id]
	if !exists {
		return catalog.BackupTarget{}, catalog.ErrNotFound
	}
	now := time.Now().UTC()
	t.LastTestedAt = &now
	t.LastTestOK = &ok
	t.LastTestMessage = message
	f.items[id] = t
	return t, nil
}

type roleSystemAuthz struct {
	allowAdmin bool
}

func (r roleSystemAuthz) SystemAccess(_ context.Context, _, _ string, perm authz.Permission) (bool, error) {
	if perm == authz.Admin && !r.allowAdmin {
		return false, nil
	}
	return true, nil
}

type staticBackupAuth struct {
	principal authn.Principal
}

func (s staticBackupAuth) Authenticate(context.Context, string) (authn.Principal, error) {
	return s.principal, nil
}

func TestBackupTargetRoutesAndRBAC(t *testing.T) {
	store := newFakeBackupTargetStore()
	adminH := HandlerWithOptions(HandlerOptions{
		Authenticator: staticBackupAuth{principal: authn.Principal{Issuer: "iss", Subject: "admin"}},
		Authorizer:    roleSystemAuthz{allowAdmin: true},
		BackupTargets: store,
		BackupTargetTester: func(_ context.Context, creds catalog.BackupTargetCredentials) (bool, string, int64) {
			if creds.S3SecretAccessKey != "s3-secret" {
				return false, "missing secret", 1
			}
			return true, "Connected to s3://backups", 12
		},
	})
	viewerH := HandlerWithOptions(HandlerOptions{
		Authenticator: staticBackupAuth{principal: authn.Principal{Issuer: "iss", Subject: "viewer"}},
		Authorizer:    roleSystemAuthz{allowAdmin: false},
		BackupTargets: store,
	})

	req := func(h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer test")
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Viewer cannot create.
	if w := req(viewerH, http.MethodPost, "/api/v1/backup-targets", map[string]any{"name": "b1", "kind": "s3"}); w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST status = %d, want 403", w.Code)
	}

	// Admin creates S3 target.
	w := req(adminH, http.MethodPost, "/api/v1/backup-targets", map[string]any{
		"name":                 "minio-main",
		"kind":                 "s3",
		"is_default":           true,
		"s3_endpoint":          "https://minio.lab.internal:9000",
		"s3_bucket":            "backups",
		"s3_access_key_id":     "minio",
		"s3_secret_access_key": "s3-secret",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("POST status = %d body=%s", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("s3-secret")) {
		t.Fatalf("response leaked secret: %s", w.Body.String())
	}

	// Viewer can list & get.
	if w := req(viewerH, http.MethodGet, "/api/v1/backup-targets", nil); w.Code != http.StatusOK {
		t.Fatalf("viewer GET list = %d", w.Code)
	}
	id := "11111111-1111-4111-8111-111111111111"
	if w := req(viewerH, http.MethodGet, "/api/v1/backup-targets/"+id, nil); w.Code != http.StatusOK {
		t.Fatalf("viewer GET one = %d", w.Code)
	}

	// Admin tests target & persists result.
	w = req(adminH, http.MethodPost, "/api/v1/backup-targets/"+id+"/test", nil)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"ok":true`)) {
		t.Fatalf("POST test status = %d body=%s", w.Code, w.Body.String())
	}

	// Admin updates name while preserving secret.
	w = req(adminH, http.MethodPatch, "/api/v1/backup-targets/"+id, map[string]any{"name": "minio-primary"})
	if w.Code != http.StatusOK || store.secrets[id] != "s3-secret" {
		t.Fatalf("PATCH status = %d secret=%q", w.Code, store.secrets[id])
	}

	// Missing secret key surfaces 503.
	store.err = catalog.ErrSecretKeyMissing
	if w := req(adminH, http.MethodPost, "/api/v1/backup-targets", map[string]any{"name": "x", "kind": "s3"}); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on ErrSecretKeyMissing, got %d", w.Code)
	}
	store.err = nil

	// Admin deletes target.
	if w := req(adminH, http.MethodDelete, "/api/v1/backup-targets/"+id, nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE status = %d", w.Code)
	}
}
