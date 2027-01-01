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
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeBackupsStore struct {
	policies map[string]catalog.BackupPolicy
	backups  map[string]catalog.Backup
}

func newFakeBackupsStore() *fakeBackupsStore {
	return &fakeBackupsStore{
		policies: map[string]catalog.BackupPolicy{},
		backups:  map[string]catalog.Backup{},
	}
}

func (f *fakeBackupsStore) ListBackupPolicies(context.Context, string) ([]catalog.BackupPolicy, error) {
	out := make([]catalog.BackupPolicy, 0, len(f.policies))
	for _, p := range f.policies {
		out = append(out, p)
	}
	return out, nil
}
func (f *fakeBackupsStore) GetBackupPolicy(_ context.Context, _, id string) (catalog.BackupPolicy, error) {
	p, ok := f.policies[id]
	if !ok {
		return catalog.BackupPolicy{}, catalog.ErrNotFound
	}
	return p, nil
}
func (f *fakeBackupsStore) CreateBackupPolicy(_ context.Context, spec catalog.BackupPolicySpec) (catalog.BackupPolicy, error) {
	id := "11111111-1111-4111-8111-111111111111"
	p := catalog.BackupPolicy{
		ID: id, ProjectID: spec.ProjectID, Name: spec.Name, SourceType: spec.SourceType,
		SourceID: spec.SourceID, BackupTargetID: spec.BackupTargetID,
		IntervalMinutes: spec.IntervalMinutes, RetentionCount: spec.RetentionCount,
		RetentionDays: spec.RetentionDays, Enabled: true, NextRunAt: time.Now().UTC(),
	}
	f.policies[id] = p
	return p, nil
}
func (f *fakeBackupsStore) UpdateBackupPolicy(_ context.Context, _, id string, spec catalog.BackupPolicyUpdateSpec) (catalog.BackupPolicy, error) {
	p, ok := f.policies[id]
	if !ok {
		return catalog.BackupPolicy{}, catalog.ErrNotFound
	}
	if spec.Enabled != nil {
		p.Enabled = *spec.Enabled
	}
	f.policies[id] = p
	return p, nil
}
func (f *fakeBackupsStore) DeleteBackupPolicy(_ context.Context, _, id string) error {
	delete(f.policies, id)
	return nil
}
func (f *fakeBackupsStore) RunBackupPolicyNow(_ context.Context, actor catalog.Principal, projID, id string) (catalog.Backup, error) {
	p, ok := f.policies[id]
	if !ok {
		return catalog.Backup{}, catalog.ErrNotFound
	}
	return f.CreateBackup(context.Background(), actor, catalog.BackupCreateSpec{
		ProjectID: projID, PolicyID: id, BackupTargetID: p.BackupTargetID,
		SourceType: p.SourceType, SourceID: p.SourceID, Name: p.Name + "-run",
	})
}
func (f *fakeBackupsStore) ListBackups(context.Context, string) ([]catalog.Backup, error) {
	out := make([]catalog.Backup, 0, len(f.backups))
	for _, b := range f.backups {
		out = append(out, b)
	}
	return out, nil
}
func (f *fakeBackupsStore) GetBackup(_ context.Context, _, id string) (catalog.Backup, error) {
	b, ok := f.backups[id]
	if !ok {
		return catalog.Backup{}, catalog.ErrNotFound
	}
	return b, nil
}
func (f *fakeBackupsStore) CreateBackup(_ context.Context, _ catalog.Principal, spec catalog.BackupCreateSpec) (catalog.Backup, error) {
	id := "22222222-2222-4222-8222-222222222222"
	b := catalog.Backup{
		ID: id, ProjectID: spec.ProjectID, PolicyID: spec.PolicyID, BackupTargetID: spec.BackupTargetID,
		SourceType: spec.SourceType, SourceID: spec.SourceID, Name: spec.Name, State: "ready",
	}
	f.backups[id] = b
	return b, nil
}
func (f *fakeBackupsStore) RestoreBackup(_ context.Context, _ catalog.Principal, spec catalog.BackupRestoreSpec) (catalog.BackupRestoreResult, error) {
	b, ok := f.backups[spec.BackupID]
	if !ok {
		return catalog.BackupRestoreResult{}, catalog.ErrNotFound
	}
	b.State = "restoring"
	f.backups[spec.BackupID] = b
	return catalog.BackupRestoreResult{Backup: b, Volume: &catalog.Volume{ID: "33333333-3333-4333-8333-333333333333", Name: spec.Name, State: "creating"}, JobID: "44444444-4444-4444-8444-444444444444"}, nil
}
func (f *fakeBackupsStore) DeleteBackup(_ context.Context, _ catalog.Principal, _, id string) (catalog.Backup, error) {
	b, ok := f.backups[id]
	if !ok {
		return catalog.Backup{}, catalog.ErrNotFound
	}
	b.State = "deleted"
	delete(f.backups, id)
	return b, nil
}

func TestBackupPolicyAndBackupRoutes(t *testing.T) {
	const projID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	store := newFakeBackupsStore()
	h := HandlerWithOptions(HandlerOptions{
		Authenticator:     staticBackupAuth{principal: authn.Principal{Issuer: "iss", Subject: "op"}},
		AccountAuthorizer: allowAllProjectsAuth{},
		Backups:           store,
	})
	req := func(method, path string, body any) *httptest.ResponseRecorder {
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

	base := "/api/v1/projects/" + projID
	if w := req(http.MethodPost, base+"/backup-policies", map[string]any{
		"name": "nightly-vol", "source_type": "volume",
		"source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "interval_minutes": 60,
	}); w.Code != http.StatusCreated {
		t.Fatalf("create policy = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, base+"/backup-policies/11111111-1111-4111-8111-111111111111/run", nil); w.Code != http.StatusCreated {
		t.Fatalf("run policy = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, base+"/backups", nil); w.Code != http.StatusOK {
		t.Fatalf("list backups = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, base+"/backups/22222222-2222-4222-8222-222222222222/restore", map[string]any{"name": "restored-vol"}); w.Code != http.StatusAccepted {
		t.Fatalf("restore backup = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, base+"/backups/22222222-2222-4222-8222-222222222222", nil); w.Code != http.StatusOK {
		t.Fatalf("delete backup = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, base+"/backup-policies/11111111-1111-4111-8111-111111111111", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete policy = %d %s", w.Code, w.Body.String())
	}
}
