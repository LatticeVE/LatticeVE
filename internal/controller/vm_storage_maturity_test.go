package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeVMMaturityStore struct {
	migrateErr error
	migrations []catalog.VMMigration
	policies   []catalog.SnapshotPolicy
}

func (f *fakeVMMaturityStore) MigrateVM(_ context.Context, _ catalog.Principal, spec catalog.VMMigrateSpec) (catalog.VM, catalog.VMMigration, error) {
	if f.migrateErr != nil {
		return catalog.VM{}, catalog.VMMigration{}, f.migrateErr
	}
	mig := catalog.VMMigration{
		ID:           "44444444-4444-4444-8444-444444444444",
		ProjectID:    spec.ProjectID,
		VMID:         spec.VMID,
		SourceHostID: "55555555-5555-4555-8555-555555555555",
		TargetHostID: spec.TargetHostID,
		Mode:         "live",
		State:        "migrating",
		CreatedAt:    time.Now().UTC(),
	}
	f.migrations = append(f.migrations, mig)
	return catalog.VM{ID: spec.VMID, ProjectID: spec.ProjectID, State: "migrating"}, mig, nil
}

func (f *fakeVMMaturityStore) ListVMMigrations(context.Context, string, string) ([]catalog.VMMigration, error) {
	return f.migrations, nil
}

func (f *fakeVMMaturityStore) CloneVMFromSnapshot(_ context.Context, _ catalog.Principal, spec catalog.VMCloneFromSnapshotSpec) (catalog.VM, error) {
	return catalog.VM{ID: "77777777-7777-4777-8777-777777777777", ProjectID: spec.ProjectID, Name: spec.Name, State: "provisioning"}, nil
}

func (f *fakeVMMaturityStore) ListSnapshotPolicies(context.Context, string) ([]catalog.SnapshotPolicy, error) {
	return f.policies, nil
}

func (f *fakeVMMaturityStore) CreateSnapshotPolicy(_ context.Context, spec catalog.SnapshotPolicySpec) (catalog.SnapshotPolicy, error) {
	p := catalog.SnapshotPolicy{
		ID:              "88888888-8888-4888-8888-888888888888",
		ProjectID:       spec.ProjectID,
		Name:            spec.Name,
		TargetType:      spec.TargetType,
		TargetID:        spec.TargetID,
		IntervalMinutes: spec.IntervalMinutes,
		RetentionCount:  spec.RetentionCount,
		RetentionDays:   spec.RetentionDays,
		Enabled:         true,
		NextRunAt:       time.Now().UTC().Add(time.Hour),
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	f.policies = append(f.policies, p)
	return p, nil
}

func (f *fakeVMMaturityStore) UpdateSnapshotPolicy(_ context.Context, _, policyID string, spec catalog.SnapshotPolicyUpdateSpec) (catalog.SnapshotPolicy, error) {
	for i := range f.policies {
		if f.policies[i].ID == policyID {
			if spec.Enabled != nil {
				f.policies[i].Enabled = *spec.Enabled
			}
			return f.policies[i], nil
		}
	}
	return catalog.SnapshotPolicy{}, catalog.ErrNotFound
}

func (f *fakeVMMaturityStore) DeleteSnapshotPolicy(_ context.Context, _, policyID string) error {
	for i := range f.policies {
		if f.policies[i].ID == policyID {
			f.policies = append(f.policies[:i], f.policies[i+1:]...)
			return nil
		}
	}
	return catalog.ErrNotFound
}

func (f *fakeVMMaturityStore) RunSnapshotPolicyNow(_ context.Context, _, policyID string) (catalog.SnapshotPolicy, error) {
	for i := range f.policies {
		if f.policies[i].ID == policyID {
			return f.policies[i], nil
		}
	}
	return catalog.SnapshotPolicy{}, catalog.ErrNotFound
}

func TestVMStorageMaturityEndpointsAndRBAC(t *testing.T) {
	projectID := "11111111-1111-4111-8111-111111111111"
	vmID := "22222222-2222-4222-8222-222222222222"
	snapID := "33333333-3333-4333-8333-333333333333"
	targetHostID := "66666666-6666-4666-8666-666666666666"

	store := &fakeVMMaturityStore{}
	perm := authz.View
	handler := HandlerWithOptions(HandlerOptions{
		Ready:             func(context.Context) error { return nil },
		Projects:          &projectStore{},
		Storage:           &fakeStorageStore{},
		VMStorageMaturity: store,
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "user-1", Type: "human"}},
		AccountAuthorizer: day2ProjectAuth{allowFn: func(_ string, p authz.Permission) bool { return perm == authz.Operate || p == authz.View }},
	})

	// View can list migrations & snapshot policies, cannot mutate.
	for _, path := range []string{
		"/api/v1/projects/" + projectID + "/vms/" + vmID + "/migrations",
		"/api/v1/projects/" + projectID + "/snapshot-policies",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer good")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/migrate", strings.NewReader(`{"target_host_id":"`+targetHostID+`","mode":"live"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("View POST migrate = %d, want 403", rec.Code)
	}

	// Operate can migrate, clone, and manage snapshot policies.
	perm = authz.Operate
	store.migrateErr = catalog.ErrUnsupportedFeature
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/migrate", strings.NewReader(`{"target_host_id":"`+targetHostID+`","mode":"live"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unsupported live migrate = %d, want 409", rec.Code)
	}

	store.migrateErr = nil
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/migrate", strings.NewReader(`{"target_host_id":"`+targetHostID+`","mode":"live"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST migrate = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/vm-snapshots/"+snapID+"/clone", strings.NewReader(`{"name":"cloned-vm"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST clone = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/snapshot-policies", strings.NewReader(`{"name":"daily-vm","target_type":"vm","target_id":"`+vmID+`","interval_minutes":1440,"retention_count":7}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST snapshot-policies = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, "/api/v1/projects/"+projectID+"/snapshot-policies/88888888-8888-4888-8888-888888888888", strings.NewReader(`{"enabled":false}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH snapshot-policies = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/snapshot-policies/88888888-8888-4888-8888-888888888888/run", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST snapshot-policies/run = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projectID+"/snapshot-policies/88888888-8888-4888-8888-888888888888", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE snapshot-policies = %d, body=%s", rec.Code, rec.Body.String())
	}
}
