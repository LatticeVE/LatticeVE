package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeK3sNodePoolStore struct {
	fakeK3sDay2Store
	pools []catalog.K3sNodePool
}

func (f *fakeK3sNodePoolStore) ListK3sNodePools(_ context.Context, _, _ string) ([]catalog.K3sNodePool, error) {
	return f.pools, nil
}

func (f *fakeK3sNodePoolStore) GetK3sNodePool(_ context.Context, _, _, poolID string) (catalog.K3sNodePool, error) {
	for _, p := range f.pools {
		if p.ID == poolID {
			return p, nil
		}
	}
	return catalog.K3sNodePool{}, catalog.ErrNotFound
}

func (f *fakeK3sNodePoolStore) CreateK3sNodePool(_ context.Context, _ catalog.Principal, projectID, clusterID string, spec catalog.K3sNodePoolCreateSpec) (catalog.K3sNodePool, error) {
	now := time.Now().UTC()
	p := catalog.K3sNodePool{
		ID:           "88888888-8888-4888-8888-888888888888",
		ClusterID:    clusterID,
		ProjectID:    projectID,
		Name:         spec.Name,
		OfferingID:   spec.OfferingID,
		Architecture: spec.Architecture,
		DesiredCount: spec.DesiredCount,
		Labels:       spec.Labels,
		Taints:       spec.Taints,
		State:        "reconciling",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if p.Architecture == "" {
		p.Architecture = "amd64"
	}
	f.pools = append(f.pools, p)
	return p, nil
}

func (f *fakeK3sNodePoolStore) UpdateK3sNodePool(_ context.Context, _ catalog.Principal, _, _, poolID string, spec catalog.K3sNodePoolUpdateSpec) (catalog.K3sNodePool, error) {
	for i := range f.pools {
		if f.pools[i].ID == poolID {
			if spec.DesiredCount != nil {
				f.pools[i].DesiredCount = *spec.DesiredCount
			}
			if spec.LabelsSet {
				f.pools[i].Labels = spec.Labels
			}
			if spec.TaintsSet {
				f.pools[i].Taints = spec.Taints
			}
			return f.pools[i], nil
		}
	}
	return catalog.K3sNodePool{}, catalog.ErrNotFound
}

func (f *fakeK3sNodePoolStore) DeleteK3sNodePool(_ context.Context, _ catalog.Principal, _, _, poolID string) (catalog.K3sNodePool, error) {
	for i := range f.pools {
		if f.pools[i].ID == poolID {
			f.pools[i].State = "deleting"
			return f.pools[i], nil
		}
	}
	return catalog.K3sNodePool{}, catalog.ErrNotFound
}

func TestK3sNodePoolRoutesAndRBAC(t *testing.T) {
	const (
		projectID  = "11111111-1111-4111-8111-111111111111"
		clusterID  = "22222222-2222-4222-8222-222222222222"
		offeringID = "33333333-3333-4333-8333-333333333333"
		poolID     = "88888888-8888-4888-8888-888888888888"
	)
	store := &fakeK3sNodePoolStore{
		fakeK3sDay2Store: fakeK3sDay2Store{
			cluster: catalog.K3sCluster{ID: clusterID, ProjectID: projectID, Name: "prod", State: "ready"},
		},
	}
	perm := authz.View
	handler := HandlerWithOptions(HandlerOptions{
		Ready:             func(context.Context) error { return nil },
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "user-1", Type: "human"}},
		AccountAuthorizer: day2ProjectAuth{allowFn: func(_ string, p authz.Permission) bool { return perm == authz.Admin || (perm == authz.Operate && p != authz.Admin) || p == authz.View }},
		K3sClusters:       store,
	})

	base := "/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID + "/node-pools"

	// View cannot create.
	req := httptest.NewRequest(http.MethodPost, base, strings.NewReader(`{"name":"gpu","offering_id":"`+offeringID+`","desired_count":1}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("View POST node-pools = %d, want 403", rec.Code)
	}

	// Operate can create with labels & taints.
	perm = authz.Operate
	body := `{"name":"gpu","offering_id":"` + offeringID + `","architecture":"arm64","desired_count":2,"labels":{"workload":"gpu"},"taints":[{"key":"nvidia.com/gpu","value":"true","effect":"NoSchedule"}]}`
	req = httptest.NewRequest(http.MethodPost, base, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Operate POST node-pools = %d, body=%s", rec.Code, rec.Body.String())
	}

	// Bad pool name -> 400.
	req = httptest.NewRequest(http.MethodPost, base, strings.NewReader(`{"name":"BAD_NAME","offering_id":"`+offeringID+`"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid pool name = %d, want 400", rec.Code)
	}

	// GET cluster includes node_pools.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID, nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET cluster = %d", rec.Code)
	}
	var detail struct {
		NodePools []catalog.K3sNodePool `json:"node_pools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil || len(detail.NodePools) != 1 || detail.NodePools[0].Name != "gpu" {
		t.Fatalf("unexpected cluster detail node_pools: %s", rec.Body.String())
	}

	// PATCH updates desired_count.
	req = httptest.NewRequest(http.MethodPatch, base+"/"+poolID, strings.NewReader(`{"desired_count":4}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.pools[0].DesiredCount != 4 {
		t.Fatalf("PATCH node-pool = %d body=%s", rec.Code, rec.Body.String())
	}

	// DELETE returns 202 and sets state deleting.
	req = httptest.NewRequest(http.MethodDelete, base+"/"+poolID, nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || store.pools[0].State != "deleting" {
		t.Fatalf("DELETE node-pool = %d body=%s", rec.Code, rec.Body.String())
	}
}
