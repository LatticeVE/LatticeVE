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
	"github.com/latticeve/latticeve/internal/k3s"
)

type fakeK3sDay2Store struct {
	cluster      catalog.K3sCluster
	nodes        []catalog.K3sNode
	kubeconfig   string
	snapshots    []catalog.K3sEtcdSnapshot
	lbs          []catalog.LoadBalancer
	restoreErr   error
	replaceErr   error
	lastScale    catalog.K3sClusterScaleSpec
	replacedNode string
	replaceWhy   string
	pruned       bool
}

func (f *fakeK3sDay2Store) ListK3sClusters(context.Context, string) ([]catalog.K3sCluster, error) {
	return []catalog.K3sCluster{f.cluster}, nil
}

func (f *fakeK3sDay2Store) GetK3sCluster(context.Context, string, string) (catalog.K3sCluster, error) {
	return f.cluster, nil
}

func (f *fakeK3sDay2Store) CreateK3sCluster(context.Context, catalog.Principal, catalog.K3sClusterCreateSpec) (catalog.K3sCluster, string, error) {
	return f.cluster, "", nil
}

func (f *fakeK3sDay2Store) ScaleOrUpgradeK3sCluster(_ context.Context, _ catalog.Principal, _, _ string, spec catalog.K3sClusterScaleSpec) (catalog.K3sCluster, error) {
	f.lastScale = spec
	if spec.AutoHealEnabled != nil {
		f.cluster.AutoHealEnabled = *spec.AutoHealEnabled
	}
	return f.cluster, nil
}

func (f *fakeK3sDay2Store) ReplaceK3sNode(_ context.Context, _ catalog.Principal, _, _, nodeID, reason string) (catalog.K3sNode, error) {
	if f.replaceErr != nil {
		return catalog.K3sNode{}, f.replaceErr
	}
	f.replacedNode = nodeID
	f.replaceWhy = reason
	now := time.Now().UTC()
	for i := range f.nodes {
		if f.nodes[i].ID == nodeID {
			f.nodes[i].ReplaceRequestedAt = &now
			f.nodes[i].ReplaceReason = reason
			return f.nodes[i], nil
		}
	}
	return catalog.K3sNode{}, catalog.ErrNotFound
}

func (f *fakeK3sDay2Store) DeleteK3sCluster(context.Context, catalog.Principal, string, string) (catalog.K3sCluster, error) {
	return f.cluster, nil
}

func (f *fakeK3sDay2Store) ListK3sNodes(context.Context, string, string) ([]catalog.K3sNode, error) {
	return f.nodes, nil
}

func (f *fakeK3sDay2Store) RecordK3sKubeconfig(context.Context, string, string, string) error {
	return nil
}

func (f *fakeK3sDay2Store) GetK3sKubeconfig(context.Context, string, string) (string, error) {
	return f.kubeconfig, nil
}

func (f *fakeK3sDay2Store) ListK3sEtcdSnapshots(_ context.Context, _, _ string) ([]catalog.K3sEtcdSnapshot, error) {
	return f.snapshots, nil
}

func (f *fakeK3sDay2Store) CreateK3sEtcdSnapshot(_ context.Context, actor catalog.Principal, projectID, clusterID string, spec catalog.K3sEtcdSnapshotCreateSpec) (catalog.K3sEtcdSnapshot, error) {
	snap := catalog.K3sEtcdSnapshot{
		ID:                "33333333-3333-4333-8333-333333333333",
		ClusterID:         clusterID,
		ProjectID:         projectID,
		Name:              spec.Name,
		Description:       spec.Description,
		K3sVersion:        f.cluster.K3sVersion,
		ControlPlaneCount: f.cluster.ControlPlaneCount,
		State:             "creating",
		CreatedBySubject:  actor.Subject,
		CreatedAt:         time.Now().UTC(),
		UpdatedAt:         time.Now().UTC(),
	}
	f.snapshots = append(f.snapshots, snap)
	return snap, nil
}

func (f *fakeK3sDay2Store) RestoreK3sEtcdSnapshot(_ context.Context, _ catalog.Principal, _, _, snapshotID string) (catalog.K3sEtcdSnapshot, error) {
	if f.restoreErr != nil {
		return catalog.K3sEtcdSnapshot{}, f.restoreErr
	}
	for i := range f.snapshots {
		if f.snapshots[i].ID == snapshotID {
			f.snapshots[i].State = "restoring"
			return f.snapshots[i], nil
		}
	}
	return catalog.K3sEtcdSnapshot{}, catalog.ErrNotFound
}

func (f *fakeK3sDay2Store) DeleteK3sEtcdSnapshot(_ context.Context, _ catalog.Principal, _, _, snapshotID string) error {
	for i := range f.snapshots {
		if f.snapshots[i].ID == snapshotID {
			f.snapshots = append(f.snapshots[:i], f.snapshots[i+1:]...)
			return nil
		}
	}
	return catalog.ErrNotFound
}

func (f *fakeK3sDay2Store) ListK3sLoadBalancers(_ context.Context, _, _ string) ([]catalog.LoadBalancer, error) {
	return f.lbs, nil
}

func (f *fakeK3sDay2Store) SyncK3sClusterLoadBalancerPort(_ context.Context, clusterID, ns, svc, portName, proto string, vipPort int, backends []catalog.LoadBalancerBackend) (catalog.LoadBalancer, error) {
	lb := catalog.LoadBalancer{
		ID:                  "44444444-4444-4444-8444-444444444444",
		ProjectID:           f.cluster.ProjectID,
		ZoneID:              "55555555-5555-4555-8555-555555555555",
		NetworkID:           f.cluster.NetworkID,
		K3sClusterID:        clusterID,
		K3sServiceNamespace: ns,
		K3sServiceName:      svc,
		K3sPortName:         portName,
		Name:                "k3s-lb",
		VIP:                 "192.168.10.200",
		Protocol:            proto,
		VIPPort:             vipPort,
		Backends:            backends,
		State:               "pending",
		DesiredGeneration:   1,
	}
	f.lbs = []catalog.LoadBalancer{lb}
	return lb, nil
}

func (f *fakeK3sDay2Store) PruneK3sClusterLoadBalancers(_ context.Context, _ string, _ []string) error {
	f.pruned = true
	return nil
}

type fakeControllerLBClient struct {
	services []k3s.LoadBalancerService
	patched  string
}

func (f *fakeControllerLBClient) ListLoadBalancerServices(context.Context, string) ([]k3s.LoadBalancerService, error) {
	return f.services, nil
}

func (f *fakeControllerLBClient) PatchServiceLoadBalancerIngress(_ context.Context, _, ns, name, vip string) error {
	f.patched = ns + "/" + name + "=" + vip
	return nil
}

type day2ProjectAuth struct {
	allowFn func(string, authz.Permission) bool
}

func (a day2ProjectAuth) AccountAccess(context.Context, string, string, string, authz.Permission) (bool, error) {
	return false, nil
}

func (a day2ProjectAuth) ProjectAccess(_ context.Context, _, _, projectID string, p authz.Permission) (bool, error) {
	return a.allowFn(projectID, p), nil
}

func TestK3sDay2EndpointsAndRBAC(t *testing.T) {
	projectID := "11111111-1111-4111-8111-111111111111"
	clusterID := "22222222-2222-4222-8222-222222222222"
	store := &fakeK3sDay2Store{
		cluster: catalog.K3sCluster{
			ID:                clusterID,
			ProjectID:         projectID,
			NetworkID:         "66666666-6666-4666-8666-666666666666",
			Runtime:           "firecracker",
			K3sVersion:        "v1.31.4+k3s1",
			ControlPlaneCount: 1,
			WorkerCount:       1,
			KubeconfigReady:   true,
			State:             "ready",
		},
		kubeconfig: "apiVersion: v1",
	}
	inspector := &fakeK3sInspector{
		health: k3s.ClusterLiveHealth{APIReachable: true},
		nodes: k3s.LiveNodesSnapshot{
			Nodes: []k3s.LiveNode{{Name: "cp-0", Roles: []string{"control-plane"}, Ready: true}},
		},
	}
	lbClient := &fakeControllerLBClient{
		services: []k3s.LoadBalancerService{
			{
				Namespace: "default",
				Name:      "web",
				Ports:     []k3s.LoadBalancerServicePort{{Name: "http", Protocol: "TCP", Port: 80, NodePort: 30080}},
			},
		},
	}

	perm := authz.View
	handler := HandlerWithOptions(HandlerOptions{
		Ready: func(context.Context) error { return nil },
		Projects: &projectStore{
			networks: []catalog.Network{{
				ID:        "66666666-6666-4666-8666-666666666666",
				ProjectID: projectID,
				ZoneID:    "88888888-8888-4888-8888-888888888888",
				State:     "active",
			}},
		},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "user-1", Type: "human"}},
		AccountAuthorizer: day2ProjectAuth{allowFn: func(_ string, p authz.Permission) bool { return perm == authz.Admin || (perm == authz.Operate && p != authz.Admin) || p == authz.View }},
		K3sClusters:       store,
		K3sInspector:      inspector,
		K3sEtcdSnapshots:  store,
		K3sLoadBalancers:  store,
		K3sLBClient:       lbClient,
	})

	// 1. View can inspect upgrade-plan, etcd-snapshots, and load-balancers.
	for _, path := range []string{
		"/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID + "/upgrade-plan",
		"/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID + "/etcd-snapshots",
		"/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID + "/load-balancers",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer good")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, body=%s", path, rec.Code, rec.Body.String())
		}
	}

	// 2. View cannot create etcd snapshot or sync LBs.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/etcd-snapshots", strings.NewReader(`{"name":"pre-upgrade"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("View POST etcd-snapshots = %d, want 403", rec.Code)
	}

	// 3. Operate can create etcd snapshot & sync LBs, but cannot restore (Admin).
	perm = authz.Operate
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/etcd-snapshots", strings.NewReader(`{"name":"pre-upgrade"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Operate POST etcd-snapshots = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/etcd-snapshots/33333333-3333-4333-8333-333333333333/restore", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Operate POST restore = %d, want 403", rec.Code)
	}

	// 4. Operate can sync load balancers.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/load-balancers/sync", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !store.pruned || lbClient.patched != "default/web=192.168.10.200" {
		t.Fatalf("POST load-balancers/sync = %d, patched=%q, body=%s", rec.Code, lbClient.patched, rec.Body.String())
	}

	// 5. Admin can restore etcd snapshot (and Firecracker running conflict maps to 409).
	perm = authz.Admin
	store.restoreErr = catalog.ErrUnsupportedFeature
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/etcd-snapshots/33333333-3333-4333-8333-333333333333/restore", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("Admin POST restore (running FC) = %d, want 409", rec.Code)
	}

	store.restoreErr = nil
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/etcd-snapshots/33333333-3333-4333-8333-333333333333/restore", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("Admin POST restore = %d, body=%s", rec.Code, rec.Body.String())
	}
	var restoreResp struct {
		Snapshot catalog.K3sEtcdSnapshot `json:"snapshot"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &restoreResp); err != nil || restoreResp.Snapshot.State != "restoring" {
		t.Fatalf("unexpected restore response: %s", rec.Body.String())
	}

	// 6. Operate can delete etcd snapshot.
	perm = authz.Operate
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/etcd-snapshots/33333333-3333-4333-8333-333333333333", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE etcd-snapshots = %d, body=%s", rec.Code, rec.Body.String())
	}

	// 7. One-click node replace RBAC, empty body, reason validation, and conflict handling.
	nodeID := "77777777-7777-4777-8777-777777777777"
	store.nodes = []catalog.K3sNode{{
		ID: nodeID, ClusterID: clusterID, ProjectID: projectID, Role: "agent", Ordinal: 0,
		NodeName: "k3s-wrk-0", K3sVersion: "v1.31.4+k3s1", State: "ready",
	}}
	replaceURL := "/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID + "/nodes/" + nodeID + "/replace"

	perm = authz.View
	req = httptest.NewRequest(http.MethodPost, replaceURL, nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("View POST replace node = %d, want 403", rec.Code)
	}

	perm = authz.Operate
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/nodes/not-a-uuid/replace", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid nodeID POST replace = %d, want 400", rec.Code)
	}

	longReason := strings.Repeat("a", 257)
	req = httptest.NewRequest(http.MethodPost, replaceURL, strings.NewReader(`{"reason":"`+longReason+`"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized reason POST replace = %d, want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, replaceURL, strings.NewReader(`{"reason":"disk fault"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || store.replacedNode != nodeID || store.replaceWhy != "disk fault" {
		t.Fatalf("Operate POST replace = %d node=%q reason=%q body=%s", rec.Code, store.replacedNode, store.replaceWhy, rec.Body.String())
	}

	store.replaceErr = catalog.ErrConflict
	req = httptest.NewRequest(http.MethodPost, replaceURL, nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate replace POST = %d, want 409", rec.Code)
	}
	store.replaceErr = nil

	// 8. Scale endpoint accepts auto_heal_enabled alone.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/scale", strings.NewReader(`{"auto_heal_enabled":true}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.lastScale.AutoHealEnabled == nil || !*store.lastScale.AutoHealEnabled {
		t.Fatalf("POST scale auto_heal_enabled = %d body=%s", rec.Code, rec.Body.String())
	}

	// 9. View can download cluster-scoped CSI manifest YAML (auto-deriving zone_id from cluster network).
	perm = authz.View
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/csi-manifest", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "name: latticeve-block") ||
		!strings.Contains(rec.Body.String(), "LATTICEVE_ZONE_ID") ||
		!strings.Contains(rec.Body.String(), `value: "88888888-8888-4888-8888-888888888888"`) ||
		!strings.Contains(rec.Body.String(), `zoneId: "88888888-8888-4888-8888-888888888888"`) ||
		!strings.Contains(rec.Body.String(), "csi.storage.k8s.io/fstype: ext4") ||
		!strings.Contains(rec.Header().Get("Content-Type"), "application/yaml") {
		t.Fatalf("GET csi-manifest = %d content-type=%q body=%s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// 9b. Explicit zone_id override works and invalid zone_id returns 400.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/csi-manifest?zone_id=99999999-9999-4999-8999-999999999999", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `zoneId: "99999999-9999-4999-8999-999999999999"`) {
		t.Fatalf("GET csi-manifest override = %d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/csi-manifest?zone_id=not-a-uuid", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET csi-manifest invalid zone_id = %d, want 400", rec.Code)
	}
}
