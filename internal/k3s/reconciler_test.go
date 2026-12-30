package k3s

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestValidK3sVersionAndCloudInit(t *testing.T) {
	if !ValidK3sVersion("v1.31.4+k3s1") {
		t.Fatal("rejected valid k3s version")
	}
	for _, bad := range []string{
		"1.31.4+k3s1", "v1.31.4", "v1.31.4+k3s1;rm -rf /",
		"v1.31+k3s1", "v1.31.4+k3s", "v1.31.4+k3s1abc", "v1.31.4.1+k3s1",
		"v1.31.4+k3s1+extra", "v1.31.4+k3s-1", "v1.31.4+k3s1 ",
		"v1.31.4+k3s999999999999999999999",
	} {
		if ValidK3sVersion(bad) {
			t.Errorf("accepted invalid k3s version %q", bad)
		}
	}

	initYAML, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:  "prod",
		NodeName:     "prod-server-0",
		Role:         "server",
		K3sVersion:   "v1.31.4+k3s1",
		JoinToken:    "secret-token-123",
		NodeIP:       "10.20.0.10",
		IsInitServer: true,
		SANs:         []string{"10.20.0.10"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(initYAML)
	if !strings.Contains(s, "cluster-init: true") || !strings.Contains(s, "permissions: '0600'") || !strings.Contains(s, "INSTALL_K3S_EXEC=server") {
		t.Fatalf("unexpected init server cloud-init:\n%s", s)
	}

	agentYAML, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName: "prod",
		NodeName:    "prod-agent-0",
		Role:        "agent",
		K3sVersion:  "v1.31.4+k3s1",
		ServerURL:   "https://10.20.0.10:6443",
		JoinToken:   "secret-token-123",
		NodeIP:      "10.20.0.11",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(agentYAML), `server: "https://10.20.0.10:6443"`) || !strings.Contains(string(agentYAML), "INSTALL_K3S_EXEC=agent") {
		t.Fatalf("unexpected agent cloud-init:\n%s", string(agentYAML))
	}

	// Reject non-HTTPS server URL and newline injection.
	if _, err := RenderCloudInitUserData(NodeBootstrapSpec{
		NodeName: "a", Role: "agent", K3sVersion: "v1.31.4+k3s1", ServerURL: "http://10.0.0.1:6443", JoinToken: "tok",
	}); err == nil {
		t.Fatal("accepted non-HTTPS server URL")
	}
	if _, err := RenderCloudInitUserData(NodeBootstrapSpec{
		NodeName: "a\nrm", Role: "server", K3sVersion: "v1.31.4+k3s1", JoinToken: "tok", IsInitServer: true,
	}); err == nil {
		t.Fatal("accepted newline in node name")
	}
}

type fakeK3sStore struct {
	clusters    []ClusterState
	provisioned []string
	started     []string
	deleted     []string
	synced      []string
	provisionFn func(clusterID, role string, ordinal int) (NodeState, error)
	recordedErr map[string]string
}

func (f *fakeK3sStore) ListK3sClustersToReconcile(context.Context) ([]ClusterState, error) {
	return f.clusters, nil
}
func (f *fakeK3sStore) ProvisionK3sNode(_ context.Context, clusterID, role string, ordinal int) (NodeState, error) {
	if f.provisionFn != nil {
		return f.provisionFn(clusterID, role, ordinal)
	}
	id := fmt.Sprintf("%s-%s-%d", clusterID, role, ordinal)
	f.provisioned = append(f.provisioned, id)
	return NodeState{ID: id, ClusterID: clusterID, Role: role, Ordinal: ordinal, VMState: "queued", State: "provisioning"}, nil
}
func (f *fakeK3sStore) RecordK3sReconcileError(_ context.Context, clusterID, message string) error {
	if f.recordedErr == nil {
		f.recordedErr = make(map[string]string)
	}
	f.recordedErr[clusterID] = message
	return nil
}
func (f *fakeK3sStore) StartK3sNodeVM(_ context.Context, nodeID string) error {
	f.started = append(f.started, nodeID)
	return nil
}
func (f *fakeK3sStore) DeleteK3sNode(_ context.Context, nodeID string) error {
	f.deleted = append(f.deleted, nodeID)
	return nil
}
func (f *fakeK3sStore) SyncK3sClusterState(_ context.Context, clusterID string) error {
	f.synced = append(f.synced, clusterID)
	return nil
}

func TestReconcileOnceLifecycle(t *testing.T) {
	store := &fakeK3sStore{
		clusters: []ClusterState{
			{
				ID: "c1", ControlPlaneCount: 3, WorkerCount: 1, State: "creating",
				Nodes: []NodeState{
					{ID: "n-s0", Role: "server", Ordinal: 0, VMState: "stopped", State: "provisioning"},
					{ID: "n-a0", Role: "agent", Ordinal: 0, VMState: "running", State: "ready"},
					{ID: "n-a1", Role: "agent", Ordinal: 1, VMState: "running", State: "ready"},
				},
			},
			{
				ID: "c2", State: "deleting",
				Nodes: []NodeState{
					{ID: "c2-s0", Role: "server", Ordinal: 0, VMState: "running", State: "ready"},
					{ID: "c2-a0", Role: "agent", Ordinal: 0, VMState: "running", State: "ready"},
				},
			},
		},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.provisioned) != 2 { // c1-server-1, c1-server-2
		t.Fatalf("provisioned = %v, want 2 nodes", store.provisioned)
	}
	if len(store.started) != 1 || store.started[0] != "n-s0" {
		t.Fatalf("started = %v, want [n-s0]", store.started)
	}
	// c1 excess agent n-a1 deleted, c2 deletes agent c2-a0 before server c2-s0.
	if len(store.deleted) != 3 || store.deleted[0] != "n-a1" || store.deleted[1] != "c2-a0" || store.deleted[2] != "c2-s0" {
		t.Fatalf("deleted order = %v", store.deleted)
	}
	if len(store.synced) != 2 {
		t.Fatalf("synced = %v", store.synced)
	}
}

func TestReadyClusterReconcilesStoppedNodeVM(t *testing.T) {
	store := &fakeK3sStore{
		clusters: []ClusterState{{
			ID: "c-ready", ControlPlaneCount: 1, WorkerCount: 1, State: "ready",
			Nodes: []NodeState{
				{ID: "s0", Role: "server", Ordinal: 0, VMState: "running", State: "ready"},
				{ID: "a0", Role: "agent", Ordinal: 0, VMState: "stopped", State: "provisioning"},
			},
		}},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.started) != 1 || store.started[0] != "a0" {
		t.Fatalf("started = %v, want [a0]", store.started)
	}
	if len(store.synced) != 1 || store.synced[0] != "c-ready" {
		t.Fatalf("synced = %v, want [c-ready]", store.synced)
	}
	if len(store.provisioned) != 0 || len(store.deleted) != 0 {
		t.Fatalf("unexpected provisioned=%v deleted=%v", store.provisioned, store.deleted)
	}
}

func TestScaleDownWaitsForDrainAndDeletesOneNodePerTick(t *testing.T) {
	store := &fakeK3sStore{
		clusters: []ClusterState{{
			ID: "c1", ControlPlaneCount: 1, WorkerCount: 1, State: "ready",
			KubeconfigYAML: "server: https://10.10.0.10:6443",
			Nodes: []NodeState{
				{ID: "s0", Role: "server", Ordinal: 0, NodeName: "server-0", NodeIP: "10.10.0.10", VMState: "running", State: "ready"},
				{ID: "a0", Role: "agent", Ordinal: 0, NodeName: "agent-0", NodeIP: "10.10.0.20", VMState: "running", State: "ready"},
				{ID: "a1", Role: "agent", Ordinal: 1, NodeName: "agent-1", NodeIP: "10.10.0.21", VMState: "running", State: "ready"},
			},
		}},
	}
	up := &fakeUpgradeClient{drainWait: map[string]int{"agent-1": 1}}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(up)

	// First tick: agent-1 is not yet drained; no scale-down deletion may start.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.deleted) != 0 {
		t.Fatalf("deleted while node still draining: %v", store.deleted)
	}
	if len(store.synced) != 1 {
		t.Fatalf("synced = %v, want 1", store.synced)
	}

	// Second tick: agent-1 drains and is deleted; agent-0 must remain.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.deleted) != 1 || store.deleted[0] != "a1" {
		t.Fatalf("deleted = %v, want [a1]", store.deleted)
	}
}

func TestReconcileRecordsAndClearsError(t *testing.T) {
	store := &fakeK3sStore{
		clusters: []ClusterState{{
			ID: "c-quota", ControlPlaneCount: 1, WorkerCount: 1, State: "reconciling",
			Nodes: []NodeState{{ID: "s0", Role: "server", Ordinal: 0, VMState: "running", State: "ready"}},
		}},
		provisionFn: func(_, _ string, _ int) (NodeState, error) {
			return NodeState{}, fmt.Errorf("project quota exceeded")
		},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("expected reconcile error when provisioning fails")
	}
	if got := store.recordedErr["c-quota"]; got != "project quota exceeded" {
		t.Fatalf("recordedErr = %q, want %q", got, "project quota exceeded")
	}

	// Next tick succeeds and clears last_error.
	store.provisionFn = nil
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("unexpected reconcile error after recovery: %v", err)
	}
	if got, ok := store.recordedErr["c-quota"]; !ok || got != "" {
		t.Fatalf("recordedErr after recovery = (%q, %v), want empty string", got, ok)
	}
}
