package k3s

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeAutoHealStore struct {
	fakeHealthStore
	healed []struct {
		clusterID string
		nodeID    string
		reason    string
	}
}

func (f *fakeAutoHealStore) TriggerK3sNodeAutoHeal(_ context.Context, clusterID, nodeID, reason string) error {
	f.healed = append(f.healed, struct {
		clusterID string
		nodeID    string
		reason    string
	}{clusterID, nodeID, reason})
	for i := range f.clusters {
		if f.clusters[i].ID == clusterID {
			f.clusters[i].State = "reconciling"
			for j := range f.clusters[i].Nodes {
				if f.clusters[i].Nodes[j].ID == nodeID {
					f.clusters[i].Nodes[j].ReplaceRequested = true
				}
			}
		}
	}
	return nil
}

type fakeReplaceReconcileStore struct {
	cluster      ClusterState
	provisionErr error
	provisioned  []struct {
		role    string
		ordinal int
	}
	deleted   []string
	cancelled []string
	synced    int
}

func (f *fakeReplaceReconcileStore) ListK3sClustersToReconcile(context.Context) ([]ClusterState, error) {
	return []ClusterState{f.cluster}, nil
}

func (f *fakeReplaceReconcileStore) ProvisionK3sNode(_ context.Context, clusterID, role string, ordinal int) (NodeState, error) {
	if f.provisionErr != nil {
		return NodeState{}, f.provisionErr
	}
	f.provisioned = append(f.provisioned, struct {
		role    string
		ordinal int
	}{role, ordinal})
	n := NodeState{
		ID:         "new-node",
		ClusterID:  clusterID,
		Role:       role,
		Ordinal:    ordinal,
		VMID:       "vm-new",
		VMState:    "running",
		NodeName:   "k3s-prod-" + role + "-new",
		NodeIP:     "10.0.0.20",
		K3sVersion: f.cluster.K3sVersion,
		State:      "ready",
	}
	f.cluster.Nodes = append(f.cluster.Nodes, n)
	return n, nil
}

func (f *fakeReplaceReconcileStore) StartK3sNodeVM(context.Context, string) error { return nil }

func (f *fakeReplaceReconcileStore) DeleteK3sNode(_ context.Context, nodeID string) error {
	f.deleted = append(f.deleted, nodeID)
	for i := range f.cluster.Nodes {
		if f.cluster.Nodes[i].ID == nodeID {
			f.cluster.Nodes[i].State = "deleting"
		}
	}
	return nil
}

func (f *fakeReplaceReconcileStore) SyncK3sClusterState(context.Context, string) error {
	f.synced++
	return nil
}

func (f *fakeReplaceReconcileStore) CancelK3sNodeReplace(_ context.Context, _, nodeID, _ string) error {
	f.cancelled = append(f.cancelled, nodeID)
	for i := range f.cluster.Nodes {
		if f.cluster.Nodes[i].ID == nodeID {
			f.cluster.Nodes[i].ReplaceRequested = false
		}
	}
	return nil
}

func TestReconcileReplaceRequestedNodeZeroDowntime(t *testing.T) {
	store := &fakeReplaceReconcileStore{
		cluster: ClusterState{
			ID:                "c1",
			Name:              "prod",
			K3sVersion:        "v1.32.1+k3s1",
			ControlPlaneCount: 1,
			WorkerCount:       1,
			State:             "reconciling",
			KubeconfigYAML:    "fake",
			Nodes: []NodeState{
				{ID: "srv-0", ClusterID: "c1", Role: "server", Ordinal: 0, VMState: "running", NodeName: "k3s-prod-server-0", NodeIP: "10.0.0.10", K3sVersion: "v1.32.1+k3s1", State: "ready"},
				{ID: "wrk-0", ClusterID: "c1", Role: "agent", Ordinal: 0, VMState: "running", NodeName: "k3s-prod-agent-0", NodeIP: "10.0.0.11", K3sVersion: "v1.32.1+k3s1", State: "ready", ReplaceRequested: true},
			},
		},
	}
	probe := &fakeProbeClient{ready: true}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(probe)

	// Pass 1: surges a new worker before deleting the old one.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.provisioned) != 1 || store.provisioned[0].role != "agent" || store.provisioned[0].ordinal != 1 {
		t.Fatalf("expected surge agent ordinal 1, got %+v", store.provisioned)
	}
	if len(store.deleted) != 0 {
		t.Fatalf("must not delete old node before replacement is ready, deleted=%+v", store.deleted)
	}

	// Pass 2: replacement is ready, so old node is drained and deleted.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.deleted) != 1 || store.deleted[0] != "wrk-0" {
		t.Fatalf("expected wrk-0 to be deleted, got %+v", store.deleted)
	}
}

func TestReconcileReplacementFallsBackWhenQuotaExceeded(t *testing.T) {
	store := &fakeReplaceReconcileStore{
		provisionErr: catalog.ErrQuotaExceeded,
		cluster: ClusterState{
			ID: "c1", Name: "prod", K3sVersion: "v1.32.1+k3s1", ControlPlaneCount: 1, WorkerCount: 1,
			State: "reconciling", KubeconfigYAML: "fake",
			Nodes: []NodeState{
				{ID: "srv-0", ClusterID: "c1", Role: "server", Ordinal: 0, VMState: "running", NodeIP: "10.0.0.10", K3sVersion: "v1.32.1+k3s1", State: "ready"},
				{ID: "wrk-0", ClusterID: "c1", Role: "agent", Ordinal: 0, VMState: "running", NodeName: "k3s-prod-agent-0", NodeIP: "10.0.0.11", K3sVersion: "v1.32.1+k3s1", State: "ready", ReplaceRequested: true},
			},
		},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(&fakeProbeClient{ready: true})
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.deleted) != 1 || store.deleted[0] != "wrk-0" {
		t.Fatalf("expected quota fallback to drain/delete old worker first, deleted=%+v provisioned=%+v", store.deleted, store.provisioned)
	}
}

func TestReconcileSoleServerQuotaBlocksAndCancelsReplacement(t *testing.T) {
	store := &fakeReplaceReconcileStore{
		provisionErr: catalog.ErrQuotaExceeded,
		cluster: ClusterState{
			ID: "c1", Name: "prod", K3sVersion: "v1.32.1+k3s1", ControlPlaneCount: 1, WorkerCount: 0,
			State: "reconciling", KubeconfigYAML: "fake",
			Nodes: []NodeState{
				{ID: "srv-0", ClusterID: "c1", Role: "server", Ordinal: 0, VMState: "running", NodeIP: "10.0.0.10", K3sVersion: "v1.32.1+k3s1", State: "ready", ReplaceRequested: true},
			},
		},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(&fakeProbeClient{ready: true})
	err = rec.ReconcileOnce(context.Background())
	if !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("expected quota error, got %v", err)
	}
	if len(store.cancelled) != 1 || store.cancelled[0] != "srv-0" {
		t.Fatalf("expected replacement cancellation, got %+v", store.cancelled)
	}
	if len(store.deleted) != 0 {
		t.Fatalf("must not delete sole control plane, deleted=%+v", store.deleted)
	}
}

func TestPickAutoHealTarget(t *testing.T) {
	serverErr := UnhealthyNode{NodeID: "srv-0", NodeName: "srv-0", Role: "server", Reason: "NotReady"}
	workerErr := UnhealthyNode{NodeID: "wrk-0", NodeName: "wrk-0", Role: "agent", Reason: "VM error"}

	// Prefers workers over servers even in HA clusters.
	if got, ok := pickAutoHealTarget([]UnhealthyNode{serverErr, workerErr}, 3); !ok || got.NodeID != "wrk-0" {
		t.Fatalf("expected worker first, got %+v ok=%v", got, ok)
	}
	// Never auto-replaces sole control-plane server.
	if got, ok := pickAutoHealTarget([]UnhealthyNode{serverErr}, 1); ok {
		t.Fatalf("must not auto-replace sole control-plane server, got %+v", got)
	}
	// Allows control-plane auto-replace when cpCount >= 3.
	if got, ok := pickAutoHealTarget([]UnhealthyNode{serverErr}, 3); !ok || got.NodeID != "srv-0" {
		t.Fatalf("expected server auto-heal in 3-server cluster, got %+v ok=%v", got, ok)
	}
}

func TestAutoHealGuardsAndTrigger(t *testing.T) {
	now := time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC)
	recent := now.Add(-5 * time.Minute)
	old := now.Add(-20 * time.Minute)

	baseCluster := func() HealthClusterState {
		return HealthClusterState{
			ID:                "c1",
			Name:              "prod",
			State:             "ready",
			AutoHealEnabled:   true,
			ControlPlaneCount: 1,
			KubeconfigYAML:    "fake",
			Nodes: []HealthNodeState{
				{ID: "srv-0", Role: "server", Ordinal: 0, NodeName: "srv-0", NodeIP: "10.0.0.10", State: "ready", VMState: "running", CreatedAt: now.Add(-30 * time.Minute)},
				{ID: "wrk-0", Role: "agent", Ordinal: 0, NodeName: "wrk-0", NodeIP: "10.0.0.11", State: "ready", VMState: "running", CreatedAt: now.Add(-30 * time.Minute)},
			},
		}
	}
	runProbe := func(c HealthClusterState, apiReady bool) *fakeAutoHealStore {
		store := &fakeAutoHealStore{fakeHealthStore: fakeHealthStore{clusters: []HealthClusterState{c}}}
		probe := &fakeProbeClient{
			ready: apiReady,
			liveNodes: []NodeHealthStatus{
				{Name: "srv-0", InternalIP: "10.0.0.10", Ready: true},
				{Name: "wrk-0", InternalIP: "10.0.0.11", Ready: false},
			},
		}
		rec, err := NewReconciler(store)
		if err != nil {
			t.Fatal(err)
		}
		rec.SetUpgradeClient(probe)
		rec.SetHealthFailureThreshold(1)
		rec.SetAutoHealCooldown(15 * time.Minute)
		rec.now = func() time.Time { return now }
		if err := rec.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		return store
	}

	// Disabled auto-heal does not trigger.
	c := baseCluster()
	c.AutoHealEnabled = false
	if s := runProbe(c, true); len(s.healed) != 0 {
		t.Fatalf("expected no auto-heal when disabled, got %+v", s.healed)
	}

	// API server down does not trigger auto-heal.
	if s := runProbe(baseCluster(), false); len(s.healed) != 0 {
		t.Fatalf("expected no auto-heal when API unreachable, got %+v", s.healed)
	}

	// Cooldown suppresses auto-heal.
	c = baseCluster()
	c.LastHealedAt = &recent
	if s := runProbe(c, true); len(s.healed) != 0 {
		t.Fatalf("expected cooldown to suppress auto-heal, got %+v", s.healed)
	}

	// In-flight replace suppresses auto-heal.
	c = baseCluster()
	c.Nodes[1].ReplaceRequested = true
	if s := runProbe(c, true); len(s.healed) != 0 {
		t.Fatalf("expected in-flight replace to suppress auto-heal, got %+v", s.healed)
	}

	// Past cooldown triggers auto-heal for unhealthy worker.
	c = baseCluster()
	c.LastHealedAt = &old
	s := runProbe(c, true)
	if len(s.healed) != 1 || s.healed[0].nodeID != "wrk-0" || !strings.Contains(s.healed[0].reason, "NotReady") {
		t.Fatalf("expected auto-heal for wrk-0 NotReady, got %+v", s.healed)
	}
}
