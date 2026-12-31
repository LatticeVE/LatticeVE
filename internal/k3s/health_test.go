package k3s

import (
	"context"
	"strings"
	"testing"
	"time"
)

type fakeHealthStore struct {
	clusters []HealthClusterState
	reports  []struct {
		id      string
		healthy bool
		reason  string
	}
}

func (f *fakeHealthStore) ListK3sClustersToReconcile(context.Context) ([]ClusterState, error) {
	return nil, nil
}
func (f *fakeHealthStore) ProvisionK3sNode(context.Context, string, string, int) (NodeState, error) {
	return NodeState{}, nil
}
func (f *fakeHealthStore) StartK3sNodeVM(context.Context, string) error  { return nil }
func (f *fakeHealthStore) DeleteK3sNode(context.Context, string) error   { return nil }
func (f *fakeHealthStore) SyncK3sClusterState(context.Context, string) error {
	return nil
}
func (f *fakeHealthStore) ListK3sClustersForHealthCheck(context.Context) ([]HealthClusterState, error) {
	return f.clusters, nil
}
func (f *fakeHealthStore) ReportK3sClusterHealth(_ context.Context, clusterID string, healthy bool, reason string) error {
	f.reports = append(f.reports, struct {
		id      string
		healthy bool
		reason  string
	}{clusterID, healthy, reason})
	for i := range f.clusters {
		if f.clusters[i].ID == clusterID {
			if healthy {
				f.clusters[i].State = "ready"
			} else {
				f.clusters[i].State = "degraded"
			}
		}
	}
	return nil
}

type fakeProbeClient struct {
	ready     bool
	liveNodes []NodeHealthStatus
}

func (f *fakeProbeClient) IsNodeReadyAtVersion(context.Context, string, string, string, string) (bool, error) {
	return f.ready, nil
}
func (f *fakeProbeClient) CordonAndDrainNode(context.Context, string, string, string) (bool, error) {
	return true, nil
}
func (f *fakeProbeClient) IsServerAPIReady(context.Context, string, string) (bool, error) {
	return f.ready, nil
}
func (f *fakeProbeClient) ListNodeHealth(context.Context, string) ([]NodeHealthStatus, error) {
	return f.liveNodes, nil
}

func TestK3sHealthProbeThresholdAndRecovery(t *testing.T) {
	store := &fakeHealthStore{
		clusters: []HealthClusterState{{
			ID: "c1", Name: "fc-k3s", State: "ready", KubeconfigYAML: "fake",
		}},
	}
	probe := &fakeProbeClient{ready: false}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(probe)

	// 1st and 2nd transient failures must not flip state.
	for i := 0; i < 2; i++ {
		if err := rec.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(store.reports) != 0 {
			t.Fatalf("unexpected report after %d failures: %+v", i+1, store.reports)
		}
	}

	// 3rd consecutive failure transitions ready -> degraded.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reports) != 1 || store.reports[0].healthy || store.clusters[0].State != "degraded" {
		t.Fatalf("after 3 failures: reports=%+v state=%s", store.reports, store.clusters[0].State)
	}

	// Recovery transitions degraded -> ready.
	probe.ready = true
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reports) != 2 || !store.reports[1].healthy || store.clusters[0].State != "ready" {
		t.Fatalf("after recovery: reports=%+v state=%s", store.reports, store.clusters[0].State)
	}
}

func TestK3sHealthProbeDetectsUnjoinedOrErroredWorkerNode(t *testing.T) {
	now := time.Date(2026, 12, 31, 21, 0, 0, 0, time.UTC)
	store := &fakeHealthStore{
		clusters: []HealthClusterState{{
			ID: "c1", Name: "fc-k3s", State: "ready", KubeconfigYAML: "fake",
			Nodes: []HealthNodeState{
				{ID: "n0", Role: "server", Ordinal: 0, NodeName: "k3s-fc-k3s-server-0", NodeIP: "192.168.1.200", State: "ready", VMState: "running", CreatedAt: now.Add(-30 * time.Minute)},
				{ID: "n1", Role: "agent", Ordinal: 0, NodeName: "k3s-fc-k3s-agent-0", NodeIP: "192.168.1.201", State: "ready", VMState: "running", CreatedAt: now.Add(-2 * time.Minute)},
			},
		}},
	}
	probe := &fakeProbeClient{
		ready: true,
		liveNodes: []NodeHealthStatus{
			{Name: "k3s-fc-k3s-server-0", InternalIP: "192.168.1.200", Ready: true},
		},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(probe)
	rec.SetHealthFailureThreshold(1)
	rec.now = func() time.Time { return now }

	// Within the 5-minute startup grace period, an unjoined worker must not degrade the cluster.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reports) != 0 {
		t.Fatalf("expected no degradation within grace period, got %+v", store.reports)
	}

	// Once past the grace period, the unjoined worker degrades the cluster with its name.
	rec.now = func() time.Time { return now.Add(10 * time.Minute) }
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reports) != 1 || store.reports[0].healthy || !strings.Contains(store.reports[0].reason, "k3s-fc-k3s-agent-0 (not joined)") {
		t.Fatalf("expected unjoined worker degradation, got %+v", store.reports)
	}

	// Once the worker joins and becomes Ready, the cluster recovers.
	probe.liveNodes = append(probe.liveNodes, NodeHealthStatus{Name: "k3s-fc-k3s-agent-0", InternalIP: "192.168.1.201", Ready: true})
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reports) != 2 || !store.reports[1].healthy || store.clusters[0].State != "ready" {
		t.Fatalf("expected recovery after worker joins, got reports=%+v state=%s", store.reports, store.clusters[0].State)
	}
}
