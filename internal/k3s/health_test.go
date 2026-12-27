package k3s

import (
	"context"
	"testing"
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
	ready bool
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
