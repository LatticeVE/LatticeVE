package observability

import (
	"context"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/database"
)

type fakeAlertEvalStore struct {
	hosts    []database.UnreachableHostInfo
	quotas   []database.QuotaPressureInfo
	clusters []database.DegradedK3sInfo
	opened   []catalog.AlertSpec
	resolved []string
	openKeys map[string][]string
}

func (f *fakeAlertEvalStore) ListUnreachableHostsForAlerts(context.Context) ([]database.UnreachableHostInfo, error) {
	return f.hosts, nil
}
func (f *fakeAlertEvalStore) ListQuotaPressureForAlerts(context.Context) ([]database.QuotaPressureInfo, error) {
	return f.quotas, nil
}
func (f *fakeAlertEvalStore) ListDegradedK3sClustersForAlerts(context.Context) ([]database.DegradedK3sInfo, error) {
	return f.clusters, nil
}
func (f *fakeAlertEvalStore) ListOpenAlertResourceIDs(_ context.Context, category, resourceType string) ([]string, error) {
	return f.openKeys[category+":"+resourceType], nil
}
func (f *fakeAlertEvalStore) EnsureOpenAlert(_ context.Context, spec catalog.AlertSpec) (catalog.Alert, bool, error) {
	f.opened = append(f.opened, spec)
	return catalog.Alert{Category: spec.Category, ResourceType: spec.ResourceType, ResourceID: spec.ResourceID}, true, nil
}
func (f *fakeAlertEvalStore) ResolveAlertsByKey(_ context.Context, category, resourceType, resourceID string) error {
	f.resolved = append(f.resolved, category+":"+resourceType+":"+resourceID)
	return nil
}

func TestAlertEvaluatorOpensAndResolves(t *testing.T) {
	store := &fakeAlertEvalStore{
		hosts:    []database.UnreachableHostInfo{{ID: "h1", Name: "kvm-1", ZoneID: "z1"}},
		quotas:   []database.QuotaPressureInfo{{ProjectID: "p1", ProjectName: "prod", Resource: "vcpus", Used: 96, Limit: 100}},
		clusters: []database.DegradedK3sInfo{{ID: "c1", Name: "k3s-1", LastError: "api timeout"}},
		openKeys: map[string][]string{
			"host:host": {"h-recovered"},
		},
	}
	ev, err := NewAlertEvaluator(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.EvaluateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.opened) != 3 {
		t.Fatalf("opened = %d, want 3", len(store.opened))
	}
	if len(store.resolved) != 1 || store.resolved[0] != "host:host:h-recovered" {
		t.Fatalf("resolved = %v, want [host:host:h-recovered]", store.resolved)
	}
}
