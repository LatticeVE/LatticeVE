package autoscale

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeAutoScaleStore struct {
	groups      []GroupState
	decisions   []string
	provisioned int
	deleted     []string
	started     []string
	quotaLimit  int
	failGroup   string
}

func (f *fakeAutoScaleStore) ListEnabledAutoScaleGroups(context.Context) ([]GroupState, error) {
	return f.groups, nil
}

func (f *fakeAutoScaleStore) RecordAutoScaleDecision(_ context.Context, _ string, newDesired int, action string, _ *float64) error {
	if action != "" {
		f.decisions = append(f.decisions, action)
		f.groups[0].DesiredMembers = newDesired
	}
	return nil
}

func (f *fakeAutoScaleStore) ProvisionAutoScaleMember(_ context.Context, group GroupState, _ int) (string, error) {
	if f.failGroup == group.ID {
		return "", errors.New("simulated group failure")
	}
	if f.quotaLimit > 0 && f.provisioned >= f.quotaLimit {
		return "", catalog.ErrQuotaExceeded
	}
	f.provisioned++
	return "00000000-0000-4000-8000-000000000999", nil
}

func (f *fakeAutoScaleStore) StartAutoScaleMemberVM(_ context.Context, _, vmID string) error {
	f.started = append(f.started, vmID)
	return nil
}

func (f *fakeAutoScaleStore) DeleteAutoScaleMemberVM(_ context.Context, _, vmID string) error {
	f.deleted = append(f.deleted, vmID)
	return nil
}

func TestAutoScaleReconcilerContinuesAfterGroupError(t *testing.T) {
	store := &fakeAutoScaleStore{
		failGroup: "bad",
		groups: []GroupState{
			{ID: "bad", ProjectID: "p1", Name: "bad", MinMembers: 1, MaxMembers: 1, DesiredMembers: 1, CooldownSeconds: 300, ScaleUpCPUPercent: 80, ScaleDownCPUPercent: 25},
			{ID: "good", ProjectID: "p2", Name: "good", MinMembers: 1, MaxMembers: 1, DesiredMembers: 1, CooldownSeconds: 300, ScaleUpCPUPercent: 80, ScaleDownCPUPercent: 25},
		},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("expected the failed group to be reported")
	}
	if store.provisioned != 1 {
		t.Fatalf("provisioned = %d, want the healthy group to be reconciled", store.provisioned)
	}
}

func TestAutoScaleReconciler(t *testing.T) {
	high := 90.0
	low := 15.0
	now := time.Unix(2000, 0)

	store := &fakeAutoScaleStore{
		groups: []GroupState{{
			ID: "g1", ProjectID: "p1", Name: "web",
			MinMembers: 1, MaxMembers: 3, DesiredMembers: 1,
			CooldownSeconds: 300, ScaleUpCPUPercent: 80, ScaleDownCPUPercent: 25,
			Members: []MemberState{{VMID: "vm-1", State: "running", CPUPercent: &high}},
		}},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.now = func() time.Time { return now }

	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.decisions) != 1 || store.decisions[0] != "scale_up" || store.provisioned != 1 {
		t.Fatalf("scale up failed: decisions=%v provisioned=%d", store.decisions, store.provisioned)
	}

	// Cooldown prevents immediate scale-down even if CPU drops.
	recent := now.Add(-60 * time.Second)
	store.groups[0].LastScaledAt = &recent
	store.groups[0].DesiredMembers = 2
	store.groups[0].Members = []MemberState{
		{VMID: "vm-1", State: "running", CPUPercent: &low},
		{VMID: "vm-2", State: "running", CPUPercent: &low},
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.decisions) != 1 {
		t.Fatalf("expected cooldown to suppress scale_down, got %v", store.decisions)
	}

	// After cooldown elapses, scales down and deletes newest member.
	expired := now.Add(-301 * time.Second)
	store.groups[0].LastScaledAt = &expired
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.decisions) != 2 || store.decisions[1] != "scale_down" || len(store.deleted) != 1 || store.deleted[0] != "vm-2" {
		t.Fatalf("scale down failed: decisions=%v deleted=%v", store.decisions, store.deleted)
	}
}
