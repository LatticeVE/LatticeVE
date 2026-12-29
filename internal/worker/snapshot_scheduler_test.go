package worker

import (
	"context"
	"errors"
	"testing"
)

type fakeSnapshotPolicyStore struct {
	due      []string
	executed []string
	failID   string
}

func (f *fakeSnapshotPolicyStore) ListDueSnapshotPolicies(context.Context) ([]string, error) {
	return f.due, nil
}

func (f *fakeSnapshotPolicyStore) ExecuteSnapshotPolicy(_ context.Context, policyID string) error {
	f.executed = append(f.executed, policyID)
	if policyID == f.failID {
		return errors.New("snapshot failed")
	}
	return nil
}

func TestSnapshotSchedulerReconcileOnce(t *testing.T) {
	store := &fakeSnapshotPolicyStore{
		due:    []string{"p1", "p2"},
		failID: "p1",
	}
	sched, err := NewSnapshotScheduler(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("expected error from p1")
	}
	if len(store.executed) != 2 || store.executed[0] != "p1" || store.executed[1] != "p2" {
		t.Fatalf("executed = %v, want [p1 p2]", store.executed)
	}
}
