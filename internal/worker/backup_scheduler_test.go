package worker

import (
	"context"
	"errors"
	"testing"
)

type fakeBackupPolicyStore struct {
	due  []string
	ran  []string
	errs map[string]error
}

func (f *fakeBackupPolicyStore) ListDueBackupPolicies(context.Context) ([]string, error) {
	return f.due, nil
}

func (f *fakeBackupPolicyStore) ExecuteBackupPolicy(_ context.Context, policyID string) error {
	f.ran = append(f.ran, policyID)
	return f.errs[policyID]
}

func TestBackupSchedulerReconcileOnce(t *testing.T) {
	store := &fakeBackupPolicyStore{
		due:  []string{"p1", "p2"},
		errs: map[string]error{"p1": errors.New("boom")},
	}
	sched, err := NewBackupScheduler(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("expected joined error from failing policy")
	}
	if len(store.ran) != 2 || store.ran[0] != "p1" || store.ran[1] != "p2" {
		t.Fatalf("expected both policies executed despite error, got %v", store.ran)
	}
}
