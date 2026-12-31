package worker

import (
	"context"
	"errors"
	"time"
)

// SnapshotPolicyStore lists and executes due scheduled snapshot policies.
type SnapshotPolicyStore interface {
	ListDueSnapshotPolicies(ctx context.Context) ([]string, error)
	ExecuteSnapshotPolicy(ctx context.Context, policyID string) error
}

// SnapshotScheduler runs scheduled snapshot and retention passes on the leader.
type SnapshotScheduler struct {
	store SnapshotPolicyStore
}

func NewSnapshotScheduler(store SnapshotPolicyStore) (*SnapshotScheduler, error) {
	if store == nil {
		return nil, errors.New("snapshot scheduler requires a store")
	}
	return &SnapshotScheduler{store: store}, nil
}

func (s *SnapshotScheduler) ReconcileOnce(ctx context.Context) error {
	ids, err := s.store.ListDueSnapshotPolicies(ctx)
	if err != nil || len(ids) == 0 {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.store.ExecuteSnapshotPolicy(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *SnapshotScheduler) Run(ctx context.Context, interval time.Duration, onError func(error)) error {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	runTick := func() {
		tickCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		err := s.ReconcileOnce(tickCtx)
		if ctx.Err() == nil && onError != nil {
			onError(err)
		}
	}
	runTick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			runTick()
		}
	}
}
