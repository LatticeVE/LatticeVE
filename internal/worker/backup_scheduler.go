package worker

import (
	"context"
	"errors"
	"time"
)

// BackupPolicyStore lists and executes due scheduled backup policies.
type BackupPolicyStore interface {
	ListDueBackupPolicies(ctx context.Context) ([]string, error)
	ExecuteBackupPolicy(ctx context.Context, policyID string) error
}

// BackupScheduler runs scheduled off-cluster backup and retention passes on the leader.
type BackupScheduler struct {
	store BackupPolicyStore
}

func NewBackupScheduler(store BackupPolicyStore) (*BackupScheduler, error) {
	if store == nil {
		return nil, errors.New("backup scheduler requires a store")
	}
	return &BackupScheduler{store: store}, nil
}

func (s *BackupScheduler) ReconcileOnce(ctx context.Context) error {
	ids, err := s.store.ListDueBackupPolicies(ctx)
	if err != nil || len(ids) == 0 {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.store.ExecuteBackupPolicy(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *BackupScheduler) Run(ctx context.Context, interval time.Duration, onError func(error)) error {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	runTick := func() {
		tickCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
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
