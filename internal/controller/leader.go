package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

type LeaseStore interface {
	AcquireOrRenewLease(ctx context.Context, leaseName, holderID string, ttl time.Duration) (int64, bool, error)
	ReleaseLease(ctx context.Context, leaseName, holderID string) error
}

// RunAsLeader participates in leader election for leaseName, invoking onLead
// only while holderID holds an active lease and canceling it immediately on
// lease loss or shutdown.
func RunAsLeader(ctx context.Context, store LeaseStore, leaseName, holderID string, ttl time.Duration, onLead func(context.Context), reportError func(error)) error {
	if store == nil || strings.TrimSpace(leaseName) == "" || strings.TrimSpace(holderID) == "" || ttl < 30*time.Millisecond || onLead == nil {
		return errors.New("leader election requires store, leaseName, holderID, >=30ms ttl, and onLead callback")
	}
	interval := ttl / 3
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}

	var leading bool
	var leadCancel context.CancelFunc
	var wg sync.WaitGroup

	stopLeading := func() {
		if !leading {
			return
		}
		leadCancel()
		wg.Wait()
		leading = false
		leadCancel = nil
	}

	defer func() {
		stopLeading()
		releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = store.ReleaseLease(releaseCtx, leaseName, holderID)
		cancel()
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		attemptCtx, cancel := context.WithTimeout(ctx, interval*2)
		_, acquired, err := store.AcquireOrRenewLease(attemptCtx, leaseName, holderID, ttl)
		cancel()

		if err != nil {
			if ctx.Err() == nil && reportError != nil {
				reportError(err)
			}
			stopLeading()
		} else if acquired && !leading {
			leadCtx, cancelLead := context.WithCancel(ctx)
			leadCancel = cancelLead
			leading = true
			wg.Add(1)
			go func(c context.Context) {
				defer wg.Done()
				onLead(c)
			}(leadCtx)
		} else if !acquired && leading {
			stopLeading()
		}

		select {
		case <-ctx.Done():
			stopLeading()
			return nil
		case <-ticker.C:
		}
	}
}
