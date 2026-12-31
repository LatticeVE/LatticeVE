package controller

import (
	"context"
	"errors"
	"time"
)

type HostLivenessStore interface {
	MarkStaleHostsUnreachable(context.Context, time.Duration) (int64, error)
}

func RunHostLiveness(ctx context.Context, store HostLivenessStore, unreachableAfter time.Duration, reportError func(error)) error {
	if store == nil || unreachableAfter < 30*time.Second || unreachableAfter > time.Hour {
		return errors.New("host liveness requires a store and timeout between 30 seconds and one hour")
	}
	interval := unreachableAfter / 3
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := store.MarkStaleHostsUnreachable(checkCtx, unreachableAfter)
		cancel()
		if ctx.Err() == nil && reportError != nil {
			reportError(err)
		}
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
