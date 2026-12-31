package database

import (
	"context"
	"errors"
	"time"
)

// WithK3sImageSyncLock serializes manual and periodic K3s image catalog syncs
// across controller replicas using a session-level PostgreSQL advisory lock.
func (c *Catalog) WithK3sImageSyncLock(ctx context.Context, fn func(context.Context) error) error {
	if c == nil || c.pool == nil || fn == nil {
		return errors.New("k3s image sync lock is not configured")
	}
	conn, err := c.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext('latticeve.k3s_image_sync'), 0)`); err != nil {
		_ = conn.Conn().Close(context.Background())
		return err
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var unlocked bool
		if err := conn.QueryRow(unlockCtx, `SELECT pg_advisory_unlock(hashtext('latticeve.k3s_image_sync'), 0)`).Scan(&unlocked); err != nil || !unlocked {
			// Never return a connection that may still own the session lock to the pool.
			_ = conn.Conn().Close(context.Background())
		}
	}()
	return fn(ctx)
}
