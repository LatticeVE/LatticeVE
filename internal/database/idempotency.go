package database

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

// ReserveAPIIdempotencyKey inserts a pending idempotency key record if none
// exists (or the previous record has expired), otherwise returns the existing
// record with exists=true.
func (c *Catalog) ReserveAPIIdempotencyKey(ctx context.Context, scopeKey, key string, requestHash []byte, ttl time.Duration) (catalog.APIIdempotencyRecord, bool, error) {
	if strings.TrimSpace(scopeKey) == "" || strings.TrimSpace(key) == "" || len(requestHash) != sha256.Size || ttl <= 0 {
		return catalog.APIIdempotencyRecord{}, false, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.APIIdempotencyRecord{}, false, err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback(context.Background())
		}
	}()

	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.api_idempotency_keys
		WHERE scope_key = $1 AND idempotency_key = $2 AND expires_at <= clock_timestamp()`,
		scopeKey, key); err != nil {
		return catalog.APIIdempotencyRecord{}, false, err
	}

	tag, err := tx.Exec(ctx, `INSERT INTO latticeve.api_idempotency_keys
		(scope_key, idempotency_key, request_hash, expires_at)
		VALUES ($1, $2, $3, clock_timestamp() + make_interval(secs => $4::double precision))
		ON CONFLICT (scope_key, idempotency_key) DO NOTHING`,
		scopeKey, key, requestHash, ttl.Seconds())
	if err != nil {
		return catalog.APIIdempotencyRecord{}, false, err
	}
	if tag.RowsAffected() == 1 {
		if err := tx.Commit(ctx); err != nil {
			return catalog.APIIdempotencyRecord{}, false, err
		}
		tx = nil
		return catalog.APIIdempotencyRecord{}, false, nil
	}

	var rec catalog.APIIdempotencyRecord
	var statusCode *int
	var body []byte
	err = tx.QueryRow(ctx, `SELECT request_hash, status_code, response_body
		FROM latticeve.api_idempotency_keys
		WHERE scope_key = $1 AND idempotency_key = $2`,
		scopeKey, key).Scan(&rec.RequestHash, &statusCode, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		// Expired/deleted concurrently; caller can retry.
		return catalog.APIIdempotencyRecord{}, false, catalog.ErrConflict
	}
	if err != nil {
		return catalog.APIIdempotencyRecord{}, false, err
	}
	if statusCode != nil {
		rec.Completed = true
		rec.StatusCode = *statusCode
		rec.ResponseBody = body
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.APIIdempotencyRecord{}, false, err
	}
	tx = nil
	return rec, true, nil
}

// CompleteAPIIdempotencyKey persists the successful HTTP response for replay.
func (c *Catalog) CompleteAPIIdempotencyKey(ctx context.Context, scopeKey, key string, statusCode int, responseBody []byte) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.api_idempotency_keys
		SET status_code = $3, response_body = $4
		WHERE scope_key = $1 AND idempotency_key = $2`,
		scopeKey, key, statusCode, responseBody)
	return err
}

// ReleaseAPIIdempotencyKey deletes a pending record so a failed request can be retried.
func (c *Catalog) ReleaseAPIIdempotencyKey(ctx context.Context, scopeKey, key string) error {
	_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.api_idempotency_keys
		WHERE scope_key = $1 AND idempotency_key = $2`,
		scopeKey, key)
	return err
}
