package database

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) AcquireOrRenewLease(ctx context.Context, leaseName, holderID string, ttl time.Duration) (int64, bool, error) {
	if !utf8.ValidString(leaseName) || strings.TrimSpace(leaseName) == "" || len(leaseName) > 128 ||
		!utf8.ValidString(holderID) || strings.TrimSpace(holderID) == "" || len(holderID) > 256 ||
		ttl < 3*time.Second || ttl > time.Hour {
		return 0, false, catalog.ErrInvalidSpecification
	}
	var token int64
	err := c.pool.QueryRow(ctx, `INSERT INTO latticeve.controller_leases (lease_name, holder_id, fencing_token, lease_until)
		VALUES ($1, $2, 1, clock_timestamp() + make_interval(secs => $3::double precision))
		ON CONFLICT (lease_name) DO UPDATE SET
			holder_id = EXCLUDED.holder_id,
			fencing_token = CASE
				WHEN latticeve.controller_leases.holder_id = EXCLUDED.holder_id THEN latticeve.controller_leases.fencing_token
				ELSE latticeve.controller_leases.fencing_token + 1
			END,
			lease_until = EXCLUDED.lease_until,
			acquired_at = CASE
				WHEN latticeve.controller_leases.holder_id = EXCLUDED.holder_id THEN latticeve.controller_leases.acquired_at
				ELSE clock_timestamp()
			END,
			updated_at = clock_timestamp()
		WHERE latticeve.controller_leases.holder_id = EXCLUDED.holder_id
			OR latticeve.controller_leases.lease_until <= clock_timestamp()
		RETURNING fencing_token`,
		leaseName, holderID, ttl.Seconds()).Scan(&token)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return token, true, nil
}

func (c *Catalog) ReleaseLease(ctx context.Context, leaseName, holderID string) error {
	if strings.TrimSpace(leaseName) == "" || strings.TrimSpace(holderID) == "" {
		return nil
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.controller_leases
		SET lease_until = clock_timestamp() - interval '1 second', updated_at = clock_timestamp()
		WHERE lease_name = $1 AND holder_id = $2`, leaseName, holderID)
	return err
}
