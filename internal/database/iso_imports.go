package database

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) ISOOwnedByProject(ctx context.Context, projectID, isoID string) (bool, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(isoID) {
		return false, catalog.ErrInvalidSpecification
	}
	var ok bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.isos
		WHERE id = $1 AND project_id = $2 AND state <> 'deleted'
	)`, isoID, projectID).Scan(&ok)
	return ok, err
}

func (c *Catalog) ListPendingISOImports(ctx context.Context) ([]catalog.ISOImport, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, coalesce(project_id::text, ''), source_url, source_sha256
		FROM latticeve.isos
		WHERE state = 'preparing' AND source_url <> ''
		ORDER BY updated_at, id LIMIT 16`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.ISOImport, 0)
	for rows.Next() {
		var item catalog.ISOImport
		if err := rows.Scan(&item.ISOID, &item.ProjectID, &item.SourceURL, &item.SourceSHA256); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) RecordISOImportError(ctx context.Context, isoID, sourceURL, sourceSHA256, message string) error {
	if !catalog.ValidUUID(isoID) {
		return catalog.ErrInvalidSpecification
	}
	sourceURL = strings.TrimSpace(sourceURL)
	sourceSHA256 = strings.ToLower(strings.TrimSpace(sourceSHA256))
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.isos
		SET state = 'error', import_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND state = 'preparing' AND source_url = $2 AND source_sha256 = $4`,
		isoID, sourceURL, sanitizeImportError(message), sourceSHA256)
	return err
}

func (c *Catalog) SetISOImportSource(ctx context.Context, projectID, isoID, sourceURL, sourceSHA256 string) (catalog.ISO, error) {
	sourceURL = strings.TrimSpace(sourceURL)
	sourceSHA256 = strings.ToLower(strings.TrimSpace(sourceSHA256))
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(isoID) || sourceURL == "" || len(sourceURL) > 2048 || strings.ContainsRune(sourceURL, '\x00') {
		return catalog.ISO{}, catalog.ErrInvalidSpecification
	}
	if sourceSHA256 != "" {
		decoded, err := hex.DecodeString(sourceSHA256)
		if err != nil || len(decoded) != 32 {
			return catalog.ISO{}, catalog.ErrInvalidSpecification
		}
	}
	item, err := scanISO(c.pool.QueryRow(ctx, `UPDATE latticeve.isos
		SET source_url = $3, source_sha256 = $4, import_error = '',
			state = 'preparing', raw_sha256 = NULL, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2
			AND (state IN ('preparing', 'error') OR (state = 'ready' AND raw_sha256 IS NULL))
		RETURNING id::text, COALESCE(project_id::text, ''), name, url, os_type, architecture, bootable, size_bytes,
			COALESCE(encode(raw_sha256, 'hex'), ''), import_error, state, COALESCE(attached_vm_id::text, ''), created_at, updated_at, source_url, source_sha256`,
		isoID, projectID, sourceURL, sourceSHA256))
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if lookupErr := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.isos WHERE id = $1 AND project_id = $2 AND state <> 'deleted')`, isoID, projectID).Scan(&exists); lookupErr != nil {
			return catalog.ISO{}, lookupErr
		}
		if !exists {
			return catalog.ISO{}, catalog.ErrNotFound
		}
		return catalog.ISO{}, catalog.ErrConflict
	}
	return item, err
}

func isoQuotaRemaining(ctx context.Context, q queryRower, projectID, excludeISOID string) (bool, int64, error) {
	var hardLimit int64
	err := q.QueryRow(ctx, `SELECT hard_limit FROM latticeve.project_quotas WHERE project_id=$1 AND resource='storage_bytes'`, projectID).Scan(&hardLimit)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	var used int64
	err = q.QueryRow(ctx, `SELECT
		COALESCE((SELECT sum(root_disk_bytes) FROM latticeve.virtual_machines WHERE project_id=$1 AND state <> 'deleted'), 0)
		+ COALESCE((SELECT sum(GREATEST(size_bytes, pending_size_bytes)) FROM latticeve.volumes WHERE project_id=$1 AND state <> 'deleted'), 0)
		+ COALESCE((SELECT sum(raw_size_bytes) FROM latticeve.templates
			WHERE project_id=$1 AND raw_size_bytes IS NOT NULL), 0)
		+ COALESCE((SELECT sum(size_bytes) FROM latticeve.isos
			WHERE project_id=$1 AND id <> $2::uuid AND state <> 'deleted' AND raw_sha256 IS NOT NULL), 0)`,
		projectID, excludeISOID).Scan(&used)
	if err != nil {
		return false, 0, err
	}
	remaining := hardLimit - used
	if remaining < 0 {
		remaining = 0
	}
	return true, remaining, nil
}

func (c *Catalog) ISOUploadLimit(ctx context.Context, isoID string) (int64, error) {
	if !catalog.ValidUUID(isoID) {
		return 0, catalog.ErrInvalidSpecification
	}
	var projectID string
	err := c.pool.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.isos WHERE id = $1 AND state <> 'deleted'`, isoID).Scan(&projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, catalog.ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if projectID == "" {
		return 0, nil
	}
	hasLimit, remaining, err := isoQuotaRemaining(ctx, c.pool, projectID, isoID)
	if err != nil {
		return 0, err
	}
	if !hasLimit {
		return 0, nil
	}
	if remaining <= 0 {
		return 0, catalog.ErrQuotaExceeded
	}
	return remaining, nil
}

func (c *Catalog) RecordVerifiedISO(ctx context.Context, isoID string, sizeBytes int64, digest [sha256.Size]byte, sourceURL, sourceSHA256 string) error {
	sourceURL = strings.TrimSpace(sourceURL)
	sourceSHA256 = strings.ToLower(strings.TrimSpace(sourceSHA256))
	if !catalog.ValidUUID(isoID) || sizeBytes <= 0 || (sourceSHA256 != "" && len(sourceSHA256) != 64) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var unlockedProjectID string
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.isos WHERE id = $1`, isoID).Scan(&unlockedProjectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrInvalidState
	}
	if err != nil {
		return err
	}
	if unlockedProjectID != "" {
		var locked string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.projects WHERE id = $1 FOR UPDATE`, unlockedProjectID).Scan(&locked); err != nil {
			return err
		}
	}
	var projectID, state, existingSourceURL, existingSourceSHA256 string
	var existingSize int64
	var existingDigest []byte
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, ''), state, size_bytes, coalesce(raw_sha256, decode('', 'hex')), source_url, source_sha256
		FROM latticeve.isos WHERE id = $1 FOR UPDATE`, isoID).Scan(&projectID, &state, &existingSize, &existingDigest, &existingSourceURL, &existingSourceSHA256)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrInvalidState
	}
	if err != nil {
		return err
	}
	if existingSourceURL != sourceURL || existingSourceSHA256 != sourceSHA256 {
		return catalog.ErrInvalidState
	}
	switch state {
	case "preparing":
	case "ready":
		if len(existingDigest) != 0 && (existingSize != sizeBytes || len(existingDigest) != sha256.Size || !bytes.Equal(existingDigest, digest[:])) {
			return catalog.ErrInvalidState
		}
	default:
		return catalog.ErrInvalidState
	}
	if projectID != "" {
		hasLimit, remaining, err := isoQuotaRemaining(ctx, tx, projectID, isoID)
		if err != nil {
			return err
		}
		if hasLimit && sizeBytes > remaining {
			return catalog.ErrQuotaExceeded
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.isos
		SET size_bytes = $2, raw_sha256 = $3, import_error = '', state = 'ready', updated_at = clock_timestamp()
		WHERE id = $1`, isoID, sizeBytes, digest[:]); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
