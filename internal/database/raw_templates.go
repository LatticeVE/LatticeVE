package database

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

const maxProjectTemplates = 64

type queryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func templateQuotaRemaining(ctx context.Context, q queryRower, projectID, excludeTemplateID string) (bool, int64, error) {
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
			WHERE project_id=$1 AND id <> $2::uuid AND raw_size_bytes IS NOT NULL), 0)
		+ COALESCE((SELECT sum(size_bytes) FROM latticeve.isos
			WHERE project_id=$1 AND state <> 'deleted' AND raw_sha256 IS NOT NULL), 0)`, projectID, excludeTemplateID).Scan(&used)
	if err != nil {
		return false, 0, err
	}
	remaining := hardLimit - used
	if remaining < 0 {
		remaining = 0
	}
	return true, remaining, nil
}

// TemplateUploadLimit returns the remaining project storage_bytes quota for a
// project-owned template. A zero limit means no project quota is configured.
func (c *Catalog) TemplateUploadLimit(ctx context.Context, templateID string) (int64, error) {
	if !catalog.ValidUUID(templateID) {
		return 0, catalog.ErrInvalidSpecification
	}
	var projectID string
	err := c.pool.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.templates WHERE id=$1`, templateID).Scan(&projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, catalog.ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if projectID == "" {
		return 0, nil
	}
	hasLimit, remaining, err := templateQuotaRemaining(ctx, c.pool, projectID, templateID)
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

// TemplateValidationMeta returns the declared format, architecture, and
// optional K3s version for a template so importers can validate image bytes
// before publishing them to Secondary Storage.
func (c *Catalog) TemplateValidationMeta(ctx context.Context, templateID string) (catalog.TemplateValidationMeta, error) {
	if !catalog.ValidUUID(templateID) {
		return catalog.TemplateValidationMeta{}, catalog.ErrInvalidSpecification
	}
	var meta catalog.TemplateValidationMeta
	err := c.pool.QueryRow(ctx, `SELECT format, architecture, k3s_version FROM latticeve.templates WHERE id=$1`, templateID).
		Scan(&meta.Format, &meta.Architecture, &meta.K3sVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.TemplateValidationMeta{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.TemplateValidationMeta{}, err
	}
	return meta, nil
}

// RecordVerifiedRawTemplate is an internal transition for a trusted importer
// that has already verified the stored artifact. It does not inspect image bytes.
func (c *Catalog) RecordVerifiedRawTemplate(ctx context.Context, templateID string, sizeBytes int64, digest [sha256.Size]byte, sourceURL, sourceSHA256 string) error {
	sourceURL = strings.TrimSpace(sourceURL)
	sourceSHA256 = strings.ToLower(strings.TrimSpace(sourceSHA256))
	if !catalog.ValidUUID(templateID) || sizeBytes <= 0 || sizeBytes%512 != 0 || (sourceSHA256 != "" && len(sourceSHA256) != 64) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var unlockedProjectID string
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.templates WHERE id=$1`, templateID).Scan(&unlockedProjectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrInvalidState
	}
	if err != nil {
		return err
	}
	if unlockedProjectID != "" {
		var lockedProject string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.projects WHERE id=$1 FOR UPDATE`, unlockedProjectID).Scan(&lockedProject); err != nil {
			return err
		}
	}
	var projectID, state, existingSourceURL, existingSourceSHA256 string
	var existingSize int64
	var existingDigest []byte
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, ''), state, coalesce(raw_size_bytes, 0), coalesce(raw_sha256, decode('', 'hex')), source_url, source_sha256
		FROM latticeve.templates WHERE id=$1 FOR UPDATE`, templateID).Scan(&projectID, &state, &existingSize, &existingDigest, &existingSourceURL, &existingSourceSHA256)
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
		if existingSize != 0 || len(existingDigest) != 0 {
			return catalog.ErrInvalidState
		}
	case "ready":
		if existingSize != sizeBytes || len(existingDigest) != sha256.Size || !bytes.Equal(existingDigest, digest[:]) {
			return catalog.ErrInvalidState
		}
	default:
		return catalog.ErrInvalidState
	}
	if projectID != "" {
		hasLimit, remaining, err := templateQuotaRemaining(ctx, tx, projectID, templateID)
		if err != nil {
			return err
		}
		if hasLimit && sizeBytes > remaining {
			return catalog.ErrQuotaExceeded
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE latticeve.templates
		SET raw_size_bytes=$2,raw_sha256=$3,state='ready',import_error='',updated_at=clock_timestamp()
		WHERE id=$1`, templateID, sizeBytes, digest[:])
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return catalog.ErrInvalidState
	}
	return tx.Commit(ctx)
}
