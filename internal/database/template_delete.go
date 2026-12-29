package database

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/catalog"
)

// DeleteTemplate removes an unused template row. Project-owned templates must
// be addressed with their owning project ID; global templates require an empty
// project ID. Referenced templates are rejected so the RESTRICT foreign keys
// remain authoritative.
func (c *Catalog) DeleteTemplate(ctx context.Context, projectID, templateID string) error {
	if !catalog.ValidUUID(templateID) || (projectID != "" && !catalog.ValidUUID(projectID)) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var owner string
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.templates WHERE id = $1 FOR UPDATE`, templateID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !strings.EqualFold(owner, projectID) {
		return catalog.ErrNotFound
	}

	var referenced bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE template_id = $1)
		OR EXISTS (SELECT 1 FROM latticeve.k3s_clusters WHERE template_id = $1)
		OR EXISTS (SELECT 1 FROM latticeve.autoscale_groups WHERE template_id = $1)
		OR EXISTS (SELECT 1 FROM latticeve.vm_root_disk_intents WHERE template_id = $1)`, templateID).Scan(&referenced); err != nil {
		return err
	}
	if referenced {
		return catalog.ErrConflict
	}

	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.templates WHERE id = $1`, templateID); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return catalog.ErrConflict
		}
		return mapConflict(err)
	}
	return tx.Commit(ctx)
}
