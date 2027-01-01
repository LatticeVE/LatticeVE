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
		EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE template_id = $1 AND state <> 'deleted')
		OR EXISTS (SELECT 1 FROM latticeve.k3s_clusters WHERE template_id = $1 AND state <> 'deleted')
		OR EXISTS (
			SELECT 1 FROM latticeve.k3s_node_pools p
			JOIN latticeve.k3s_clusters c ON c.id = p.cluster_id
			WHERE p.template_id = $1 AND p.state <> 'deleted' AND c.state <> 'deleted'
		)
		OR EXISTS (SELECT 1 FROM latticeve.autoscale_groups WHERE template_id = $1 AND state <> 'deleted')
		OR EXISTS (SELECT 1 FROM latticeve.vm_root_disk_intents WHERE template_id = $1 AND released_at IS NULL)`, templateID).Scan(&referenced); err != nil {
		return err
	}
	if referenced {
		return catalog.ErrConflict
	}

	for _, stmt := range []string{
		`DELETE FROM latticeve.vm_root_disk_intents WHERE template_id = $1 AND released_at IS NOT NULL`,
		`DELETE FROM latticeve.k3s_nodes WHERE cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE template_id = $1 AND state = 'deleted')`,
		`DELETE FROM latticeve.k3s_nodes WHERE (state = 'deleted' OR cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE state = 'deleted')) AND node_pool_id IN (SELECT id FROM latticeve.k3s_node_pools WHERE template_id = $1 AND (state = 'deleted' OR cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE state = 'deleted')))`,
		`DELETE FROM latticeve.k3s_node_pools WHERE template_id = $1 AND (state = 'deleted' OR cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE state = 'deleted'))`,
		`DELETE FROM latticeve.k3s_node_pools WHERE cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE template_id = $1 AND state = 'deleted')`,
		`DELETE FROM latticeve.k3s_clusters WHERE template_id = $1 AND state = 'deleted'`,
		`DELETE FROM latticeve.autoscale_groups WHERE template_id = $1 AND state = 'deleted'`,
		`DELETE FROM latticeve.vm_snapshots WHERE vm_id IN (SELECT id FROM latticeve.virtual_machines WHERE template_id = $1 AND state = 'deleted') AND state = 'deleted'`,
		`DELETE FROM latticeve.virtual_machines WHERE template_id = $1 AND state = 'deleted'`,
		`DELETE FROM latticeve.templates WHERE id = $1`,
	} {
		if _, err := tx.Exec(ctx, stmt, templateID); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return catalog.ErrConflict
			}
			return mapConflict(err)
		}
	}
	return tx.Commit(ctx)
}

// DeleteVMOffering removes an unused global (projectID == "") or project-private
// instance type. Active references from virtual_machines, k3s_clusters, or
// autoscale_groups are rejected with catalog.ErrConflict.
func (c *Catalog) DeleteVMOffering(ctx context.Context, projectID, offeringID string) error {
	if !catalog.ValidUUID(offeringID) || (projectID != "" && !catalog.ValidUUID(projectID)) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var owner string
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.vm_offerings WHERE id = $1 FOR UPDATE`, offeringID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !strings.EqualFold(owner, projectID)) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	var referenced bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE offering_id = $1 AND state <> 'deleted')
		OR EXISTS (SELECT 1 FROM latticeve.k3s_clusters WHERE (control_plane_offering_id = $1 OR worker_offering_id = $1) AND state <> 'deleted')
		OR EXISTS (
			SELECT 1 FROM latticeve.k3s_node_pools p
			JOIN latticeve.k3s_clusters c ON c.id = p.cluster_id
			WHERE p.offering_id = $1 AND p.state <> 'deleted' AND c.state <> 'deleted'
		)
		OR EXISTS (SELECT 1 FROM latticeve.autoscale_groups WHERE offering_id = $1 AND state <> 'deleted')`, offeringID).Scan(&referenced); err != nil {
		return err
	}
	if referenced {
		return catalog.ErrConflict
	}
	for _, stmt := range []string{
		`DELETE FROM latticeve.k3s_nodes WHERE cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE (control_plane_offering_id = $1 OR worker_offering_id = $1) AND state = 'deleted')`,
		`DELETE FROM latticeve.k3s_nodes WHERE (state = 'deleted' OR cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE state = 'deleted')) AND node_pool_id IN (SELECT id FROM latticeve.k3s_node_pools WHERE offering_id = $1 AND (state = 'deleted' OR cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE state = 'deleted')))`,
		`DELETE FROM latticeve.k3s_node_pools WHERE offering_id = $1 AND (state = 'deleted' OR cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE state = 'deleted'))`,
		`DELETE FROM latticeve.k3s_node_pools WHERE cluster_id IN (SELECT id FROM latticeve.k3s_clusters WHERE (control_plane_offering_id = $1 OR worker_offering_id = $1) AND state = 'deleted')`,
		`DELETE FROM latticeve.k3s_clusters WHERE (control_plane_offering_id = $1 OR worker_offering_id = $1) AND state = 'deleted'`,
		`DELETE FROM latticeve.autoscale_groups WHERE offering_id = $1 AND state = 'deleted'`,
		`DELETE FROM latticeve.vm_snapshots WHERE vm_id IN (SELECT id FROM latticeve.virtual_machines WHERE offering_id = $1 AND state = 'deleted') AND state = 'deleted'`,
		`DELETE FROM latticeve.vm_root_disk_intents WHERE vm_id IN (SELECT id FROM latticeve.virtual_machines WHERE offering_id = $1 AND state = 'deleted') AND released_at IS NOT NULL`,
		`DELETE FROM latticeve.virtual_machines WHERE offering_id = $1 AND state = 'deleted'`,
		`DELETE FROM latticeve.vm_offerings WHERE id = $1`,
	} {
		if _, err := tx.Exec(ctx, stmt, offeringID); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return catalog.ErrConflict
			}
			return mapConflict(err)
		}
	}
	return tx.Commit(ctx)
}

func (c *Catalog) DeleteProjectVMOffering(ctx context.Context, projectID, offeringID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(offeringID) {
		return catalog.ErrInvalidSpecification
	}
	return c.DeleteVMOffering(ctx, projectID, offeringID)
}

func (c *Catalog) DeleteProjectNetworkOffering(ctx context.Context, projectID, offeringID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(offeringID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var owner string
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.network_offerings WHERE id = $1 FOR UPDATE`, offeringID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !strings.EqualFold(owner, projectID)) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	var referenced bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.networks WHERE offering_id = $1)`, offeringID).Scan(&referenced); err != nil {
		return err
	}
	if referenced {
		return catalog.ErrConflict
	}
	if _, err := tx.Exec(ctx, `DELETE FROM latticeve.network_offerings WHERE id = $1`, offeringID); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return catalog.ErrConflict
		}
		return mapConflict(err)
	}
	return tx.Commit(ctx)
}
