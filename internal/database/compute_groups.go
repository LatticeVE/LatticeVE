package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/autoscale"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
)

func (c *Catalog) ListInstanceGroups(ctx context.Context, projectID string) ([]catalog.InstanceGroup, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT g.id, g.project_id, g.name, g.description,
		COALESCE(array_agg(m.vm_id::text) FILTER (WHERE m.vm_id IS NOT NULL), '{}'),
		g.created_at, g.updated_at
		FROM latticeve.instance_groups g
		LEFT JOIN latticeve.instance_group_members m ON m.instance_group_id = g.id
		WHERE g.project_id = $1
		GROUP BY g.id
		ORDER BY g.created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.InstanceGroup, 0)
	for rows.Next() {
		var item catalog.InstanceGroup
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.Description, &item.VMIDs, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		if item.VMIDs == nil {
			item.VMIDs = []string{}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateInstanceGroup(ctx context.Context, spec catalog.InstanceGroupSpec) (catalog.InstanceGroup, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || name == "" || len(name) > 128 {
		return catalog.InstanceGroup{}, catalog.ErrInvalidSpecification
	}
	var projExists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.projects WHERE id = $1)`, spec.ProjectID).Scan(&projExists); err != nil {
		return catalog.InstanceGroup{}, err
	}
	if !projExists {
		return catalog.InstanceGroup{}, catalog.ErrNotFound
	}
	id, err := newUUID()
	if err != nil {
		return catalog.InstanceGroup{}, err
	}
	var item catalog.InstanceGroup
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.instance_groups (id, project_id, name, description)
		VALUES ($1, $2, $3, $4)
		RETURNING id, project_id, name, description, created_at, updated_at`,
		id, spec.ProjectID, name, spec.Description).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.Description, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.InstanceGroup{}, catalog.ErrConflict
		}
		return catalog.InstanceGroup{}, err
	}
	item.VMIDs = []string{}
	return item, nil
}

func (c *Catalog) AddInstanceGroupVM(ctx context.Context, projectID, groupID, vmID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) || !catalog.ValidUUID(vmID) {
		return catalog.ErrInvalidSpecification
	}
	var ok bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.instance_groups WHERE id = $1 AND project_id = $2)
		AND EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE id = $3 AND project_id = $2 AND state <> 'deleted')`,
		groupID, projectID, vmID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return catalog.ErrNotFound
	}
	_, err := c.pool.Exec(ctx, `INSERT INTO latticeve.instance_group_members (instance_group_id, vm_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, groupID, vmID)
	return err
}

func (c *Catalog) RemoveInstanceGroupVM(ctx context.Context, projectID, groupID, vmID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) || !catalog.ValidUUID(vmID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.instance_group_members m
		USING latticeve.instance_groups g
		WHERE m.instance_group_id = g.id AND g.id = $1 AND g.project_id = $2 AND m.vm_id = $3`,
		groupID, projectID, vmID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) DeleteInstanceGroup(ctx context.Context, projectID, groupID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.instance_groups WHERE id = $1 AND project_id = $2`, groupID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListAffinityGroups(ctx context.Context, projectID string) ([]catalog.AffinityGroup, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT g.id, g.project_id, g.name, g.type, g.description,
		COALESCE(array_agg(m.vm_id::text) FILTER (WHERE m.vm_id IS NOT NULL), '{}'),
		g.created_at, g.updated_at
		FROM latticeve.affinity_groups g
		LEFT JOIN latticeve.affinity_group_members m ON m.affinity_group_id = g.id
		WHERE g.project_id = $1
		GROUP BY g.id
		ORDER BY g.created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.AffinityGroup, 0)
	for rows.Next() {
		var item catalog.AffinityGroup
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.Type, &item.Description, &item.VMIDs, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		if item.VMIDs == nil {
			item.VMIDs = []string{}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateAffinityGroup(ctx context.Context, spec catalog.AffinityGroupSpec) (catalog.AffinityGroup, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || name == "" || len(name) > 128 {
		return catalog.AffinityGroup{}, catalog.ErrInvalidSpecification
	}
	if spec.Type != "host_anti_affinity" && spec.Type != "host_affinity" {
		return catalog.AffinityGroup{}, fmt.Errorf("%w: type must be host_anti_affinity or host_affinity", catalog.ErrInvalidSpecification)
	}
	var projExists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.projects WHERE id = $1)`, spec.ProjectID).Scan(&projExists); err != nil {
		return catalog.AffinityGroup{}, err
	}
	if !projExists {
		return catalog.AffinityGroup{}, catalog.ErrNotFound
	}
	id, err := newUUID()
	if err != nil {
		return catalog.AffinityGroup{}, err
	}
	var item catalog.AffinityGroup
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.affinity_groups (id, project_id, name, type, description)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, project_id, name, type, description, created_at, updated_at`,
		id, spec.ProjectID, name, spec.Type, spec.Description).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.Type, &item.Description, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.AffinityGroup{}, catalog.ErrConflict
		}
		return catalog.AffinityGroup{}, err
	}
	item.VMIDs = []string{}
	return item, nil
}

func (c *Catalog) AddAffinityGroupVM(ctx context.Context, projectID, groupID, vmID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) || !catalog.ValidUUID(vmID) {
		return catalog.ErrInvalidSpecification
	}
	var ok bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.affinity_groups WHERE id = $1 AND project_id = $2)
		AND EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE id = $3 AND project_id = $2 AND state <> 'deleted')`,
		groupID, projectID, vmID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return catalog.ErrNotFound
	}
	_, err := c.pool.Exec(ctx, `INSERT INTO latticeve.affinity_group_members (affinity_group_id, vm_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, groupID, vmID)
	return err
}

func (c *Catalog) RemoveAffinityGroupVM(ctx context.Context, projectID, groupID, vmID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) || !catalog.ValidUUID(vmID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.affinity_group_members m
		USING latticeve.affinity_groups g
		WHERE m.affinity_group_id = g.id AND g.id = $1 AND g.project_id = $2 AND m.vm_id = $3`,
		groupID, projectID, vmID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) DeleteAffinityGroup(ctx context.Context, projectID, groupID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.affinity_groups WHERE id = $1 AND project_id = $2`, groupID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListAutoScaleGroups(ctx context.Context, projectID string) ([]catalog.AutoScaleGroup, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT g.id, g.project_id, g.name, g.template_id, g.offering_id, COALESCE(g.network_id::text, ''),
		COALESCE(g.storage_pool_id::text, ''),
		g.min_members, g.max_members, g.desired_members,
		COALESCE(array_agg(m.vm_id::text) FILTER (WHERE vm.id IS NOT NULL), '{}'),
		g.cooldown_seconds, g.scale_up_cpu_percent, g.scale_down_cpu_percent,
		g.last_avg_cpu_percent, g.last_scaled_at, g.last_scale_action,
		g.state, g.created_at, g.updated_at
		FROM latticeve.autoscale_groups g
		LEFT JOIN latticeve.autoscale_group_members m ON m.autoscale_group_id = g.id
		LEFT JOIN latticeve.virtual_machines vm ON vm.id = m.vm_id AND vm.state <> 'deleted'
		WHERE g.project_id = $1
		GROUP BY g.id
		ORDER BY g.created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.AutoScaleGroup, 0)
	for rows.Next() {
		var item catalog.AutoScaleGroup
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Name, &item.TemplateID, &item.OfferingID, &item.NetworkID,
			&item.StoragePoolID,
			&item.MinMembers, &item.MaxMembers, &item.DesiredMembers, &item.VMIDs,
			&item.CooldownSeconds, &item.ScaleUpCPUPercent, &item.ScaleDownCPUPercent,
			&item.LastAvgCPUPercent, &item.LastScaledAt, &item.LastScaleAction,
			&item.State, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		if item.VMIDs == nil {
			item.VMIDs = []string{}
		}
		item.CurrentMembers = len(item.VMIDs)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateAutoScaleGroup(ctx context.Context, spec catalog.AutoScaleGroupSpec) (catalog.AutoScaleGroup, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.TemplateID) || !catalog.ValidUUID(spec.OfferingID) || name == "" || len(name) > 128 {
		return catalog.AutoScaleGroup{}, catalog.ErrInvalidSpecification
	}
	minM := spec.MinMembers
	maxM := spec.MaxMembers
	if maxM == 0 {
		maxM = 3
	}
	desired := spec.DesiredMembers
	if desired == 0 {
		desired = minM
		if desired == 0 {
			desired = 1
		}
	}
	if minM < 0 {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: min_members (%d) must be >= 0", catalog.ErrInvalidSpecification, minM)
	}
	if maxM < minM {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: max_members (%d) must be >= min_members (%d)", catalog.ErrInvalidSpecification, maxM, minM)
	}
	if desired < minM || desired > maxM {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: desired_members (%d) must be between min_members (%d) and max_members (%d)", catalog.ErrInvalidSpecification, desired, minM, maxM)
	}
	cooldown := spec.CooldownSeconds
	if cooldown <= 0 {
		cooldown = 300
	}
	upCPU := spec.ScaleUpCPUPercent
	if upCPU <= 0 {
		upCPU = 80
	}
	downCPU := spec.ScaleDownCPUPercent
	if downCPU <= 0 {
		downCPU = 25
	}
	if upCPU > 100 {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: scale_up_cpu_percent (%d) must be <= 100", catalog.ErrInvalidSpecification, upCPU)
	}
	if downCPU >= upCPU {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: scale_down_cpu_percent (%d) must be less than scale_up_cpu_percent (%d)", catalog.ErrInvalidSpecification, downCPU, upCPU)
	}
	var netPtr *string
	if strings.TrimSpace(spec.NetworkID) != "" {
		if !catalog.ValidUUID(spec.NetworkID) {
			return catalog.AutoScaleGroup{}, catalog.ErrInvalidSpecification
		}
		n := spec.NetworkID
		netPtr = &n
	}
	var poolPtr *string
	if strings.TrimSpace(spec.StoragePoolID) != "" {
		if !catalog.ValidUUID(spec.StoragePoolID) {
			return catalog.AutoScaleGroup{}, catalog.ErrInvalidSpecification
		}
		p := spec.StoragePoolID
		poolPtr = &p
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	defer tx.Rollback(context.Background())

	var cpus, minCPUs int
	var memoryBytes, diskBytes, minMemoryBytes int64
	err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes, t.minimum_cpus, t.minimum_memory_bytes
		FROM latticeve.vm_offerings o CROSS JOIN latticeve.templates t
		WHERE o.id = $1 AND o.state = 'enabled' AND (o.project_id IS NULL OR o.project_id = $3)
			AND t.id = $2 AND t.state = 'ready' AND (t.project_id IS NULL OR t.project_id = $3)
		FOR SHARE OF o, t`, spec.OfferingID, spec.TemplateID, spec.ProjectID).
		Scan(&cpus, &memoryBytes, &diskBytes, &minCPUs, &minMemoryBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.AutoScaleGroup{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	if cpus < minCPUs {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: instance type provides %d vCPU(s), but template requires at least %d", catalog.ErrOfferingUnavailable, cpus, minCPUs)
	}
	if memoryBytes < minMemoryBytes {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: instance type provides %s memory, but template requires at least %s", catalog.ErrOfferingUnavailable, formatHumanBytes(memoryBytes), formatHumanBytes(minMemoryBytes))
	}
	if netPtr != nil {
		var netState string
		err = tx.QueryRow(ctx, `SELECT state FROM latticeve.networks WHERE id = $1 AND project_id = $2 FOR SHARE`, *netPtr, spec.ProjectID).Scan(&netState)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.AutoScaleGroup{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.AutoScaleGroup{}, err
		}
		if netState == "deleting" || netState == "error" {
			return catalog.AutoScaleGroup{}, catalog.ErrConflict
		}
	}
	if poolPtr != nil {
		var poolState string
		err = tx.QueryRow(ctx, `SELECT state FROM latticeve.storage_pools WHERE id = $1 FOR SHARE`, *poolPtr).Scan(&poolState)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.AutoScaleGroup{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.AutoScaleGroup{}, err
		}
		if poolState != "enabled" {
			return catalog.AutoScaleGroup{}, catalog.ErrConflict
		}
	}

	id, err := newUUID()
	if err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	var item catalog.AutoScaleGroup
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.autoscale_groups
		(id, project_id, name, template_id, offering_id, network_id, storage_pool_id, min_members, max_members, desired_members, cooldown_seconds, scale_up_cpu_percent, scale_down_cpu_percent, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'enabled')
		RETURNING id, project_id, name, template_id, offering_id, COALESCE(network_id::text, ''), COALESCE(storage_pool_id::text, ''), min_members, max_members, desired_members, cooldown_seconds, scale_up_cpu_percent, scale_down_cpu_percent, last_avg_cpu_percent, last_scaled_at, last_scale_action, state, created_at, updated_at`,
		id, spec.ProjectID, name, spec.TemplateID, spec.OfferingID, netPtr, poolPtr, minM, maxM, desired, cooldown, upCPU, downCPU).
		Scan(&item.ID, &item.ProjectID, &item.Name, &item.TemplateID, &item.OfferingID, &item.NetworkID, &item.StoragePoolID,
			&item.MinMembers, &item.MaxMembers, &item.DesiredMembers, &item.CooldownSeconds,
			&item.ScaleUpCPUPercent, &item.ScaleDownCPUPercent, &item.LastAvgCPUPercent, &item.LastScaledAt, &item.LastScaleAction, &item.State, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "23505" {
				return catalog.AutoScaleGroup{}, catalog.ErrConflict
			}
			if pgErr.Code == "23503" {
				return catalog.AutoScaleGroup{}, catalog.ErrNotFound
			}
		}
		return catalog.AutoScaleGroup{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	item.VMIDs = []string{}
	return item, nil
}

func (c *Catalog) ScaleAutoScaleGroup(ctx context.Context, projectID, groupID string, spec catalog.AutoScaleUpdateSpec) (catalog.AutoScaleGroup, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) {
		return catalog.AutoScaleGroup{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	defer tx.Rollback(context.Background())

	var cur catalog.AutoScaleGroup
	err = tx.QueryRow(ctx, `SELECT id, project_id, name, template_id, offering_id, COALESCE(network_id::text, ''), COALESCE(storage_pool_id::text, ''),
		min_members, max_members, desired_members, cooldown_seconds, scale_up_cpu_percent, scale_down_cpu_percent,
		last_avg_cpu_percent, last_scaled_at, last_scale_action, state, created_at, updated_at
		FROM latticeve.autoscale_groups WHERE id = $1 AND project_id = $2 FOR UPDATE`, groupID, projectID).
		Scan(&cur.ID, &cur.ProjectID, &cur.Name, &cur.TemplateID, &cur.OfferingID, &cur.NetworkID, &cur.StoragePoolID,
			&cur.MinMembers, &cur.MaxMembers, &cur.DesiredMembers, &cur.CooldownSeconds,
			&cur.ScaleUpCPUPercent, &cur.ScaleDownCPUPercent, &cur.LastAvgCPUPercent, &cur.LastScaledAt, &cur.LastScaleAction, &cur.State, &cur.CreatedAt, &cur.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.AutoScaleGroup{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	if spec.MinMembers != nil {
		cur.MinMembers = *spec.MinMembers
	}
	if spec.MaxMembers != nil {
		cur.MaxMembers = *spec.MaxMembers
	}
	if spec.DesiredMembers != nil {
		cur.DesiredMembers = *spec.DesiredMembers
	}
	if strings.TrimSpace(spec.State) != "" {
		if spec.State != "enabled" && spec.State != "disabled" {
			return catalog.AutoScaleGroup{}, fmt.Errorf("%w: state must be enabled or disabled", catalog.ErrInvalidSpecification)
		}
		cur.State = spec.State
	}
	if cur.MinMembers < 0 {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: min_members (%d) must be >= 0", catalog.ErrInvalidSpecification, cur.MinMembers)
	}
	if cur.MaxMembers < cur.MinMembers {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: max_members (%d) must be >= min_members (%d)", catalog.ErrInvalidSpecification, cur.MaxMembers, cur.MinMembers)
	}
	if cur.DesiredMembers < cur.MinMembers || cur.DesiredMembers > cur.MaxMembers {
		return catalog.AutoScaleGroup{}, fmt.Errorf("%w: desired_members (%d) must be between min_members (%d) and max_members (%d)", catalog.ErrInvalidSpecification, cur.DesiredMembers, cur.MinMembers, cur.MaxMembers)
	}
	err = tx.QueryRow(ctx, `UPDATE latticeve.autoscale_groups
		SET min_members = $3, max_members = $4, desired_members = $5, state = $6,
			last_scaled_at = clock_timestamp(), updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING updated_at, last_scaled_at`,
		groupID, projectID, cur.MinMembers, cur.MaxMembers, cur.DesiredMembers, cur.State).Scan(&cur.UpdatedAt, &cur.LastScaledAt)
	if err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.AutoScaleGroup{}, err
	}
	cur.VMIDs = []string{}
	return cur, nil
}

func (c *Catalog) DeleteAutoScaleGroup(ctx context.Context, projectID, groupID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(groupID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.autoscale_groups WHERE id = $1 AND project_id = $2`, groupID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListEnabledAutoScaleGroups(ctx context.Context) ([]autoscale.GroupState, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, name, template_id::text, offering_id::text,
		COALESCE(network_id::text, ''), COALESCE(storage_pool_id::text, ''),
		min_members, max_members, desired_members, cooldown_seconds, scale_up_cpu_percent, scale_down_cpu_percent, last_scaled_at
		FROM latticeve.autoscale_groups
		WHERE state = 'enabled'
		ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []autoscale.GroupState
	for rows.Next() {
		var g autoscale.GroupState
		if err := rows.Scan(&g.ID, &g.ProjectID, &g.Name, &g.TemplateID, &g.OfferingID,
			&g.NetworkID, &g.StoragePoolID,
			&g.MinMembers, &g.MaxMembers, &g.DesiredMembers, &g.CooldownSeconds,
			&g.ScaleUpCPUPercent, &g.ScaleDownCPUPercent, &g.LastScaledAt); err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range groups {
		mRows, err := c.pool.Query(ctx, `SELECT vm.id::text, vm.state,
			CASE WHEN m.observed_at > now() - interval '2 minutes' THEN m.cpu_percent ELSE NULL END,
			vm.created_at
			FROM latticeve.autoscale_group_members gm
			JOIN latticeve.virtual_machines vm ON vm.id = gm.vm_id
			LEFT JOIN latticeve.vm_metrics m ON m.vm_id = vm.id
			WHERE gm.autoscale_group_id = $1::uuid AND vm.state <> 'deleted'
			ORDER BY vm.created_at ASC, vm.id ASC`, groups[i].ID)
		if err != nil {
			return nil, err
		}
		for mRows.Next() {
			var ms autoscale.MemberState
			if err := mRows.Scan(&ms.VMID, &ms.State, &ms.CPUPercent, &ms.CreatedAt); err != nil {
				mRows.Close()
				return nil, err
			}
			groups[i].Members = append(groups[i].Members, ms)
		}
		if err := mRows.Err(); err != nil {
			mRows.Close()
			return nil, err
		}
		mRows.Close()
	}
	return groups, nil
}

func (c *Catalog) RecordAutoScaleDecision(ctx context.Context, groupID string, newDesired int, action string, avgCPU *float64) error {
	if action == "" {
		_, err := c.pool.Exec(ctx, `UPDATE latticeve.autoscale_groups SET last_avg_cpu_percent = $2, updated_at = now() WHERE id = $1::uuid AND state = 'enabled'`,
			groupID, avgCPU)
		return err
	}
	var projectID, groupName string
	err := c.pool.QueryRow(ctx, `UPDATE latticeve.autoscale_groups
		SET desired_members = $2, last_scaled_at = clock_timestamp(), last_scale_action = $3, last_avg_cpu_percent = $4, updated_at = now()
		WHERE id = $1::uuid AND state = 'enabled' AND $2 >= min_members AND $2 <= max_members
		RETURNING project_id::text, name`, groupID, newDesired, action, avgCPU).Scan(&projectID, &groupName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  "urn:latticeve:system",
		ActorSubject: "autoscale-reconciler",
		Category:     "compute",
		Action:       "autoscale." + action,
		ResourceType: "autoscale_group",
		ResourceID:   groupID,
		Level:        "info",
		Message:      fmt.Sprintf("%s desired_members=%d", groupName, newDesired),
	})
	return nil
}

func (c *Catalog) ProvisionAutoScaleMember(ctx context.Context, group autoscale.GroupState, index int) (string, error) {
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.Background())
	if err := lockProjectQuotaTx(ctx, tx, group.ProjectID); err != nil {
		return "", err
	}

	var cpus, minCPUs int
	var memoryBytes, diskBytes, minMemoryBytes int64
	var tplFormat string
	err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes, t.minimum_cpus, t.minimum_memory_bytes, t.format
		FROM latticeve.vm_offerings o CROSS JOIN latticeve.templates t
		WHERE o.id=$1::uuid AND o.state='enabled' AND (o.project_id IS NULL OR o.project_id=$3::uuid)
			AND t.id=$2::uuid AND t.state='ready' AND (t.project_id IS NULL OR t.project_id=$3::uuid) FOR SHARE OF o,t`,
		group.OfferingID, group.TemplateID, group.ProjectID).Scan(&cpus, &memoryBytes, &diskBytes, &minCPUs, &minMemoryBytes, &tplFormat)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if cpus < minCPUs || memoryBytes < minMemoryBytes {
		return "", catalog.ErrOfferingUnavailable
	}

	var usedInstances, usedCPUs, usedMemory int64
	if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(sum(cpus),0), COALESCE(sum(memory_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id=$1::uuid AND state <> 'deleted'`, group.ProjectID).
		Scan(&usedInstances, &usedCPUs, &usedMemory); err != nil {
		return "", err
	}
	usedDisk, err := storageUsedBytesTx(ctx, tx, group.ProjectID)
	if err != nil {
		return "", err
	}
	limits := make(map[string]int64)
	qRows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id=$1::uuid`, group.ProjectID)
	if err != nil {
		return "", err
	}
	for qRows.Next() {
		var res string
		var lim int64
		if err := qRows.Scan(&res, &lim); err != nil {
			qRows.Close()
			return "", err
		}
		limits[res] = lim
	}
	qRows.Close()
	if err := qRows.Err(); err != nil {
		return "", err
	}
	if quotaExceeded(limits, "instances", usedInstances, 1) || quotaExceeded(limits, "vcpus", usedCPUs, int64(cpus)) ||
		quotaExceeded(limits, "memory_bytes", usedMemory, memoryBytes) || quotaExceeded(limits, "storage_bytes", usedDisk, diskBytes) {
		return "", catalog.ErrQuotaExceeded
	}

	vmID, err := newUUID()
	if err != nil {
		return "", err
	}
	vmName := fmt.Sprintf("%s-%d-%s", group.Name, index, vmID[:6])
	if len(vmName) > 128 {
		vmName = vmName[:128]
	}

	var prefPool *string
	if catalog.ValidUUID(group.StoragePoolID) {
		p := group.StoragePoolID
		prefPool = &p
	}

	var netConfig string
	var portID, portMAC string
	if catalog.ValidUUID(group.NetworkID) {
		portID, err = newUUID()
		if err != nil {
			return "", err
		}
		portMAC = deterministicPortMAC("latticeve-vm-" + vmID)
	}

	runtime := "libvirt"
	if tplFormat == "firecracker_ext4" {
		runtime = "firecracker"
	}

	var desiredGen int64
	if err := tx.QueryRow(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, cpus, memory_bytes, root_disk_bytes, preferred_storage_pool_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING desired_generation`,
		vmID, group.ProjectID, vmName, group.TemplateID, group.OfferingID, runtime, cpus, memoryBytes, diskBytes, prefPool).Scan(&desiredGen); err != nil {
		return "", err
	}
	if portID != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address)
			VALUES ($1, $2, $3, 'vm', $4, $5::macaddr)`, portID, group.ProjectID, group.NetworkID, vmID, portMAC); err != nil {
			return "", err
		}
		if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, group.ProjectID, portID); err != nil {
			return "", err
		}
		alloc, err := allocateAutoPortIPsInTx(ctx, tx, group.ProjectID, group.NetworkID, portID, portMAC)
		if err != nil {
			return "", err
		}
		if alloc.IPv4 != "" || alloc.IPv6 != "" {
			netConfig = renderCloudInitNetworkConfig(portMAC, alloc)
			if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET cloud_init_network_config = $2 WHERE id = $1`, vmID, netConfig); err != nil {
				return "", err
			}
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.autoscale_group_members (autoscale_group_id, vm_id) VALUES ($1, $2)`, group.ID, vmID); err != nil {
		return "", err
	}
	reqPayload, _ := json.Marshal(map[string]string{"name": vmName, "autoscale_group_id": group.ID})
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{
		ProjectID:      group.ProjectID,
		ResourceID:     vmID,
		Action:         "create",
		IdempotencyKey: fmt.Sprintf("autoscale-%s-create-%s", group.ID, vmID),
		Request:        reqPayload,
	})
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation=$2 WHERE id=$1`, job.ID, desiredGen); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	c.notifyTaskQueued("")
	return vmID, nil
}

func (c *Catalog) StartAutoScaleMemberVM(ctx context.Context, projectID, vmID string) error {
	return c.queueAutoScaleVMAction(ctx, projectID, vmID, "start")
}

func (c *Catalog) DeleteAutoScaleMemberVM(ctx context.Context, projectID, vmID string) error {
	return c.queueAutoScaleVMAction(ctx, projectID, vmID, "delete")
}

func (c *Catalog) queueAutoScaleVMAction(ctx context.Context, projectID, vmID, action string) error {
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var currentState string
	var hostID string
	if err := tx.QueryRow(ctx, `SELECT state, coalesce(host_id::text, '') FROM latticeve.virtual_machines
		WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`, vmID, projectID).Scan(&currentState, &hostID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	switch action {
	case "start":
		if currentState != "stopped" {
			return nil
		}
	case "delete":
		if currentState == "deleted" || currentState == "deleting" {
			return nil
		}
	default:
		return catalog.ErrInvalidSpecification
	}

	pending, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return err
	}
	if pending {
		return tx.Commit(ctx)
	}

	if action == "delete" && currentState == "error" && hostID == "" {
		if err := releaseVMRootDiskReservationTx(ctx, tx, vmID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET state = 'deleting', updated_at = now()
			WHERE project_id = $2::uuid AND state <> 'deleting' AND (
				(owner_type = 'vm' AND owner_id = $1::uuid)
				OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1::uuid AND port_id IS NOT NULL)
			)`, vmID, projectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET port_id = NULL, updated_at = clock_timestamp()
			WHERE project_id = $2::uuid AND vm_id = $1::uuid AND port_id IS NOT NULL`, vmID, projectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes
			SET state = 'available', attached_vm_id = NULL, device_name = '', updated_at = clock_timestamp()
			WHERE project_id = $2::uuid AND attached_vm_id = $1::uuid AND state IN ('attached', 'attaching', 'detaching')`, vmID, projectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
			SET state = 'deleted', observed_generation = desired_generation, updated_at = now()
			WHERE id = $1::uuid AND project_id = $2::uuid`, vmID, projectID); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	newState := "provisioning"
	if action == "delete" {
		newState = "deleting"
	}
	var gen int64
	if err := tx.QueryRow(ctx, `UPDATE latticeve.virtual_machines
		SET state = $3, desired_generation = desired_generation + 1, updated_at = now()
		WHERE id = $1::uuid AND project_id = $2::uuid
		RETURNING desired_generation`, vmID, projectID, newState).Scan(&gen); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	reqPayload, _ := json.Marshal(map[string]string{"action": action})
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{
		ProjectID:      projectID,
		ResourceID:     vmID,
		Action:         action,
		IdempotencyKey: fmt.Sprintf("autoscale-%s-%s-%d-%d", action, vmID, gen, time.Now().UnixNano()),
		Request:        reqPayload,
	})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation=$2 WHERE id=$1`, job.ID, gen); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	c.notifyTaskQueued(hostID)
	return nil
}

const isoSelectColumns = `i.id::text, COALESCE(i.project_id::text, ''), i.name, i.url, i.os_type, i.architecture, i.firmware, i.tpm_enabled, i.bootable, i.size_bytes,
	COALESCE(encode(i.raw_sha256, 'hex'), ''), i.import_error, i.state,
	COALESCE(i.attached_vm_id::text, ''), i.created_at, i.updated_at, i.source_url, i.source_sha256`

const isoReturningColumns = `id::text, COALESCE(project_id::text, ''), name, url, os_type, architecture, firmware, tpm_enabled, bootable, size_bytes,
			COALESCE(encode(raw_sha256, 'hex'), ''), import_error, state, COALESCE(attached_vm_id::text, ''), created_at, updated_at, source_url, source_sha256`

func scanISO(row interface{ Scan(...any) error }) (catalog.ISO, error) {
	var item catalog.ISO
	err := row.Scan(&item.ID, &item.ProjectID, &item.Name, &item.URL, &item.OSType, &item.Architecture, &item.Firmware, &item.TPMEnabled, &item.Bootable,
		&item.SizeBytes, &item.RawSHA256, &item.ImportError, &item.State, &item.AttachedVMID,
		&item.CreatedAt, &item.UpdatedAt, &item.SourceURL, &item.SourceSHA256)
	if err == nil {
		item.Stored = item.RawSHA256 != ""
		item.Importing = item.State == "preparing" && strings.TrimSpace(item.SourceURL) != ""
	}
	return item, err
}

func (c *Catalog) ListISOs(ctx context.Context, projectID string) ([]catalog.ISO, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT i.id::text, COALESCE(i.project_id::text, ''), i.name, i.url, i.os_type, i.architecture, i.firmware, i.tpm_enabled, i.bootable, i.size_bytes,
			COALESCE(encode(i.raw_sha256, 'hex'), ''), i.import_error, i.state,
			CASE WHEN vm.project_id = $1 THEN COALESCE(i.attached_vm_id::text, '') ELSE '' END,
			i.created_at, i.updated_at, i.source_url, i.source_sha256
		FROM latticeve.isos i
		LEFT JOIN latticeve.virtual_machines vm ON vm.id = i.attached_vm_id
		WHERE (i.project_id = $1 OR i.project_id IS NULL) AND i.state <> 'deleted' ORDER BY i.created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.ISO, 0)
	for rows.Next() {
		item, err := scanISO(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateISO(ctx context.Context, spec catalog.ISOSpec) (catalog.ISO, error) {
	name := strings.TrimSpace(spec.Name)
	rawURL := strings.TrimSpace(spec.URL)
	sourceURL := strings.TrimSpace(spec.SourceURL)
	sourceSHA256 := strings.ToLower(strings.TrimSpace(spec.SourceSHA256))
	if !catalog.ValidUUID(spec.ProjectID) || name == "" || len([]rune(name)) > 128 || spec.SizeBytes < 0 {
		return catalog.ISO{}, catalog.ErrInvalidSpecification
	}
	if rawURL == "" && sourceURL == "" && !spec.UploadPending {
		return catalog.ISO{}, catalog.ErrInvalidSpecification
	}
	if rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return catalog.ISO{}, catalog.ErrInvalidSpecification
		}
	}
	if sourceURL != "" {
		if len(sourceURL) > 2048 || strings.ContainsRune(sourceURL, '\x00') {
			return catalog.ISO{}, catalog.ErrInvalidSpecification
		}
		parsed, err := url.Parse(sourceURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return catalog.ISO{}, catalog.ErrInvalidSpecification
		}
	}
	if sourceSHA256 != "" {
		if len(sourceSHA256) != 64 {
			return catalog.ISO{}, catalog.ErrInvalidSpecification
		}
		for _, ch := range sourceSHA256 {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
				return catalog.ISO{}, catalog.ErrInvalidSpecification
			}
		}
	}
	osType := strings.TrimSpace(spec.OSType)
	if osType == "" {
		osType = "linux"
	}
	arch := strings.ToLower(strings.TrimSpace(spec.Architecture))
	if arch == "" {
		arch = "amd64"
	}
	if arch != "amd64" && arch != "arm64" {
		return catalog.ISO{}, catalog.ErrInvalidSpecification
	}
	firmware := strings.ToLower(strings.TrimSpace(spec.Firmware))
	if firmware == "" {
		firmware = "bios"
	}
	if firmware != "bios" && firmware != "uefi" && firmware != "uefi_secure" {
		return catalog.ISO{}, fmt.Errorf("%w: firmware must be bios, uefi, or uefi_secure", catalog.ErrInvalidSpecification)
	}
	bootable := true
	if spec.Bootable != nil {
		bootable = *spec.Bootable
	}
	state := "ready"
	if sourceURL != "" || spec.UploadPending {
		state = "preparing"
	}
	id, err := newUUID()
	if err != nil {
		return catalog.ISO{}, err
	}
	item, err := scanISO(c.pool.QueryRow(ctx, `INSERT INTO latticeve.isos
		(id, project_id, name, url, source_url, source_sha256, os_type, architecture, firmware, tpm_enabled, bootable, size_bytes, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING `+isoReturningColumns,
		id, spec.ProjectID, name, rawURL, sourceURL, sourceSHA256, osType, arch, firmware, spec.TPMEnabled, bootable, spec.SizeBytes, state))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.ISO{}, catalog.ErrConflict
		}
		return catalog.ISO{}, err
	}
	return item, nil
}

func (c *Catalog) AttachISO(ctx context.Context, projectID, isoID, vmID string) (catalog.ISO, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(isoID) || !catalog.ValidUUID(vmID) {
		return catalog.ISO{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.ISO{}, err
	}
	defer tx.Rollback(context.Background())

	var vmRuntime, prevISOID string
	err = tx.QueryRow(ctx, `SELECT runtime, coalesce(iso_id::text, '') FROM latticeve.virtual_machines
		WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting', 'deleted') FOR UPDATE`, vmID, projectID).Scan(&vmRuntime, &prevISOID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ISO{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.ISO{}, err
	}
	if vmRuntime == "firecracker" {
		return catalog.ISO{}, fmt.Errorf("%w: ISOs cannot be attached to Firecracker VMs (KVM/libvirt required)", catalog.ErrConflict)
	}
	item, err := scanISO(tx.QueryRow(ctx, `UPDATE latticeve.isos
		SET attached_vm_id = $3, updated_at = now()
		WHERE id = $1 AND (project_id = $2 OR project_id IS NULL) AND state = 'ready'
			AND raw_sha256 IS NOT NULL AND (attached_vm_id IS NULL OR attached_vm_id = $3)
		RETURNING `+isoReturningColumns,
		isoID, projectID, vmID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ISO{}, fmt.Errorf("%w: ISO must be ready in secondary storage and not already attached to another VM", catalog.ErrConflict)
	}
	if err != nil {
		return catalog.ISO{}, err
	}
	if prevISOID != "" && prevISOID != isoID {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.isos SET attached_vm_id = NULL, updated_at = now()
			WHERE id = $1 AND attached_vm_id = $2`, prevISOID, vmID); err != nil {
			return catalog.ISO{}, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET iso_id = $1, updated_at = now() WHERE id = $2 AND project_id = $3`,
		isoID, vmID, projectID); err != nil {
		return catalog.ISO{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.ISO{}, err
	}
	return item, nil
}

func (c *Catalog) DetachISO(ctx context.Context, projectID, isoID string) (catalog.ISO, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(isoID) {
		return catalog.ISO{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.ISO{}, err
	}
	defer tx.Rollback(context.Background())

	var isoProjectID string
	err = tx.QueryRow(ctx, `SELECT coalesce(project_id::text, '') FROM latticeve.isos
		WHERE id = $1 AND state <> 'deleted' FOR UPDATE`, isoID).Scan(&isoProjectID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && isoProjectID != "" && isoProjectID != projectID) {
		return catalog.ISO{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.ISO{}, err
	}
	var vmID, vmState string
	err = tx.QueryRow(ctx, `SELECT id::text, state FROM latticeve.virtual_machines
		WHERE project_id = $2 AND state <> 'deleted'
			AND (iso_id = $1 OR id = (SELECT attached_vm_id FROM latticeve.isos WHERE id = $1))
		ORDER BY (iso_id = $1) DESC LIMIT 1 FOR UPDATE`, isoID, projectID).Scan(&vmID, &vmState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ISO{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.ISO{}, err
	}
	if err := ensureVMISOStableTx(ctx, tx, projectID, vmID, vmState); err != nil {
		return catalog.ISO{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET iso_id = NULL, updated_at = now()
		WHERE id = $1 AND project_id = $2`, vmID, projectID); err != nil {
		return catalog.ISO{}, err
	}
	item, err := scanISO(tx.QueryRow(ctx, `UPDATE latticeve.isos
		SET attached_vm_id = NULL, updated_at = now()
		WHERE id = $1
		RETURNING `+isoReturningColumns,
		isoID))
	if err != nil {
		return catalog.ISO{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.ISO{}, err
	}
	return item, nil
}

func (c *Catalog) DetachVMISO(ctx context.Context, projectID, vmID string) (catalog.VM, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
		return catalog.VM{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VM{}, err
	}
	defer tx.Rollback(context.Background())

	var prevISOID, vmState string
	err = tx.QueryRow(ctx, `SELECT coalesce(iso_id::text, ''), state FROM latticeve.virtual_machines
		WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting', 'deleted') FOR UPDATE`, vmID, projectID).Scan(&prevISOID, &vmState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VM{}, err
	}
	if err := ensureVMISOStableTx(ctx, tx, projectID, vmID, vmState); err != nil {
		return catalog.VM{}, err
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `UPDATE latticeve.virtual_machines
		SET iso_id = NULL, updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING `+vmColumns, vmID, projectID))
	if err != nil {
		return catalog.VM{}, err
	}
	if prevISOID != "" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.isos SET attached_vm_id = NULL, updated_at = now()
			WHERE id = $1 AND attached_vm_id = $2`, prevISOID, vmID); err != nil {
			return catalog.VM{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VM{}, err
	}
	return vm, nil
}

func ensureVMISOStableTx(ctx context.Context, tx pgx.Tx, projectID, vmID, vmState string) error {
	switch vmState {
	case "running", "stopped", "error":
	default:
		return fmt.Errorf("%w: cannot detach ISO while VM is in state %q", catalog.ErrConflict, vmState)
	}
	var migrating bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.jobs
		WHERE project_id = $1 AND resource_type = 'vm' AND resource_id = $2
			AND action = 'migrate' AND status IN ('queued', 'running')
	)`, projectID, vmID).Scan(&migrating); err != nil {
		return err
	}
	if migrating {
		return fmt.Errorf("%w: cannot detach ISO while VM migration is in progress", catalog.ErrConflict)
	}
	return nil
}

func (c *Catalog) DeleteISO(ctx context.Context, projectID, isoID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(isoID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.isos
		SET state = 'deleted', updated_at = now()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleted' AND attached_vm_id IS NULL
			AND NOT EXISTS (SELECT 1 FROM latticeve.virtual_machines vm WHERE vm.iso_id = $1 AND vm.state <> 'deleted')`, isoID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.isos WHERE id = $1 AND project_id = $2 AND state <> 'deleted')`, isoID, projectID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return catalog.ErrNotFound
	}
	return fmt.Errorf("%w: ISO is currently attached to a VM; detach it before deleting", catalog.ErrConflict)
}
