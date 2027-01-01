package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

const k3sNodePoolColumns = `p.id::text, p.cluster_id::text, p.project_id::text, p.name, p.offering_id::text,
	p.architecture, coalesce(p.template_id::text, ''), coalesce(p.storage_pool_id::text, ''),
	p.desired_count,
	(SELECT count(*)::int FROM latticeve.k3s_nodes n WHERE n.node_pool_id = p.id AND n.state = 'ready') AS ready_count,
	p.autoscale_enabled, p.min_nodes, p.max_nodes, p.last_scaled_at, p.last_scale_reason,
	p.labels, p.taints, p.state, p.created_at, p.updated_at`

func scanK3sNodePool(row interface{ Scan(...any) error }) (catalog.K3sNodePool, error) {
	var p catalog.K3sNodePool
	var labelsRaw, taintsRaw []byte
	err := row.Scan(
		&p.ID, &p.ClusterID, &p.ProjectID, &p.Name, &p.OfferingID,
		&p.Architecture, &p.TemplateID, &p.StoragePoolID,
		&p.DesiredCount, &p.ReadyCount,
		&p.AutoscaleEnabled, &p.MinNodes, &p.MaxNodes, &p.LastScaledAt, &p.LastScaleReason,
		&labelsRaw, &taintsRaw, &p.State, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return p, err
	}
	if len(labelsRaw) > 0 {
		if err := json.Unmarshal(labelsRaw, &p.Labels); err != nil {
			return p, err
		}
		if len(p.Labels) == 0 {
			p.Labels = nil
		}
	}
	if len(taintsRaw) > 0 {
		if err := json.Unmarshal(taintsRaw, &p.Taints); err != nil {
			return p, err
		}
		if len(p.Taints) == 0 {
			p.Taints = nil
		}
	}
	return p, nil
}

func validateK3sNodePoolAutoscale(autoEnabled bool, desired, minN, maxN int) error {
	if desired < 0 || desired > 100 {
		return fmt.Errorf("%w: desired_count (%d) must be between 0 and 100", catalog.ErrInvalidSpecification, desired)
	}
	if minN < 0 || minN > 100 {
		return fmt.Errorf("%w: min_nodes (%d) must be between 0 and 100", catalog.ErrInvalidSpecification, minN)
	}
	if maxN < minN || maxN > 100 {
		return fmt.Errorf("%w: max_nodes (%d) must be between min_nodes (%d) and 100", catalog.ErrInvalidSpecification, maxN, minN)
	}
	if autoEnabled && (desired < minN || desired > maxN) {
		return fmt.Errorf("%w: desired_count (%d) must be between min_nodes (%d) and max_nodes (%d) when autoscaling is enabled", catalog.ErrInvalidSpecification, desired, minN, maxN)
	}
	return nil
}

type k3sPendingPoolCapacity struct {
	instances int64
	cpus      int64
	memory    int64
	disk      int64
}

func pendingK3sNodePoolCapacityTx(ctx context.Context, tx pgx.Tx, projectID string) (k3sPendingPoolCapacity, error) {
	rows, err := tx.Query(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes,
			GREATEST(0, p.desired_count - coalesce(n.active, 0))::bigint
		FROM latticeve.k3s_node_pools p
		JOIN latticeve.k3s_clusters c ON c.id = p.cluster_id AND c.project_id = $1::uuid
		JOIN latticeve.vm_offerings o ON o.id = p.offering_id
		LEFT JOIN (
			SELECT node_pool_id, count(*) AS active
			FROM latticeve.k3s_nodes
			WHERE state NOT IN ('deleted', 'deleting') AND node_pool_id IS NOT NULL
			GROUP BY node_pool_id
		) n ON n.node_pool_id = p.id
		WHERE p.project_id = $1::uuid AND p.state NOT IN ('deleted', 'deleting')`, projectID)
	if err != nil {
		return k3sPendingPoolCapacity{}, err
	}
	defer rows.Close()
	var total k3sPendingPoolCapacity
	for rows.Next() {
		var cpus int
		var mem, disk, poolPending int64
		if err := rows.Scan(&cpus, &mem, &disk, &poolPending); err != nil {
			return k3sPendingPoolCapacity{}, err
		}
		if poolPending <= 0 {
			continue
		}
		total.instances += poolPending
		total.cpus += poolPending * int64(cpus)
		total.memory += poolPending * mem
		total.disk += poolPending * disk
	}
	return total, rows.Err()
}

func (c *Catalog) ListK3sNodePools(ctx context.Context, projectID, clusterID string) ([]catalog.K3sNodePool, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return nil, catalog.ErrInvalidSpecification
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_clusters
		WHERE id = $2::uuid AND project_id = $1::uuid AND state <> 'deleted')`, projectID, clusterID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, catalog.ErrNotFound
	}
	rows, err := c.pool.Query(ctx, `SELECT `+k3sNodePoolColumns+`
		FROM latticeve.k3s_node_pools p
		WHERE p.project_id = $1::uuid AND p.cluster_id = $2::uuid AND p.state <> 'deleted'
		ORDER BY p.name ASC, p.id ASC`, projectID, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.K3sNodePool, 0)
	for rows.Next() {
		item, err := scanK3sNodePool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) GetK3sNodePool(ctx context.Context, projectID, clusterID, poolID string) (catalog.K3sNodePool, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(poolID) {
		return catalog.K3sNodePool{}, catalog.ErrInvalidSpecification
	}
	item, err := scanK3sNodePool(c.pool.QueryRow(ctx, `SELECT `+k3sNodePoolColumns+`
		FROM latticeve.k3s_node_pools p
		WHERE p.project_id = $1::uuid AND p.cluster_id = $2::uuid AND p.id = $3::uuid AND p.state <> 'deleted'`,
		projectID, clusterID, poolID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) CreateK3sNodePool(ctx context.Context, actor catalog.Principal, projectID, clusterID string, spec catalog.K3sNodePoolCreateSpec) (catalog.K3sNodePool, error) {
	name := strings.TrimSpace(spec.Name)
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(spec.OfferingID) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: project_id, cluster_id, and offering_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	if !k3s.ValidNodePoolName(name) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: node pool name must be a lowercase DNS label (1-63 chars)", catalog.ErrInvalidSpecification)
	}
	if spec.TemplateID != "" && !catalog.ValidUUID(spec.TemplateID) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: template_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if spec.StoragePoolID != "" && !catalog.ValidUUID(spec.StoragePoolID) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: storage_pool_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	arch := strings.TrimSpace(spec.Architecture)
	if arch != "" && arch != "amd64" && arch != "arm64" {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: architecture must be amd64 or arm64", catalog.ErrInvalidSpecification)
	}
	if err := k3s.ValidateNodePoolLabels(spec.Labels); err != nil {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: %v", catalog.ErrInvalidSpecification, err)
	}
	if err := k3s.ValidateNodeTaints(spec.Taints); err != nil {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: %v", catalog.ErrInvalidSpecification, err)
	}
	minN := 0
	if spec.MinNodes != nil {
		minN = *spec.MinNodes
	}
	maxN := 5
	if spec.MaxNodes != nil {
		maxN = *spec.MaxNodes
	} else if spec.DesiredCount > maxN {
		maxN = spec.DesiredCount
	}
	if err := validateK3sNodePoolAutoscale(spec.AutoscaleEnabled, spec.DesiredCount, minN, maxN); err != nil {
		return catalog.K3sNodePool{}, err
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.K3sNodePool{}, err
	}

	var clusterName, clusterRuntime, clusterArch, clusterVersion, clusterTemplateID, clusterNetworkID, clusterState string
	err = tx.QueryRow(ctx, `SELECT name, runtime, architecture, k3s_version, template_id::text, coalesce(network_id::text, ''), state
		FROM latticeve.k3s_clusters
		WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`, clusterID, projectID).
		Scan(&clusterName, &clusterRuntime, &clusterArch, &clusterVersion, &clusterTemplateID, &clusterNetworkID, &clusterState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: k3s cluster not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	if clusterState == "deleting" || clusterState == "deleted" {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: cannot add node pool while cluster is in state %q", catalog.ErrInvalidState, clusterState)
	}
	if arch == "" {
		arch = clusterArch
	}
	if arch == "" {
		arch = "amd64"
	}

	wantFormat := "raw"
	if clusterRuntime == "firecracker" {
		wantFormat = "firecracker_ext4"
	}
	resolvedTplID := strings.TrimSpace(spec.TemplateID)
	if resolvedTplID == "" {
		if clusterRuntime == "firecracker" && arch != clusterArch {
			tpl, resolveErr := resolveOfficialK3sTemplateRow(ctx, tx, clusterVersion, wantFormat, arch)
			if errors.Is(resolveErr, pgx.ErrNoRows) {
				return catalog.K3sNodePool{}, fmt.Errorf("%w: no ready official K3s image found for version %s (%s, %s)", catalog.ErrK3sImageUnavailable, clusterVersion, arch, wantFormat)
			}
			if resolveErr != nil {
				return catalog.K3sNodePool{}, resolveErr
			}
			resolvedTplID = tpl.ID
		} else if arch == clusterArch {
			resolvedTplID = clusterTemplateID
		} else {
			return catalog.K3sNodePool{}, fmt.Errorf("%w: template_id is required for %s node pools on a %s %s cluster", catalog.ErrInvalidSpecification, arch, clusterRuntime, clusterArch)
		}
	}

	var minCPUs int
	var minMem, rawSize int64
	var tplFormat, tplArch string
	err = tx.QueryRow(ctx, `SELECT minimum_cpus, minimum_memory_bytes, coalesce(raw_size_bytes, 0), format, architecture
		FROM latticeve.templates
		WHERE id = $1::uuid AND state = 'ready' AND (project_id IS NULL OR project_id = $2::uuid) FOR SHARE`,
		resolvedTplID, projectID).Scan(&minCPUs, &minMem, &rawSize, &tplFormat, &tplArch)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: template not found or not in ready state", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	if tplFormat != wantFormat {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: template format %q is incompatible with cluster runtime %q", catalog.ErrOfferingUnavailable, tplFormat, clusterRuntime)
	}
	if tplArch != "" && tplArch != arch {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: template architecture %q does not match node pool architecture %q", catalog.ErrOfferingUnavailable, tplArch, arch)
	}

	var offCPUs int
	var offMem, offDisk int64
	err = tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings
		WHERE id = $1::uuid AND state = 'enabled' AND (project_id IS NULL OR project_id = $2::uuid) FOR SHARE`,
		spec.OfferingID, projectID).Scan(&offCPUs, &offMem, &offDisk)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: instance type not found or disabled", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	if offCPUs < minCPUs {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: instance type provides %d vCPU(s), but template requires at least %d", catalog.ErrOfferingUnavailable, offCPUs, minCPUs)
	}
	if offMem < minMem {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: instance type provides %s memory, but template requires at least %s", catalog.ErrOfferingUnavailable, formatHumanBytes(offMem), formatHumanBytes(minMem))
	}
	if offDisk <= 0 || offDisk%512 != 0 || (rawSize > 0 && offDisk < rawSize) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: instance type root disk (%s) is incompatible with template %q", catalog.ErrOfferingUnavailable, formatHumanBytes(offDisk), resolvedTplID)
	}

	var poolStoragePtr *string
	if strings.TrimSpace(spec.StoragePoolID) != "" {
		var spState, spZoneID string
		err = tx.QueryRow(ctx, `SELECT state, coalesce(zone_id::text, '') FROM latticeve.storage_pools WHERE id = $1::uuid FOR SHARE`, spec.StoragePoolID).Scan(&spState, &spZoneID)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.K3sNodePool{}, fmt.Errorf("%w: storage pool not found", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.K3sNodePool{}, err
		}
		if spState != "enabled" {
			return catalog.K3sNodePool{}, fmt.Errorf("%w: storage pool is in state %q and must be enabled", catalog.ErrConflict, spState)
		}
		if clusterNetworkID != "" && spZoneID != "" {
			var netZoneID string
			if err := tx.QueryRow(ctx, `SELECT coalesce(zone_id::text, '') FROM latticeve.networks WHERE id = $1::uuid FOR SHARE`, clusterNetworkID).Scan(&netZoneID); err != nil {
				return catalog.K3sNodePool{}, err
			}
			if netZoneID != "" && !strings.EqualFold(netZoneID, spZoneID) {
				return catalog.K3sNodePool{}, fmt.Errorf("%w: storage pool belongs to a different zone than the cluster network", catalog.ErrConflict)
			}
		}
		s := spec.StoragePoolID
		poolStoragePtr = &s
	}

	if spec.DesiredCount > 0 {
		quotaState, err := lockK3sProjectQuotaTx(ctx, tx, projectID)
		if err != nil {
			return catalog.K3sNodePool{}, err
		}
		pending, err := pendingK3sNodePoolCapacityTx(ctx, tx, projectID)
		if err != nil {
			return catalog.K3sNodePool{}, err
		}
		n := int64(spec.DesiredCount)
		if err := quotaState.check(pending.instances+n, pending.cpus+n*int64(offCPUs), pending.memory+n*offMem, pending.disk+n*offDisk); err != nil {
			return catalog.K3sNodePool{}, err
		}
	}

	var tplPtr *string
	if strings.TrimSpace(spec.TemplateID) != "" {
		t := strings.TrimSpace(spec.TemplateID)
		tplPtr = &t
	}
	labels := spec.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	taints := spec.Taints
	if taints == nil {
		taints = []catalog.K3sNodeTaint{}
	}
	labelsJSON, err := json.Marshal(labels)
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	taintsJSON, err := json.Marshal(taints)
	if err != nil {
		return catalog.K3sNodePool{}, err
	}

	poolID, err := newUUID()
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	initialState := "reconciling"
	if spec.DesiredCount == 0 {
		initialState = "ready"
	}
	created, err := scanK3sNodePool(tx.QueryRow(ctx, `INSERT INTO latticeve.k3s_node_pools AS p
		(id, cluster_id, project_id, name, offering_id, architecture, template_id, storage_pool_id, desired_count, autoscale_enabled, min_nodes, max_nodes, labels, taints, state)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::uuid, $6, $7::uuid, $8::uuid, $9, $10, $11, $12, $13::jsonb, $14::jsonb, $15)
		RETURNING `+k3sNodePoolColumns,
		poolID, clusterID, projectID, name, spec.OfferingID, arch, tplPtr, poolStoragePtr,
		spec.DesiredCount, spec.AutoscaleEnabled, minN, maxN, labelsJSON, taintsJSON, initialState))
	if err != nil {
		return catalog.K3sNodePool{}, mapConflict(err)
	}

	nextClusterState := clusterState
	if spec.DesiredCount > 0 && (clusterState == "ready" || clusterState == "degraded") {
		nextClusterState = "reconciling"
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET state = $2, desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, clusterID, nextClusterState); err != nil {
		return catalog.K3sNodePool{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sNodePool{}, err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "k3s",
		Action:       "k3s.node_pool_create",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "info",
		Message:      fmt.Sprintf("%s created node pool %s (%s, desired=%d)", clusterName, created.Name, created.Architecture, created.DesiredCount),
	})
	return created, nil
}

func (c *Catalog) UpdateK3sNodePool(ctx context.Context, actor catalog.Principal, projectID, clusterID, poolID string, spec catalog.K3sNodePoolUpdateSpec) (catalog.K3sNodePool, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(poolID) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: project_id, cluster_id, and pool_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	if spec.DesiredCount == nil && spec.AutoscaleEnabled == nil && spec.MinNodes == nil && spec.MaxNodes == nil && !spec.LabelsSet && !spec.TaintsSet {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: at least one node pool field must be provided", catalog.ErrInvalidSpecification)
	}
	if spec.LabelsSet {
		if err := k3s.ValidateNodePoolLabels(spec.Labels); err != nil {
			return catalog.K3sNodePool{}, fmt.Errorf("%w: %v", catalog.ErrInvalidSpecification, err)
		}
	}
	if spec.TaintsSet {
		if err := k3s.ValidateNodeTaints(spec.Taints); err != nil {
			return catalog.K3sNodePool{}, fmt.Errorf("%w: %v", catalog.ErrInvalidSpecification, err)
		}
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.K3sNodePool{}, err
	}
	var clusterName, clusterState string
	err = tx.QueryRow(ctx, `SELECT name, state FROM latticeve.k3s_clusters
		WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`, clusterID, projectID).
		Scan(&clusterName, &clusterState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: k3s cluster not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	if clusterState == "deleting" || clusterState == "deleted" {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: cannot update node pool while cluster is in state %q", catalog.ErrInvalidState, clusterState)
	}

	cur, err := scanK3sNodePool(tx.QueryRow(ctx, `SELECT `+k3sNodePoolColumns+`
		FROM latticeve.k3s_node_pools p
		WHERE p.id = $1::uuid AND p.cluster_id = $2::uuid AND p.project_id = $3::uuid FOR UPDATE`,
		poolID, clusterID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: k3s node pool not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	if cur.State == "deleting" || cur.State == "deleted" {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: cannot update node pool in state %q", catalog.ErrInvalidState, cur.State)
	}

	desired := cur.DesiredCount
	if spec.DesiredCount != nil {
		desired = *spec.DesiredCount
	}
	autoEnabled := cur.AutoscaleEnabled
	if spec.AutoscaleEnabled != nil {
		autoEnabled = *spec.AutoscaleEnabled
	}
	minN := cur.MinNodes
	if spec.MinNodes != nil {
		minN = *spec.MinNodes
	}
	maxN := cur.MaxNodes
	if spec.MaxNodes != nil {
		maxN = *spec.MaxNodes
	}
	if err := validateK3sNodePoolAutoscale(autoEnabled, desired, minN, maxN); err != nil {
		return catalog.K3sNodePool{}, err
	}

	labels := cur.Labels
	if spec.LabelsSet {
		labels = spec.Labels
	}
	if labels == nil {
		labels = map[string]string{}
	}
	taints := cur.Taints
	if spec.TaintsSet {
		taints = spec.Taints
	}
	if taints == nil {
		taints = []catalog.K3sNodeTaint{}
	}
	labelsJSON, err := json.Marshal(labels)
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	taintsJSON, err := json.Marshal(taints)
	if err != nil {
		return catalog.K3sNodePool{}, err
	}

	if desired > cur.DesiredCount {
		var offCPUs int
		var offMem, offDisk int64
		if err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings WHERE id = $1::uuid`, cur.OfferingID).
			Scan(&offCPUs, &offMem, &offDisk); err != nil {
			return catalog.K3sNodePool{}, err
		}
		quotaState, err := lockK3sProjectQuotaTx(ctx, tx, projectID)
		if err != nil {
			return catalog.K3sNodePool{}, err
		}
		add := int64(desired - cur.DesiredCount)
		pending, err := pendingK3sNodePoolCapacityTx(ctx, tx, projectID)
		if err != nil {
			return catalog.K3sNodePool{}, err
		}
		if err := quotaState.check(pending.instances+add, pending.cpus+add*int64(offCPUs), pending.memory+add*offMem, pending.disk+add*offDisk); err != nil {
			return catalog.K3sNodePool{}, err
		}
	}

	prevLabels := cur.Labels
	if prevLabels == nil {
		prevLabels = map[string]string{}
	}
	prevTaints := cur.Taints
	if prevTaints == nil {
		prevTaints = []catalog.K3sNodeTaint{}
	}
	needsReconcile := desired != cur.DesiredCount || !reflect.DeepEqual(labels, prevLabels) || !reflect.DeepEqual(taints, prevTaints)
	nextPoolState := cur.State
	if needsReconcile {
		nextPoolState = "reconciling"
	}

	updated, err := scanK3sNodePool(tx.QueryRow(ctx, `UPDATE latticeve.k3s_node_pools AS p
		SET desired_count = $2, autoscale_enabled = $3, min_nodes = $4, max_nodes = $5,
			labels = $6::jsonb, taints = $7::jsonb, state = $8, updated_at = clock_timestamp()
		WHERE p.id = $1::uuid
		RETURNING `+k3sNodePoolColumns,
		poolID, desired, autoEnabled, minN, maxN, labelsJSON, taintsJSON, nextPoolState))
	if err != nil {
		return catalog.K3sNodePool{}, err
	}

	if needsReconcile {
		nextClusterState := clusterState
		if clusterState == "ready" || clusterState == "degraded" {
			nextClusterState = "reconciling"
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
			SET state = $2, desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE id = $1::uuid`, clusterID, nextClusterState); err != nil {
			return catalog.K3sNodePool{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sNodePool{}, err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "k3s",
		Action:       "k3s.node_pool_update",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "info",
		Message:      fmt.Sprintf("%s updated node pool %s (desired=%d)", clusterName, updated.Name, updated.DesiredCount),
	})
	return updated, nil
}

func (c *Catalog) DeleteK3sNodePool(ctx context.Context, actor catalog.Principal, projectID, clusterID, poolID string) (catalog.K3sNodePool, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(poolID) {
		return catalog.K3sNodePool{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.K3sNodePool{}, err
	}
	var clusterName, clusterState string
	err = tx.QueryRow(ctx, `SELECT name, state FROM latticeve.k3s_clusters
		WHERE id = $1::uuid AND project_id = $2::uuid FOR UPDATE`, clusterID, projectID).
		Scan(&clusterName, &clusterState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: k3s cluster not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNodePool{}, err
	}

	cur, err := scanK3sNodePool(tx.QueryRow(ctx, `SELECT `+k3sNodePoolColumns+`
		FROM latticeve.k3s_node_pools p
		WHERE p.id = $1::uuid AND p.cluster_id = $2::uuid AND p.project_id = $3::uuid FOR UPDATE`,
		poolID, clusterID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sNodePool{}, fmt.Errorf("%w: k3s node pool not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sNodePool{}, err
	}
	if cur.State == "deleting" || cur.State == "deleted" {
		if err := tx.Commit(ctx); err != nil {
			return catalog.K3sNodePool{}, err
		}
		return cur, nil
	}

	updated, err := scanK3sNodePool(tx.QueryRow(ctx, `UPDATE latticeve.k3s_node_pools AS p
		SET state = 'deleting', updated_at = clock_timestamp()
		WHERE p.id = $1::uuid
		RETURNING `+k3sNodePoolColumns, poolID))
	if err != nil {
		return catalog.K3sNodePool{}, err
	}

	nextClusterState := clusterState
	if clusterState == "ready" || clusterState == "degraded" {
		nextClusterState = "reconciling"
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET state = $2, desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, clusterID, nextClusterState); err != nil {
		return catalog.K3sNodePool{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.K3sNodePool{}, err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "k3s",
		Action:       "k3s.node_pool_delete",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "info",
		Message:      fmt.Sprintf("%s deleting node pool %s", clusterName, updated.Name),
	})
	return updated, nil
}

func (c *Catalog) ProvisionK3sPoolNode(ctx context.Context, clusterID, poolID string, ordinal int) (k3s.NodeState, error) {
	return c.provisionK3sNodeInternal(ctx, clusterID, "agent", poolID, ordinal)
}

func (c *Catalog) ListK3sNodePoolsForAutoscaling(ctx context.Context) ([]k3s.NodePoolAutoscaleState, error) {
	rows, err := c.pool.Query(ctx, `SELECT p.id::text, p.name, p.architecture, p.labels, p.taints, c.id::text, c.project_id::text, c.name, c.state,
			c.desired_generation, c.observed_generation, p.desired_count, p.autoscale_enabled, p.min_nodes, p.max_nodes,
			c.scale_up_cpu_percent, c.scale_down_cpu_percent, c.cooldown_seconds, p.last_scaled_at, c.kubeconfig_yaml
		FROM latticeve.k3s_node_pools p
		JOIN latticeve.k3s_clusters c ON c.id = p.cluster_id
		WHERE p.autoscale_enabled = true AND p.state = 'ready' AND c.state = 'ready'
		ORDER BY p.created_at ASC, p.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []k3s.NodePoolAutoscaleState
	for rows.Next() {
		var item k3s.NodePoolAutoscaleState
		var labelsRaw, taintsRaw []byte
		if err := rows.Scan(&item.PoolID, &item.PoolName, &item.Architecture, &labelsRaw, &taintsRaw,
			&item.Cluster.ID, &item.Cluster.ProjectID, &item.Cluster.Name, &item.Cluster.State,
			&item.Cluster.DesiredGeneration, &item.Cluster.ObservedGeneration,
			&item.Cluster.WorkerCount, &item.Cluster.AutoscaleEnabled,
			&item.Cluster.MinWorkers, &item.Cluster.MaxWorkers,
			&item.Cluster.ScaleUpCPUPercent, &item.Cluster.ScaleDownCPUPercent,
			&item.Cluster.CooldownSeconds, &item.Cluster.LastScaledAt, &item.Cluster.KubeconfigYAML); err != nil {
			return nil, err
		}
		if len(labelsRaw) > 0 {
			_ = json.Unmarshal(labelsRaw, &item.Labels)
		}
		if len(taintsRaw) > 0 {
			_ = json.Unmarshal(taintsRaw, &item.Taints)
		}
		if item.Cluster.KubeconfigYAML != "" {
			decrypted, err := c.decryptK3sText(ctx, item.Cluster.KubeconfigYAML)
			if err != nil {
				return nil, err
			}
			item.Cluster.KubeconfigYAML = decrypted
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		var nonRunning, cpuCount int
		var avgCPU float64
		if err := c.pool.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE n.state <> 'ready' OR vm.state <> 'running'),
			count(*) FILTER (WHERE vm.state = 'running' AND m.observed_at > now() - interval '2 minutes'),
			coalesce(avg(m.cpu_percent) FILTER (WHERE vm.state = 'running' AND m.observed_at > now() - interval '2 minutes'), 0)
			FROM latticeve.k3s_nodes n
			LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
			LEFT JOIN latticeve.vm_metrics m ON m.vm_id = vm.id
			WHERE n.node_pool_id = $1::uuid AND n.state <> 'deleted'`, out[i].PoolID).
			Scan(&nonRunning, &cpuCount, &avgCPU); err != nil {
			return nil, err
		}
		out[i].Cluster.AllNodesRunning = nonRunning == 0
		out[i].Cluster.HasWorkerMetrics = cpuCount > 0
		out[i].Cluster.AvgWorkerCPUPercent = avgCPU
	}
	return out, nil
}

func (c *Catalog) ApplyK3sNodePoolAutoscaleDecision(ctx context.Context, poolID string, newDesiredCount int, reason string) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var projectID, clusterID string
	err = tx.QueryRow(ctx, `SELECT project_id::text, cluster_id::text FROM latticeve.k3s_node_pools WHERE id = $1::uuid`, poolID).
		Scan(&projectID, &clusterID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	quotaState, err := lockK3sProjectQuotaTx(ctx, tx, projectID)
	if err != nil {
		return err
	}

	var name, offeringID, state, clusterState string
	var desiredCount, minNodes, maxNodes int
	var autoEnabled bool
	err = tx.QueryRow(ctx, `SELECT p.name, p.offering_id::text, p.state, c.state, p.autoscale_enabled, p.desired_count, p.min_nodes, p.max_nodes
		FROM latticeve.k3s_node_pools p
		JOIN latticeve.k3s_clusters c ON c.id = p.cluster_id
		WHERE p.id = $1::uuid FOR UPDATE OF p, c`, poolID).
		Scan(&name, &offeringID, &state, &clusterState, &autoEnabled, &desiredCount, &minNodes, &maxNodes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if state != "ready" || clusterState != "ready" || !autoEnabled || newDesiredCount < minNodes || newDesiredCount > maxNodes || newDesiredCount == desiredCount {
		return nil
	}
	if newDesiredCount > desiredCount {
		var cpus int
		var mem, disk int64
		if err := tx.QueryRow(ctx, `SELECT cpus, memory_bytes, root_disk_bytes FROM latticeve.vm_offerings WHERE id = $1::uuid`, offeringID).
			Scan(&cpus, &mem, &disk); err != nil {
			return err
		}
		nodes := int64(newDesiredCount - desiredCount)
		pending, err := pendingK3sNodePoolCapacityTx(ctx, tx, projectID)
		if err != nil {
			return err
		}
		if quotaState.exceeds(pending.instances+nodes, pending.cpus+nodes*int64(cpus), pending.memory+nodes*mem, pending.disk+nodes*disk) {
			return catalog.ErrQuotaExceeded
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE latticeve.k3s_node_pools
		SET desired_count = $2, state = 'reconciling', last_scaled_at = clock_timestamp(), last_scale_reason = $3, updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state = 'ready' AND autoscale_enabled = true`,
		poolID, newDesiredCount, reason)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET state = 'reconciling', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, clusterID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  "urn:latticeve:system",
		ActorSubject: "k3s-autoscaler",
		Category:     "k3s",
		Action:       "k3s.node_pool_autoscale",
		ResourceType: "k3s_cluster",
		ResourceID:   clusterID,
		Level:        "info",
		Message:      fmt.Sprintf("pool %s desired_count=%d (%s)", name, newDesiredCount, reason),
	})
	return nil
}
