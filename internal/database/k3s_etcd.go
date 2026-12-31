package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

const k3sEtcdSnapshotColumns = `id::text, cluster_id::text, project_id::text, name, description,
	k3s_version, control_plane_count, vm_snapshots, size_bytes, state, last_error, created_by_subject,
	created_at, updated_at`

func scanK3sEtcdSnapshot(row interface{ Scan(...any) error }) (catalog.K3sEtcdSnapshot, error) {
	var snap catalog.K3sEtcdSnapshot
	var membersRaw []byte
	err := row.Scan(&snap.ID, &snap.ClusterID, &snap.ProjectID, &snap.Name, &snap.Description,
		&snap.K3sVersion, &snap.ControlPlaneCount, &membersRaw, &snap.SizeBytes,
		&snap.State, &snap.LastError, &snap.CreatedBySubject, &snap.CreatedAt, &snap.UpdatedAt)
	if err != nil {
		return snap, err
	}
	if len(membersRaw) > 0 {
		_ = json.Unmarshal(membersRaw, &snap.VMSnapshots)
	}
	if snap.VMSnapshots == nil {
		snap.VMSnapshots = []catalog.K3sEtcdSnapshotMember{}
	}
	return snap, nil
}

func formatEtcdMemberSnapshotName(clusterName, snapName string, ordinal int) string {
	suffix := fmt.Sprintf("-s%d", ordinal)
	base := fmt.Sprintf("k3s-%s-%s", clusterName, snapName)
	maxBase := 128 - len([]rune(suffix))
	runes := []rune(base)
	if len(runes) > maxBase {
		base = string(runes[:maxBase])
	}
	return base + suffix
}

func (c *Catalog) refreshK3sEtcdSnapshotState(ctx context.Context, snap *catalog.K3sEtcdSnapshot) error {
	if snap == nil || snap.State == "deleted" || len(snap.VMSnapshots) == 0 {
		return nil
	}
	ids := make([]string, 0, len(snap.VMSnapshots))
	for _, m := range snap.VMSnapshots {
		if catalog.ValidUUID(m.VMSnapshotID) {
			ids = append(ids, m.VMSnapshotID)
		}
	}
	if len(ids) == 0 {
		return nil
	}

	rows, err := c.pool.Query(ctx, `SELECT id::text, state, size_bytes, error
		FROM latticeve.vm_snapshots
		WHERE project_id = $1 AND id = ANY($2::uuid[])`, snap.ProjectID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()

	type vmSnapRow struct {
		state string
		size  int64
		err   string
	}
	found := make(map[string]vmSnapRow, len(ids))
	for rows.Next() {
		var id string
		var r vmSnapRow
		if err := rows.Scan(&id, &r.state, &r.size, &r.err); err != nil {
			return err
		}
		found[id] = r
	}
	if err := rows.Err(); err != nil {
		return err
	}

	var totalSize int64
	var firstErr string
	allReady := true
	anyCreating := false
	anyReverting := false
	anyDeleting := false
	allDeleted := true

	for _, id := range ids {
		r, ok := found[id]
		if !ok || r.state == "deleted" {
			allReady = false
			continue
		}
		allDeleted = false
		totalSize += r.size
		switch r.state {
		case "ready":
		case "creating":
			allReady = false
			anyCreating = true
		case "reverting":
			allReady = false
			anyReverting = true
		case "deleting":
			allReady = false
			anyDeleting = true
		case "error":
			allReady = false
			if firstErr == "" {
				firstErr = r.err
				if firstErr == "" {
					firstErr = "control-plane VM snapshot failed"
				}
			}
		default:
			allReady = false
		}
	}

	nextState := snap.State
	nextErr := snap.LastError
	switch {
	case snap.State == "deleting":
		if allDeleted {
			nextState = "deleted"
			nextErr = ""
		} else if anyDeleting {
			nextState = "deleting"
		}
	case firstErr != "":
		nextState = "error"
		nextErr = firstErr
	case anyReverting:
		nextState = "restoring"
		nextErr = ""
	case anyCreating:
		nextState = "creating"
		nextErr = ""
	case allReady:
		nextState = "ready"
		nextErr = ""
	}

	if nextState != snap.State || totalSize != snap.SizeBytes || nextErr != snap.LastError {
		if _, err := c.pool.Exec(ctx, `UPDATE latticeve.k3s_etcd_snapshots
			SET state = $2, size_bytes = $3, last_error = $4, updated_at = clock_timestamp()
			WHERE id = $1`, snap.ID, nextState, totalSize, nextErr); err != nil {
			return err
		}
		snap.State = nextState
		snap.SizeBytes = totalSize
		snap.LastError = nextErr
	}
	return nil
}

func (c *Catalog) ListK3sEtcdSnapshots(ctx context.Context, projectID, clusterID string) ([]catalog.K3sEtcdSnapshot, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return nil, catalog.ErrInvalidSpecification
	}
	if _, err := c.GetK3sCluster(ctx, projectID, clusterID); err != nil {
		return nil, err
	}
	rows, err := c.pool.Query(ctx, `SELECT `+k3sEtcdSnapshotColumns+`
		FROM latticeve.k3s_etcd_snapshots
		WHERE project_id = $1 AND cluster_id = $2 AND state <> 'deleted'
		ORDER BY created_at DESC, id`, projectID, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]catalog.K3sEtcdSnapshot, 0)
	for rows.Next() {
		item, err := scanK3sEtcdSnapshot(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	visible := make([]catalog.K3sEtcdSnapshot, 0, len(items))
	for i := range items {
		if err := c.refreshK3sEtcdSnapshotState(ctx, &items[i]); err != nil {
			return nil, err
		}
		if items[i].State != "deleted" {
			visible = append(visible, items[i])
		}
	}
	return visible, nil
}

func (c *Catalog) CreateK3sEtcdSnapshot(ctx context.Context, actor catalog.Principal, projectID, clusterID string, spec catalog.K3sEtcdSnapshotCreateSpec) (catalog.K3sEtcdSnapshot, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	spec.Description = strings.TrimSpace(spec.Description)
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) ||
		spec.Name == "" || len([]rune(spec.Name)) > 128 || !utf8.ValidString(spec.Name) ||
		strings.ContainsAny(spec.Name, "\r\n\x00") || len([]rune(spec.Description)) > 1024 ||
		!utf8.ValidString(spec.Description) || strings.ContainsRune(spec.Description, '\x00') {
		return catalog.K3sEtcdSnapshot{}, catalog.ErrInvalidSpecification
	}

	cluster, err := c.GetK3sCluster(ctx, projectID, clusterID)
	if err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	if cluster.State == "deleting" || cluster.State == "deleted" || cluster.State == "upgrading" {
		return catalog.K3sEtcdSnapshot{}, fmt.Errorf("%w: cannot snapshot etcd while cluster is in state %q", catalog.ErrInvalidState, cluster.State)
	}

	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.k3s_etcd_snapshots
		WHERE cluster_id = $1 AND name = $2 AND state <> 'deleted'
	)`, clusterID, spec.Name).Scan(&exists); err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	if exists {
		return catalog.K3sEtcdSnapshot{}, fmt.Errorf("%w: an etcd snapshot named %q already exists for this cluster", catalog.ErrConflict, spec.Name)
	}

	nodes, err := c.ListK3sNodes(ctx, projectID, clusterID)
	if err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	serverNodes := make([]catalog.K3sNode, 0, cluster.ControlPlaneCount)
	for _, n := range nodes {
		if n.Role == "server" && n.State != "deleted" && catalog.ValidUUID(n.VMID) {
			serverNodes = append(serverNodes, n)
		}
	}
	if len(serverNodes) == 0 {
		return catalog.K3sEtcdSnapshot{}, fmt.Errorf("%w: cluster has no provisioned control-plane nodes to snapshot", catalog.ErrInvalidState)
	}

	members := make([]catalog.K3sEtcdSnapshotMember, 0, len(serverNodes))
	for _, n := range serverNodes {
		vmSnap, snapErr := c.CreateVMSnapshot(ctx, catalog.VMSnapshotSpec{
			ProjectID:   projectID,
			VMID:        n.VMID,
			Name:        formatEtcdMemberSnapshotName(cluster.Name, spec.Name, n.Ordinal),
			Description: fmt.Sprintf("K3s etcd/control-plane snapshot %q for cluster %s", spec.Name, cluster.Name),
			Quiesce:     cluster.Runtime == "libvirt",
		})
		if snapErr != nil {
			for _, created := range members {
				_ = c.DeleteVMSnapshot(ctx, projectID, created.VMSnapshotID)
			}
			return catalog.K3sEtcdSnapshot{}, snapErr
		}
		members = append(members, catalog.K3sEtcdSnapshotMember{
			NodeID:       n.ID,
			VMID:         n.VMID,
			VMSnapshotID: vmSnap.ID,
			Ordinal:      n.Ordinal,
		})
	}

	membersJSON, err := json.Marshal(members)
	if err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	id, err := newUUID()
	if err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	snap, err := scanK3sEtcdSnapshot(c.pool.QueryRow(ctx, `INSERT INTO latticeve.k3s_etcd_snapshots
		(id, cluster_id, project_id, name, description, k3s_version, control_plane_count, vm_snapshots, state, created_by_subject)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 'creating', $9)
		RETURNING `+k3sEtcdSnapshotColumns,
		id, clusterID, projectID, spec.Name, spec.Description, cluster.K3sVersion, len(serverNodes), membersJSON, actor.Subject))
	if err != nil {
		for _, created := range members {
			_ = c.DeleteVMSnapshot(ctx, projectID, created.VMSnapshotID)
		}
		return catalog.K3sEtcdSnapshot{}, mapConflict(err)
	}
	_ = c.refreshK3sEtcdSnapshotState(ctx, &snap)
	return snap, nil
}

func (c *Catalog) RestoreK3sEtcdSnapshot(ctx context.Context, actor catalog.Principal, projectID, clusterID, snapshotID string) (catalog.K3sEtcdSnapshot, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(snapshotID) {
		return catalog.K3sEtcdSnapshot{}, catalog.ErrInvalidSpecification
	}
	cluster, err := c.GetK3sCluster(ctx, projectID, clusterID)
	if err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	if cluster.State == "deleting" || cluster.State == "deleted" || cluster.State == "upgrading" {
		return catalog.K3sEtcdSnapshot{}, fmt.Errorf("%w: cannot restore etcd snapshot while cluster is in state %q", catalog.ErrInvalidState, cluster.State)
	}

	snap, err := scanK3sEtcdSnapshot(c.pool.QueryRow(ctx, `SELECT `+k3sEtcdSnapshotColumns+`
		FROM latticeve.k3s_etcd_snapshots
		WHERE id = $1 AND project_id = $2 AND cluster_id = $3 AND state <> 'deleted'`,
		snapshotID, projectID, clusterID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.K3sEtcdSnapshot{}, fmt.Errorf("%w: etcd snapshot not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	if err := c.refreshK3sEtcdSnapshotState(ctx, &snap); err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	if snap.State != "ready" && snap.State != "error" {
		return catalog.K3sEtcdSnapshot{}, fmt.Errorf("%w: etcd snapshot must be ready before restoring (current state: %q)", catalog.ErrConflict, snap.State)
	}
	if len(snap.VMSnapshots) == 0 {
		return catalog.K3sEtcdSnapshot{}, fmt.Errorf("%w: etcd snapshot has no control-plane VM snapshots recorded", catalog.ErrConflict)
	}

	if cluster.Runtime == "firecracker" {
		vmIDs := make([]string, 0, len(snap.VMSnapshots))
		for _, m := range snap.VMSnapshots {
			vmIDs = append(vmIDs, m.VMID)
		}
		var runningCount int
		if err := c.pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.virtual_machines
			WHERE project_id = $1 AND id = ANY($2::uuid[]) AND state = 'running'`,
			projectID, vmIDs).Scan(&runningCount); err != nil {
			return catalog.K3sEtcdSnapshot{}, err
		}
		if runningCount > 0 {
			return catalog.K3sEtcdSnapshot{}, catalog.ErrUnsupportedFeature
		}
	}

	for _, m := range snap.VMSnapshots {
		if _, err := c.RevertVMSnapshot(ctx, projectID, m.VMSnapshotID); err != nil {
			return catalog.K3sEtcdSnapshot{}, err
		}
	}

	updated, err := scanK3sEtcdSnapshot(c.pool.QueryRow(ctx, `UPDATE latticeve.k3s_etcd_snapshots
		SET state = 'restoring', last_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND cluster_id = $3
		RETURNING `+k3sEtcdSnapshotColumns, snapshotID, projectID, clusterID))
	if err != nil {
		return catalog.K3sEtcdSnapshot{}, err
	}
	return updated, nil
}

func (c *Catalog) DeleteK3sEtcdSnapshot(ctx context.Context, actor catalog.Principal, projectID, clusterID, snapshotID string) error {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(snapshotID) {
		return catalog.ErrInvalidSpecification
	}
	snap, err := scanK3sEtcdSnapshot(c.pool.QueryRow(ctx, `UPDATE latticeve.k3s_etcd_snapshots
		SET state = 'deleting', updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND cluster_id = $3 AND state <> 'deleted'
		RETURNING `+k3sEtcdSnapshotColumns, snapshotID, projectID, clusterID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	for _, m := range snap.VMSnapshots {
		if err := c.DeleteVMSnapshot(ctx, projectID, m.VMSnapshotID); err != nil && !errors.Is(err, catalog.ErrNotFound) {
			return err
		}
	}
	return c.refreshK3sEtcdSnapshotState(ctx, &snap)
}
