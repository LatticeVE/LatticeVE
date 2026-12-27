package database

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/catalog"
)

const minVolumeSizeBytes int64 = 1024 * 1024 * 1024

func (c *Catalog) checkStorageQuotaTx(ctx context.Context, tx pgx.Tx, projectID string, addBytes int64) error {
	var hardLimit int64
	err := tx.QueryRow(ctx, `SELECT hard_limit FROM latticeve.project_quotas WHERE project_id = $1 AND resource = 'storage_bytes'`, projectID).Scan(&hardLimit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var usedVMBytes, usedVolBytes int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(root_disk_bytes), 0) FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, projectID).Scan(&usedVMBytes); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(size_bytes), 0) FROM latticeve.volumes WHERE project_id = $1 AND state <> 'deleted'`, projectID).Scan(&usedVolBytes); err != nil {
		return err
	}
	if usedVMBytes+usedVolBytes+addBytes > hardLimit {
		return catalog.ErrQuotaExceeded
	}
	return nil
}

func (c *Catalog) ListVolumes(ctx context.Context, projectID string) ([]catalog.Volume, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at
		FROM latticeve.volumes WHERE project_id = $1 AND state <> 'deleted' ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.Volume, 0)
	for rows.Next() {
		var item catalog.Volume
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
			&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
			&item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateVolume(ctx context.Context, spec catalog.VolumeSpec) (catalog.Volume, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || name == "" || len(name) > 128 {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	format := strings.TrimSpace(spec.Format)
	if format == "" {
		format = "raw"
	}
	if format != "raw" && format != "qcow2" {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.Volume{}, err
	}
	defer tx.Rollback(context.Background())

	var projectExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.projects WHERE id = $1)`, spec.ProjectID).Scan(&projectExists); err != nil {
		return catalog.Volume{}, err
	}
	if !projectExists {
		return catalog.Volume{}, catalog.ErrNotFound
	}

	zoneID := strings.TrimSpace(spec.ZoneID)
	poolID := strings.TrimSpace(spec.StoragePoolID)
	sizeBytes := spec.SizeBytes

	if snapID := strings.TrimSpace(spec.SourceSnapshotID); snapID != "" {
		if !catalog.ValidUUID(snapID) {
			return catalog.Volume{}, catalog.ErrInvalidSpecification
		}
		var snapZoneID, snapPoolID, snapState string
		var snapSize int64
		err := tx.QueryRow(ctx, `SELECT v.zone_id, COALESCE(v.storage_pool_id::text, ''), s.size_bytes, s.state
			FROM latticeve.volume_snapshots s
			JOIN latticeve.volumes v ON v.id = s.volume_id
			WHERE s.id = $1 AND s.project_id = $2 AND s.state <> 'deleted'`, snapID, spec.ProjectID).
			Scan(&snapZoneID, &snapPoolID, &snapSize, &snapState)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Volume{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.Volume{}, err
		}
		if snapState != "ready" {
			return catalog.Volume{}, catalog.ErrConflict
		}
		if zoneID == "" {
			zoneID = snapZoneID
		}
		if poolID == "" {
			poolID = snapPoolID
		}
		if sizeBytes == 0 {
			sizeBytes = snapSize
		} else if sizeBytes < snapSize {
			return catalog.Volume{}, catalog.ErrInvalidSpecification
		}
	}

	if !catalog.ValidUUID(zoneID) {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	var zoneExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.zones WHERE id = $1)`, zoneID).Scan(&zoneExists); err != nil {
		return catalog.Volume{}, err
	}
	if !zoneExists {
		return catalog.Volume{}, catalog.ErrNotFound
	}

	if sizeBytes < minVolumeSizeBytes || sizeBytes%512 != 0 {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	if err := c.checkStorageQuotaTx(ctx, tx, spec.ProjectID, sizeBytes); err != nil {
		return catalog.Volume{}, err
	}

	var poolPtr *string
	if poolID != "" {
		if !catalog.ValidUUID(poolID) {
			return catalog.Volume{}, catalog.ErrInvalidSpecification
		}
		var poolExists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.storage_pools WHERE id = $1 AND zone_id = $2 AND state = 'enabled')`, poolID, zoneID).Scan(&poolExists); err != nil {
			return catalog.Volume{}, err
		}
		if !poolExists {
			return catalog.Volume{}, catalog.ErrNotFound
		}
		poolPtr = &poolID
	} else {
		var autoPoolID string
		err := tx.QueryRow(ctx, `SELECT id FROM latticeve.storage_pools WHERE zone_id = $1 AND state = 'enabled' ORDER BY available_bytes DESC LIMIT 1`, zoneID).Scan(&autoPoolID)
		if err == nil && autoPoolID != "" {
			poolPtr = &autoPoolID
		} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return catalog.Volume{}, err
		}
	}

	id, err := newUUID()
	if err != nil {
		return catalog.Volume{}, err
	}
	var item catalog.Volume
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.volumes
		(id, project_id, zone_id, storage_pool_id, name, size_bytes, format, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'available')
		RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
		id, spec.ProjectID, zoneID, poolPtr, name, sizeBytes, format).
		Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
			&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
			&item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.Volume{}, catalog.ErrConflict
		}
		return catalog.Volume{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Volume{}, err
	}
	return item, nil
}

func validDataDeviceName(dev string) bool {
	return len(dev) == 3 && strings.HasPrefix(dev, "vd") && dev[2] >= 'b' && dev[2] <= 'z'
}

func (c *Catalog) AttachVolume(ctx context.Context, projectID, volumeID, vmID, deviceName string) (catalog.Volume, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(volumeID) || !catalog.ValidUUID(vmID) {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	dev := strings.TrimSpace(deviceName)
	if dev != "" && !validDataDeviceName(dev) {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.Volume{}, err
	}
	defer tx.Rollback(context.Background())

	var volState, volFormat, volPoolID string
	err = tx.QueryRow(ctx, `SELECT state, format, COALESCE(storage_pool_id::text, '') FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).Scan(&volState, &volFormat, &volPoolID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if volState != "available" {
		return catalog.Volume{}, catalog.ErrConflict
	}

	var vmState, vmRuntime, vmPoolID string
	err = tx.QueryRow(ctx, `SELECT state, runtime, COALESCE(storage_pool_id::text, '') FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting', 'deleted')`, vmID, projectID).Scan(&vmState, &vmRuntime, &vmPoolID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if vmRuntime == "firecracker" && volFormat != "raw" {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	if volPoolID == "" && vmPoolID != "" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes SET storage_pool_id = $3::uuid WHERE id = $1 AND project_id = $2`, volumeID, projectID, vmPoolID); err != nil {
			return catalog.Volume{}, err
		}
	}

	rows, err := tx.Query(ctx, `SELECT device_name FROM latticeve.volumes WHERE attached_vm_id = $1 AND state = 'attached'`, vmID)
	if err != nil {
		return catalog.Volume{}, err
	}
	used := make(map[string]bool)
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return catalog.Volume{}, err
		}
		used[d] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return catalog.Volume{}, err
	}

	if dev == "" {
		for ch := byte('b'); ch <= 'z'; ch++ {
			cand := "vd" + string(ch)
			if !used[cand] {
				dev = cand
				break
			}
		}
		if dev == "" {
			return catalog.Volume{}, catalog.ErrConflict
		}
	} else if used[dev] {
		return catalog.Volume{}, catalog.ErrConflict
	}

	var item catalog.Volume
	err = tx.QueryRow(ctx, `UPDATE latticeve.volumes
		SET state = 'attached', attached_vm_id = $3, device_name = $4, updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
		volumeID, projectID, vmID, dev).
		Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
			&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
			&item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.Volume{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Volume{}, err
	}
	return item, nil
}

func (c *Catalog) DetachVolume(ctx context.Context, projectID, volumeID string) (catalog.Volume, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(volumeID) {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.Volume{}, err
	}
	defer tx.Rollback(context.Background())

	var state string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if state != "attached" {
		return catalog.Volume{}, catalog.ErrConflict
	}

	var item catalog.Volume
	err = tx.QueryRow(ctx, `UPDATE latticeve.volumes
		SET state = 'available', attached_vm_id = NULL, device_name = '', updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
		volumeID, projectID).
		Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
			&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
			&item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.Volume{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Volume{}, err
	}
	return item, nil
}

func (c *Catalog) ResizeVolume(ctx context.Context, projectID, volumeID string, sizeBytes int64) (catalog.Volume, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(volumeID) || sizeBytes < minVolumeSizeBytes || sizeBytes%512 != 0 {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.Volume{}, err
	}
	defer tx.Rollback(context.Background())

	var currentSize int64
	var state string
	err = tx.QueryRow(ctx, `SELECT size_bytes, state FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).Scan(&currentSize, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if state != "available" && state != "attached" {
		return catalog.Volume{}, catalog.ErrConflict
	}
	if sizeBytes <= currentSize {
		return catalog.Volume{}, catalog.ErrInvalidSpecification
	}
	if err := c.checkStorageQuotaTx(ctx, tx, projectID, sizeBytes-currentSize); err != nil {
		return catalog.Volume{}, err
	}

	var item catalog.Volume
	err = tx.QueryRow(ctx, `UPDATE latticeve.volumes
		SET size_bytes = $3, updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
		volumeID, projectID, sizeBytes).
		Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
			&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
			&item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.Volume{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Volume{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteVolume(ctx context.Context, projectID, volumeID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(volumeID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	var state string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if state == "attached" {
		return catalog.ErrConflict
	}

	var hasSnapshots bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.volume_snapshots WHERE volume_id = $1 AND state <> 'deleted')`, volumeID).Scan(&hasSnapshots); err != nil {
		return err
	}
	if hasSnapshots {
		return catalog.ErrConflict
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes SET state = 'deleted', updated_at = now() WHERE id = $1`, volumeID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (c *Catalog) ListVolumeSnapshots(ctx context.Context, projectID string) ([]catalog.VolumeSnapshot, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id, project_id, volume_id, name, description, size_bytes, state, created_at
		FROM latticeve.volume_snapshots WHERE project_id = $1 AND state <> 'deleted' ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.VolumeSnapshot, 0)
	for rows.Next() {
		var item catalog.VolumeSnapshot
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.VolumeID, &item.Name,
			&item.Description, &item.SizeBytes, &item.State, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateVolumeSnapshot(ctx context.Context, spec catalog.VolumeSnapshotSpec) (catalog.VolumeSnapshot, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VolumeID) || name == "" || len(name) > 128 {
		return catalog.VolumeSnapshot{}, catalog.ErrInvalidSpecification
	}

	var volSize int64
	var volState string
	err := c.pool.QueryRow(ctx, `SELECT size_bytes, state FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted'`, spec.VolumeID, spec.ProjectID).Scan(&volSize, &volState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VolumeSnapshot{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	if volState == "deleting" || volState == "error" {
		return catalog.VolumeSnapshot{}, catalog.ErrConflict
	}

	id, err := newUUID()
	if err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	var item catalog.VolumeSnapshot
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.volume_snapshots
		(id, project_id, volume_id, name, description, size_bytes, state)
		VALUES ($1, $2, $3, $4, $5, $6, 'ready')
		RETURNING id, project_id, volume_id, name, description, size_bytes, state, created_at`,
		id, spec.ProjectID, spec.VolumeID, name, spec.Description, volSize).
		Scan(&item.ID, &item.ProjectID, &item.VolumeID, &item.Name,
			&item.Description, &item.SizeBytes, &item.State, &item.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.VolumeSnapshot{}, catalog.ErrConflict
		}
		return catalog.VolumeSnapshot{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteVolumeSnapshot(ctx context.Context, projectID, snapshotID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.volume_snapshots SET state = 'deleted' WHERE id = $1 AND project_id = $2 AND state <> 'deleted'`, snapshotID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListVMSnapshots(ctx context.Context, projectID string) ([]catalog.VMSnapshot, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id, project_id, vm_id, name, description, include_memory, quiesce, size_bytes, state, created_at
		FROM latticeve.vm_snapshots WHERE project_id = $1 AND state <> 'deleted' ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.VMSnapshot, 0)
	for rows.Next() {
		var item catalog.VMSnapshot
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.VMID, &item.Name, &item.Description,
			&item.IncludeMemory, &item.Quiesce, &item.SizeBytes, &item.State, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateVMSnapshot(ctx context.Context, spec catalog.VMSnapshotSpec) (catalog.VMSnapshot, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VMID) || name == "" || len(name) > 128 {
		return catalog.VMSnapshot{}, catalog.ErrInvalidSpecification
	}

	var diskBytes int64
	var vmState string
	err := c.pool.QueryRow(ctx, `SELECT root_disk_bytes, state FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 AND state <> 'deleted'`, spec.VMID, spec.ProjectID).Scan(&diskBytes, &vmState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VMSnapshot{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if vmState == "deleting" {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}

	id, err := newUUID()
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	var item catalog.VMSnapshot
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.vm_snapshots
		(id, project_id, vm_id, name, description, include_memory, quiesce, size_bytes, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'ready')
		RETURNING id, project_id, vm_id, name, description, include_memory, quiesce, size_bytes, state, created_at`,
		id, spec.ProjectID, spec.VMID, name, spec.Description, spec.IncludeMemory, spec.Quiesce, diskBytes).
		Scan(&item.ID, &item.ProjectID, &item.VMID, &item.Name, &item.Description,
			&item.IncludeMemory, &item.Quiesce, &item.SizeBytes, &item.State, &item.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.VMSnapshot{}, catalog.ErrConflict
		}
		return catalog.VMSnapshot{}, err
	}
	return item, nil
}

func (c *Catalog) RevertVMSnapshot(ctx context.Context, projectID, snapshotID string) (catalog.VMSnapshot, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
		return catalog.VMSnapshot{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	defer tx.Rollback(context.Background())

	var item catalog.VMSnapshot
	err = tx.QueryRow(ctx, `SELECT id, project_id, vm_id, name, description, include_memory, quiesce, size_bytes, state, created_at
		FROM latticeve.vm_snapshots WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, snapshotID, projectID).
		Scan(&item.ID, &item.ProjectID, &item.VMID, &item.Name, &item.Description,
			&item.IncludeMemory, &item.Quiesce, &item.SizeBytes, &item.State, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VMSnapshot{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if item.State != "ready" {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}

	var vmState string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, item.VMID, projectID).Scan(&vmState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VMSnapshot{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if vmState != "stopped" {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET updated_at = now() WHERE id = $1`, item.VMID); err != nil {
		return catalog.VMSnapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VMSnapshot{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteVMSnapshot(ctx context.Context, projectID, snapshotID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state = 'deleted' WHERE id = $1 AND project_id = $2 AND state <> 'deleted'`, snapshotID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}
