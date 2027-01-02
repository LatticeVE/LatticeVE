package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/catalog"
)

const minVolumeSizeBytes int64 = 1024 * 1024 * 1024

func lockProjectQuotaTx(ctx context.Context, tx pgx.Tx, projectID string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	return err
}

func storageUsedBytesTx(ctx context.Context, tx pgx.Tx, projectID string) (int64, error) {
	var used int64
	err := tx.QueryRow(ctx, `SELECT
		COALESCE((SELECT sum(root_disk_bytes) FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'), 0)
		+ COALESCE((SELECT sum(GREATEST(size_bytes, pending_size_bytes)) FROM latticeve.volumes WHERE project_id = $1 AND state <> 'deleted'), 0)
		+ COALESCE((SELECT sum(raw_size_bytes) FROM latticeve.templates WHERE project_id = $1 AND raw_size_bytes IS NOT NULL), 0)
		+ COALESCE((SELECT sum(size_bytes) FROM latticeve.isos
			WHERE project_id = $1 AND state <> 'deleted' AND raw_sha256 IS NOT NULL), 0)`, projectID).Scan(&used)
	return used, err
}

func (c *Catalog) checkStorageQuotaTx(ctx context.Context, tx pgx.Tx, projectID string, addBytes int64) error {
	if err := lockProjectQuotaTx(ctx, tx, projectID); err != nil {
		return err
	}
	var hardLimit int64
	err := tx.QueryRow(ctx, `SELECT hard_limit FROM latticeve.project_quotas WHERE project_id = $1 AND resource = 'storage_bytes'`, projectID).Scan(&hardLimit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	used, err := storageUsedBytesTx(ctx, tx, projectID)
	if err != nil {
		return err
	}
	if used+addBytes > hardLimit {
		return fmt.Errorf("%w: project storage_bytes quota exceeded (used %s + requested %s exceeds limit %s)",
			catalog.ErrQuotaExceeded, formatHumanBytes(used), formatHumanBytes(addBytes), formatHumanBytes(hardLimit))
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

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.Volume{}, err
	}
	defer tx.Rollback(context.Background())

	if err := lockProjectQuotaTx(ctx, tx, spec.ProjectID); err != nil {
		return catalog.Volume{}, err
	}

	zoneID := strings.TrimSpace(spec.ZoneID)
	poolID := strings.TrimSpace(spec.StoragePoolID)
	sizeBytes := spec.SizeBytes
	type snapshotSource struct {
		ID, ZoneID, StoragePoolID, Format, HostID string
		SizeBytes                                 int64
	}
	var source *snapshotSource
	if rawSnapshotID := strings.TrimSpace(spec.SourceSnapshotID); rawSnapshotID != "" {
		if !catalog.ValidUUID(rawSnapshotID) {
			return catalog.Volume{}, catalog.ErrInvalidSpecification
		}
		var snap snapshotSource
		err := tx.QueryRow(ctx, `SELECT s.id::text, v.zone_id::text,
				coalesce(s.storage_pool_id::text, v.storage_pool_id::text, ''),
				s.format, s.size_bytes, coalesce(s.host_id::text, '')
			FROM latticeve.volume_snapshots s
			JOIN latticeve.volumes v ON v.id = s.volume_id
			WHERE s.id = $1 AND s.project_id = $2 AND s.state = 'ready'
			FOR SHARE OF s`, rawSnapshotID, spec.ProjectID).Scan(
			&snap.ID, &snap.ZoneID, &snap.StoragePoolID, &snap.Format, &snap.SizeBytes, &snap.HostID)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Volume{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.Volume{}, err
		}
		if !catalog.ValidUUID(snap.StoragePoolID) || !catalog.ValidUUID(snap.ZoneID) {
			return catalog.Volume{}, catalog.ErrConflict
		}
		if zoneID == "" {
			zoneID = snap.ZoneID
		} else if zoneID != snap.ZoneID {
			return catalog.Volume{}, fmt.Errorf("%w: zone_id must match the source snapshot's zone", catalog.ErrInvalidSpecification)
		}
		if poolID == "" {
			poolID = snap.StoragePoolID
		} else if poolID != snap.StoragePoolID {
			return catalog.Volume{}, fmt.Errorf("%w: storage_pool_id must match the source snapshot's storage pool", catalog.ErrInvalidSpecification)
		}
		if sizeBytes == 0 {
			sizeBytes = snap.SizeBytes
		}
		if sizeBytes < snap.SizeBytes {
			return catalog.Volume{}, fmt.Errorf("%w: volume size (%s) cannot be smaller than source snapshot size (%s)", catalog.ErrInvalidSpecification, formatHumanBytes(sizeBytes), formatHumanBytes(snap.SizeBytes))
		}
		if format == "" {
			format = snap.Format
		}
		source = &snap
	}
	if format == "" {
		format = "raw"
	}
	if format != "raw" && format != "qcow2" {
		return catalog.Volume{}, fmt.Errorf("%w: format must be raw or qcow2", catalog.ErrInvalidSpecification)
	}

	if !catalog.ValidUUID(zoneID) {
		return catalog.Volume{}, fmt.Errorf("%w: zone_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	var zoneExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.zones WHERE id = $1)`, zoneID).Scan(&zoneExists); err != nil {
		return catalog.Volume{}, err
	}
	if !zoneExists {
		return catalog.Volume{}, fmt.Errorf("%w: zone not found", catalog.ErrNotFound)
	}

	if sizeBytes < minVolumeSizeBytes || sizeBytes%512 != 0 {
		return catalog.Volume{}, fmt.Errorf("%w: size_bytes must be at least 1 GiB and 512-byte aligned", catalog.ErrInvalidSpecification)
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

	state := "available"
	var cloneHostID, clonePoolPath string
	if source != nil {
		state = "creating"
		cloneHostID, err = selectHostForStoragePool(ctx, tx, source.HostID, zoneID, poolID)
		if err != nil {
			return catalog.Volume{}, err
		}
		clonePoolPath, err = hostPoolPathTx(ctx, tx, cloneHostID, poolID)
		if err != nil {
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
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
		id, spec.ProjectID, zoneID, poolPtr, name, sizeBytes, format, state).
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
	if source != nil {
		if err := submitStorageJobTx(ctx, tx, spec.ProjectID, cloneHostID, item.ID, "volume_clone", catalog.HostStorageTask{
			ProjectID:        spec.ProjectID,
			VolumeID:         item.ID,
			Format:           format,
			SizeBytes:        sizeBytes,
			StoragePoolID:    poolID,
			PoolPath:         clonePoolPath,
			SourceSnapshotID: source.ID,
			SnapshotFormat:   source.Format,
		}); err != nil {
			return catalog.Volume{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Volume{}, err
	}
	if source != nil {
		c.notifyTaskQueued(cloneHostID)
	}
	return item, nil
}

func validDataDeviceName(dev string) bool {
	return len(dev) == 3 && strings.HasPrefix(dev, "vd") && dev[2] >= 'b' && dev[2] <= 'z'
}

func vmHasActiveJob(ctx context.Context, tx pgx.Tx, projectID, vmID string) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.jobs j
		WHERE j.project_id = $1 AND j.status IN ('queued', 'running')
			AND (
				j.resource_id = $2::uuid
				OR (j.resource_type = 'storage' AND (
					lower(coalesce(j.request->>'vm_id', '')) = lower($2::text)
					OR lower(coalesce(j.request->>'source_vm_id', '')) = lower($2::text)
					OR j.resource_id IN (
						SELECT id FROM latticeve.volumes
						WHERE project_id = $1 AND attached_vm_id = $2::uuid
					)
				))
			)
	)`, projectID, vmID).Scan(&active)
	return active, err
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

	var volState, volFormat, volZoneID, volPoolID string
	var volSize int64
	err = tx.QueryRow(ctx, `SELECT state, format, zone_id::text, COALESCE(storage_pool_id::text, ''), size_bytes FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).Scan(&volState, &volFormat, &volZoneID, &volPoolID, &volSize)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if volState != "available" {
		return catalog.Volume{}, fmt.Errorf("%w: volume must be available before attaching (current state: %q)", catalog.ErrConflict, volState)
	}

	var vmState, vmRuntime, vmPoolID, vmHostID, vmHostZoneID, vmName string
	err = tx.QueryRow(ctx, `SELECT vm.state, vm.runtime, COALESCE(vm.storage_pool_id::text, ''), COALESCE(vm.host_id::text, ''), COALESCE(h.zone_id::text, ''), vm.name
		FROM latticeve.virtual_machines vm
		LEFT JOIN latticeve.hosts h ON h.id = vm.host_id
		WHERE vm.id = $1 AND vm.project_id = $2 AND vm.state NOT IN ('deleting', 'deleted')
		FOR UPDATE OF vm`, vmID, projectID).Scan(&vmState, &vmRuntime, &vmPoolID, &vmHostID, &vmHostZoneID, &vmName)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, fmt.Errorf("%w: target VM not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if vmHostZoneID != "" && !strings.EqualFold(volZoneID, vmHostZoneID) {
		return catalog.Volume{}, fmt.Errorf("%w: volume and target VM are in different zones", catalog.ErrConflict)
	}
	if vmRuntime == "firecracker" && volFormat != "raw" {
		return catalog.Volume{}, fmt.Errorf("%w: Firecracker VMs only support raw-format data volumes (volume format is %q)", catalog.ErrInvalidSpecification, volFormat)
	}
	if vmState != "stopped" && vmState != "running" {
		return catalog.Volume{}, fmt.Errorf("%w: cannot attach volume while VM is in state %q", catalog.ErrConflict, vmState)
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return catalog.Volume{}, err
	}
	if active {
		return catalog.Volume{}, fmt.Errorf("%w: target VM already has an active operation in progress", catalog.ErrConflict)
	}
	volActive, err := activeStorageJobTx(ctx, tx, projectID, volumeID)
	if err != nil {
		return catalog.Volume{}, err
	}
	if volActive {
		return catalog.Volume{}, fmt.Errorf("%w: volume already has an active storage operation in progress", catalog.ErrConflict)
	}
	if volPoolID == "" && vmPoolID != "" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes SET storage_pool_id = $3::uuid WHERE id = $1 AND project_id = $2`, volumeID, projectID, vmPoolID); err != nil {
			return catalog.Volume{}, err
		}
	}

	rows, err := tx.Query(ctx, `SELECT device_name FROM latticeve.volumes WHERE attached_vm_id = $1 AND state IN ('attached', 'attaching', 'detaching', 'resizing')`, vmID)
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

	newState := "attached"
	if vmState == "running" {
		newState = "attaching"
	}
	poolID := volPoolID
	if poolID == "" {
		poolID = vmPoolID
	}
	var resolvedPoolPath string
	if poolID != "" {
		if catalog.ValidUUID(vmHostID) {
			resolvedPoolPath, err = hostPoolPathTx(ctx, tx, vmHostID, poolID)
			if err != nil {
				return catalog.Volume{}, err
			}
		} else {
			if _, err := selectHostForStoragePool(ctx, tx, "", volZoneID, poolID); err != nil {
				return catalog.Volume{}, err
			}
		}
	}
	var item catalog.Volume
	err = tx.QueryRow(ctx, `UPDATE latticeve.volumes
		SET state = $5, attached_vm_id = $3, device_name = $4, storage_pool_id = COALESCE(NULLIF($6::text, '')::uuid, storage_pool_id), updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
		volumeID, projectID, vmID, dev, newState, poolID).
		Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
			&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
			&item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.Volume{}, err
	}
	if vmState == "running" {
		if !catalog.ValidUUID(poolID) || !catalog.ValidUUID(vmHostID) {
			return catalog.Volume{}, catalog.ErrConflict
		}
		if resolvedPoolPath == "" {
			resolvedPoolPath, err = hostPoolPathTx(ctx, tx, vmHostID, poolID)
			if err != nil {
				return catalog.Volume{}, err
			}
		}
		if err := submitStorageJobTx(ctx, tx, projectID, vmHostID, volumeID, "volume_attach", catalog.HostStorageTask{
			ProjectID:     projectID,
			VMID:          vmID,
			VMName:        vmName,
			Runtime:       vmRuntime,
			VolumeID:      volumeID,
			DeviceName:    dev,
			Format:        volFormat,
			SizeBytes:     volSize,
			StoragePoolID: poolID,
			PoolPath:      resolvedPoolPath,
		}); err != nil {
			return catalog.Volume{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Volume{}, err
	}
	if vmState == "running" {
		c.notifyTaskQueued(vmHostID)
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

	var state, attachedVMID, format, poolID, deviceName string
	var sizeBytes int64
	err = tx.QueryRow(ctx, `SELECT state, COALESCE(attached_vm_id::text, ''), format, COALESCE(storage_pool_id::text, ''), device_name, size_bytes
		FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).Scan(&state, &attachedVMID, &format, &poolID, &deviceName, &sizeBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if state != "attached" || attachedVMID == "" {
		return catalog.Volume{}, catalog.ErrConflict
	}
	var vmState, vmRuntime, vmPoolID, vmHostID, vmName string
	err = tx.QueryRow(ctx, `SELECT state, runtime, COALESCE(storage_pool_id::text, ''), COALESCE(host_id::text, ''), name
		FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 FOR UPDATE`, attachedVMID, projectID).Scan(&vmState, &vmRuntime, &vmPoolID, &vmHostID, &vmName)
	vmGone := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !vmGone {
		return catalog.Volume{}, err
	}
	if vmGone || vmState == "deleted" {
		var item catalog.Volume
		if err := tx.QueryRow(ctx, `UPDATE latticeve.volumes
			SET state = 'available', attached_vm_id = NULL, device_name = '', updated_at = now()
			WHERE id = $1 AND project_id = $2
			RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
			volumeID, projectID).
			Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
				&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
				&item.CreatedAt, &item.UpdatedAt); err != nil {
			return catalog.Volume{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.Volume{}, err
		}
		return item, nil
	}
	if vmState != "stopped" && vmState != "running" {
		return catalog.Volume{}, catalog.ErrConflict
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, attachedVMID)
	if err != nil {
		return catalog.Volume{}, err
	}
	if active {
		return catalog.Volume{}, catalog.ErrConflict
	}
	volActive, err := activeStorageJobTx(ctx, tx, projectID, volumeID)
	if err != nil {
		return catalog.Volume{}, err
	}
	if volActive {
		return catalog.Volume{}, catalog.ErrConflict
	}
	if poolID == "" {
		poolID = vmPoolID
	}
	newState := "available"
	if vmState == "running" {
		newState = "detaching"
	}
	var item catalog.Volume
	err = tx.QueryRow(ctx, `UPDATE latticeve.volumes
		SET state = $3, updated_at = now(),
			attached_vm_id = CASE WHEN $3 = 'available' THEN NULL ELSE attached_vm_id END,
			device_name = CASE WHEN $3 = 'available' THEN '' ELSE device_name END
		WHERE id = $1 AND project_id = $2
		RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
		volumeID, projectID, newState).
		Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
			&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
			&item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.Volume{}, err
	}
	if vmState == "running" {
		if !catalog.ValidUUID(poolID) || !catalog.ValidUUID(vmHostID) {
			return catalog.Volume{}, catalog.ErrConflict
		}
		poolPath, err := hostPoolPathTx(ctx, tx, vmHostID, poolID)
		if err != nil {
			return catalog.Volume{}, err
		}
		if err := submitStorageJobTx(ctx, tx, projectID, vmHostID, volumeID, "volume_detach", catalog.HostStorageTask{
			ProjectID:     projectID,
			VMID:          attachedVMID,
			VMName:        vmName,
			Runtime:       vmRuntime,
			VolumeID:      volumeID,
			DeviceName:    deviceName,
			Format:        format,
			SizeBytes:     sizeBytes,
			StoragePoolID: poolID,
			PoolPath:      poolPath,
		}); err != nil {
			return catalog.Volume{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Volume{}, err
	}
	if vmState == "running" {
		c.notifyTaskQueued(vmHostID)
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
	if err := lockProjectQuotaTx(ctx, tx, projectID); err != nil {
		return catalog.Volume{}, err
	}

	var currentSize int64
	var state, attachedVMID, format, poolID, deviceName string
	err = tx.QueryRow(ctx, `SELECT size_bytes, state, COALESCE(attached_vm_id::text, ''), format, COALESCE(storage_pool_id::text, ''), device_name
		FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).Scan(&currentSize, &state, &attachedVMID, &format, &poolID, &deviceName)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Volume{}, err
	}
	if state != "available" && state != "attached" {
		return catalog.Volume{}, catalog.ErrConflict
	}
	volActive, err := activeStorageJobTx(ctx, tx, projectID, volumeID)
	if err != nil {
		return catalog.Volume{}, err
	}
	if volActive {
		return catalog.Volume{}, catalog.ErrConflict
	}
	var vmState, vmRuntime, vmHostID, vmName, vmPoolID string
	online := false
	if state == "attached" {
		if attachedVMID == "" {
			return catalog.Volume{}, catalog.ErrConflict
		}
		err = tx.QueryRow(ctx, `SELECT state, runtime, COALESCE(host_id::text, ''), name, COALESCE(storage_pool_id::text, '')
			FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 FOR UPDATE`, attachedVMID, projectID).Scan(&vmState, &vmRuntime, &vmHostID, &vmName, &vmPoolID)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.Volume{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.Volume{}, err
		}
		if vmState != "stopped" && vmState != "running" {
			return catalog.Volume{}, catalog.ErrConflict
		}
		active, err := vmHasActiveJob(ctx, tx, projectID, attachedVMID)
		if err != nil {
			return catalog.Volume{}, err
		}
		if active {
			return catalog.Volume{}, catalog.ErrConflict
		}
		online = vmState == "running"
	}
	if sizeBytes <= currentSize {
		return catalog.Volume{}, fmt.Errorf("%w: new volume size (%s) must be strictly larger than current size (%s)", catalog.ErrInvalidSpecification, formatHumanBytes(sizeBytes), formatHumanBytes(currentSize))
	}
	if err := c.checkStorageQuotaTx(ctx, tx, projectID, sizeBytes-currentSize); err != nil {
		return catalog.Volume{}, err
	}
	if online {
		if poolID == "" {
			poolID = vmPoolID
		}
		if !catalog.ValidUUID(poolID) || !catalog.ValidUUID(vmHostID) {
			return catalog.Volume{}, catalog.ErrConflict
		}
		poolPath, err := hostPoolPathTx(ctx, tx, vmHostID, poolID)
		if err != nil {
			return catalog.Volume{}, err
		}
		var item catalog.Volume
		err = tx.QueryRow(ctx, `UPDATE latticeve.volumes
			SET state = 'resizing', pending_size_bytes = $3, updated_at = now()
			WHERE id = $1 AND project_id = $2
			RETURNING id, project_id, zone_id, COALESCE(storage_pool_id::text, ''), name, size_bytes, format, state, COALESCE(attached_vm_id::text, ''), device_name, created_at, updated_at`,
			volumeID, projectID, sizeBytes).
			Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.StoragePoolID, &item.Name,
				&item.SizeBytes, &item.Format, &item.State, &item.AttachedVMID, &item.DeviceName,
				&item.CreatedAt, &item.UpdatedAt)
		if err != nil {
			return catalog.Volume{}, err
		}
		if err := submitStorageJobTx(ctx, tx, projectID, vmHostID, volumeID, "volume_resize", catalog.HostStorageTask{
			ProjectID:     projectID,
			VMID:          attachedVMID,
			VMName:        vmName,
			Runtime:       vmRuntime,
			VolumeID:      volumeID,
			DeviceName:    deviceName,
			Format:        format,
			SizeBytes:     sizeBytes,
			StoragePoolID: poolID,
			PoolPath:      poolPath,
		}); err != nil {
			return catalog.Volume{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.Volume{}, err
		}
		c.notifyTaskQueued(vmHostID)
		return item, nil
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

	var state, format, volZoneID, volPoolID, attachedVMID string
	err = tx.QueryRow(ctx, `SELECT state, format, zone_id::text, COALESCE(storage_pool_id::text, ''), COALESCE(attached_vm_id::text, '')
		FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, volumeID, projectID).
		Scan(&state, &format, &volZoneID, &volPoolID, &attachedVMID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if state == "deleting" {
		return nil
	}
	if state != "available" && state != "error" && state != "creating" {
		return fmt.Errorf("%w: cannot delete volume while in state %q (detach it first)", catalog.ErrConflict, state)
	}
	if attachedVMID != "" {
		return fmt.Errorf("%w: volume is still attached to a VM; detach it before deleting", catalog.ErrConflict)
	}
	active, err := activeStorageJobTx(ctx, tx, projectID, volumeID)
	if err != nil {
		return err
	}
	if active {
		return fmt.Errorf("%w: volume has an active storage operation in progress", catalog.ErrConflict)
	}

	var hasSnapshots bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.volume_snapshots WHERE volume_id = $1 AND state <> 'deleted')`, volumeID).Scan(&hasSnapshots); err != nil {
		return err
	}
	if hasSnapshots {
		return fmt.Errorf("%w: volume still has active snapshots; delete its snapshots first", catalog.ErrConflict)
	}

	if volPoolID != "" {
		hostID, err := selectHostForStoragePool(ctx, tx, "", volZoneID, volPoolID)
		if err != nil {
			return err
		}
		poolPath, err := hostPoolPathTx(ctx, tx, hostID, volPoolID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes SET state = 'deleting', pending_size_bytes = 0, updated_at = now() WHERE id = $1`, volumeID); err != nil {
			return err
		}
		if err := submitStorageJobTx(ctx, tx, projectID, hostID, volumeID, "volume_delete", catalog.HostStorageTask{
			ProjectID:     projectID,
			VolumeID:      volumeID,
			Format:        format,
			StoragePoolID: volPoolID,
			PoolPath:      poolPath,
		}); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		c.notifyTaskQueued(hostID)
		return nil
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes SET state = 'deleted', pending_size_bytes = 0, updated_at = now() WHERE id = $1`, volumeID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func scanVolumeSnapshot(row pgx.Row) (catalog.VolumeSnapshot, error) {
	var item catalog.VolumeSnapshot
	err := row.Scan(&item.ID, &item.ProjectID, &item.VolumeID, &item.PolicyID, &item.Name, &item.Description,
		&item.SizeBytes, &item.Format, &item.HostID, &item.StoragePoolID, &item.Error, &item.State, &item.CreatedAt)
	return item, err
}

func scanVMSnapshot(row pgx.Row) (catalog.VMSnapshot, error) {
	var item catalog.VMSnapshot
	var disksRaw []byte
	err := row.Scan(&item.ID, &item.ProjectID, &item.VMID, &item.PolicyID, &item.Name, &item.Description,
		&item.IncludeMemory, &item.Quiesce, &item.SizeBytes, &item.HostID, &disksRaw, &item.Error, &item.State, &item.CreatedAt)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if len(disksRaw) > 0 {
		if err := json.Unmarshal(disksRaw, &item.Disks); err != nil {
			return catalog.VMSnapshot{}, err
		}
	}
	return item, nil
}

func (c *Catalog) ListVolumeSnapshots(ctx context.Context, projectID string) ([]catalog.VolumeSnapshot, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, volume_id::text, coalesce(policy_id::text, ''), name, description, size_bytes, format,
			coalesce(host_id::text, ''), coalesce(storage_pool_id::text, ''), error, state, created_at
		FROM latticeve.volume_snapshots WHERE project_id = $1 AND state <> 'deleted' ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.VolumeSnapshot, 0)
	for rows.Next() {
		item, err := scanVolumeSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateVolumeSnapshot(ctx context.Context, spec catalog.VolumeSnapshotSpec) (catalog.VolumeSnapshot, error) {
	name := strings.TrimSpace(spec.Name)
	description := strings.TrimSpace(spec.Description)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VolumeID) || name == "" || len(name) > 128 || len(description) > 2048 || strings.ContainsRune(description, '\x00') {
		return catalog.VolumeSnapshot{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	defer tx.Rollback(context.Background())

	var volState, volFormat, volPoolID, volZoneID, attachedVMID string
	var volSize int64
	err = tx.QueryRow(ctx, `SELECT state, format, coalesce(storage_pool_id::text, ''), zone_id::text, size_bytes, coalesce(attached_vm_id::text, '')
		FROM latticeve.volumes WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleted', 'deleting') FOR UPDATE`,
		spec.VolumeID, spec.ProjectID).Scan(&volState, &volFormat, &volPoolID, &volZoneID, &volSize, &attachedVMID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VolumeSnapshot{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	if volState != "available" && volState != "attached" {
		return catalog.VolumeSnapshot{}, catalog.ErrConflict
	}
	active, err := activeStorageJobTx(ctx, tx, spec.ProjectID, spec.VolumeID)
	if err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	if active {
		return catalog.VolumeSnapshot{}, catalog.ErrConflict
	}

	hostID := ""
	pauseVM := false
	vmID := attachedVMID
	vmName, vmRuntime := "", ""
	if vmID != "" {
		var vmState, vmPoolID string
		err = tx.QueryRow(ctx, `SELECT state, runtime, name, coalesce(host_id::text, ''), coalesce(storage_pool_id::text, '')
			FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 FOR UPDATE`, vmID, spec.ProjectID).
			Scan(&vmState, &vmRuntime, &vmName, &hostID, &vmPoolID)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VolumeSnapshot{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.VolumeSnapshot{}, err
		}
		if vmState != "stopped" && vmState != "running" {
			return catalog.VolumeSnapshot{}, catalog.ErrConflict
		}
		vmActive, err := vmHasActiveJob(ctx, tx, spec.ProjectID, vmID)
		if err != nil {
			return catalog.VolumeSnapshot{}, err
		}
		if vmActive {
			return catalog.VolumeSnapshot{}, catalog.ErrConflict
		}
		if vmState == "running" {
			pauseVM = true
		}
		if volPoolID == "" {
			volPoolID = vmPoolID
		}
		hostReady := false
		if catalog.ValidUUID(hostID) {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.hosts WHERE id = $1 AND state = 'enabled' AND last_heartbeat_at IS NOT NULL)`, hostID).Scan(&hostReady); err != nil {
				return catalog.VolumeSnapshot{}, err
			}
		}
		if !hostReady {
			if vmState == "running" || !catalog.ValidUUID(volPoolID) {
				return catalog.VolumeSnapshot{}, catalog.ErrConflict
			}
			var shared bool
			if err := tx.QueryRow(ctx, `SELECT shared FROM latticeve.storage_pools WHERE id = $1`, volPoolID).Scan(&shared); err != nil {
				return catalog.VolumeSnapshot{}, err
			}
			if !shared {
				return catalog.VolumeSnapshot{}, catalog.ErrConflict
			}
			hostID, err = selectHostForStoragePool(ctx, tx, "", volZoneID, volPoolID)
			if err != nil {
				return catalog.VolumeSnapshot{}, err
			}
		}
	} else {
		hostID, err = selectHostForStoragePool(ctx, tx, "", volZoneID, volPoolID)
		if err != nil {
			return catalog.VolumeSnapshot{}, err
		}
	}
	if !catalog.ValidUUID(hostID) || !catalog.ValidUUID(volPoolID) {
		return catalog.VolumeSnapshot{}, catalog.ErrConflict
	}
	poolPath, err := hostPoolPathTx(ctx, tx, hostID, volPoolID)
	if err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	id, err := newUUID()
	if err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	var policyPtr *string
	if catalog.ValidUUID(spec.PolicyID) {
		policyPtr = &spec.PolicyID
	}
	var item catalog.VolumeSnapshot
	item, err = scanVolumeSnapshot(tx.QueryRow(ctx, `INSERT INTO latticeve.volume_snapshots
		(id, project_id, volume_id, policy_id, name, description, size_bytes, format, host_id, storage_pool_id, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'creating')
		RETURNING id::text, project_id::text, volume_id::text, coalesce(policy_id::text, ''), name, description, size_bytes, format,
			coalesce(host_id::text, ''), coalesce(storage_pool_id::text, ''), error, state, created_at`,
		id, spec.ProjectID, spec.VolumeID, policyPtr, name, description, volSize, volFormat, hostID, volPoolID))
	if err != nil {
		return catalog.VolumeSnapshot{}, mapConflict(err)
	}
	item.PolicyID = spec.PolicyID
	if err := submitStorageJobTx(ctx, tx, spec.ProjectID, hostID, spec.VolumeID, "volume_snapshot_create", catalog.HostStorageTask{
		ProjectID:     spec.ProjectID,
		VMID:          vmID,
		VMName:        vmName,
		Runtime:       vmRuntime,
		VolumeID:      spec.VolumeID,
		Format:        volFormat,
		SizeBytes:     volSize,
		StoragePoolID: volPoolID,
		PoolPath:      poolPath,
		SnapshotID:    id,
		PauseVM:       pauseVM,
	}); err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VolumeSnapshot{}, err
	}
	c.notifyTaskQueued(hostID)
	return item, nil
}

func (c *Catalog) DeleteVolumeSnapshot(ctx context.Context, projectID, snapshotID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var state, hostID, poolID, format string
	err = tx.QueryRow(ctx, `SELECT state, coalesce(host_id::text, ''), coalesce(storage_pool_id::text, ''), format
		FROM latticeve.volume_snapshots WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`,
		snapshotID, projectID).Scan(&state, &hostID, &poolID, &format)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if state == "creating" || state == "deleting" {
		return catalog.ErrConflict
	}
	var referenced bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.jobs
		WHERE project_id = $1 AND resource_type = 'storage'
			AND status IN ('queued', 'running')
			AND (lower(resource_id::text) = lower($2) OR (action = 'volume_clone' AND lower(request->>'source_snapshot_id') = lower($2)))
	)`, projectID, snapshotID).Scan(&referenced); err != nil {
		return err
	}
	if referenced {
		return catalog.ErrConflict
	}
	if state == "error" && (!catalog.ValidUUID(hostID) || !catalog.ValidUUID(poolID)) {
		_, err = tx.Exec(ctx, `UPDATE latticeve.volume_snapshots SET state = 'deleted' WHERE id = $1`, snapshotID)
		if err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if !catalog.ValidUUID(hostID) || !catalog.ValidUUID(poolID) {
		return catalog.ErrConflict
	}
	poolPath, err := hostPoolPathTx(ctx, tx, hostID, poolID)
	if err != nil {
		if state == "error" {
			_, err = tx.Exec(ctx, `UPDATE latticeve.volume_snapshots SET state = 'deleted' WHERE id = $1`, snapshotID)
			if err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.volume_snapshots SET state = 'deleting', error = '' WHERE id = $1`, snapshotID); err != nil {
		return err
	}
	if err := submitStorageJobTx(ctx, tx, projectID, hostID, snapshotID, "volume_snapshot_delete", catalog.HostStorageTask{
		ProjectID:     projectID,
		VolumeID:      "",
		Format:        format,
		StoragePoolID: poolID,
		PoolPath:      poolPath,
		SnapshotID:    snapshotID,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	c.notifyTaskQueued(hostID)
	return nil
}

func (c *Catalog) ListVMSnapshots(ctx context.Context, projectID string) ([]catalog.VMSnapshot, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, vm_id::text, coalesce(policy_id::text, ''), name, description, include_memory, quiesce, size_bytes,
			coalesce(host_id::text, ''), disks, error, state, created_at
		FROM latticeve.vm_snapshots WHERE project_id = $1 AND state <> 'deleted' ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.VMSnapshot, 0)
	for rows.Next() {
		item, err := scanVMSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateVMSnapshot(ctx context.Context, spec catalog.VMSnapshotSpec) (catalog.VMSnapshot, error) {
	name := strings.TrimSpace(spec.Name)
	description := strings.TrimSpace(spec.Description)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VMID) || name == "" || len(name) > 128 || len(description) > 2048 || strings.ContainsRune(description, '\x00') {
		return catalog.VMSnapshot{}, catalog.ErrInvalidSpecification
	}
	if spec.IncludeMemory {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: memory snapshots (include_memory=true) are not supported yet", catalog.ErrUnsupportedFeature)
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	defer tx.Rollback(context.Background())

	var vmState, vmRuntime, vmName, hostID, vmPoolID, rootDiskID string
	var rootDiskBytes int64
	err = tx.QueryRow(ctx, `SELECT state, runtime, name, coalesce(host_id::text, ''), coalesce(storage_pool_id::text, ''),
			coalesce(root_disk_id::text, ''), root_disk_bytes
		FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting', 'deleted') FOR UPDATE`,
		spec.VMID, spec.ProjectID).Scan(&vmState, &vmRuntime, &vmName, &hostID, &vmPoolID, &rootDiskID, &rootDiskBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: VM not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if vmState != "stopped" && vmState != "running" {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: cannot snapshot VM while in state %q", catalog.ErrConflict, vmState)
	}
	if spec.Quiesce && vmRuntime == "firecracker" {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: filesystem quiescing (quiesce=true) is not supported for Firecracker VMs", catalog.ErrUnsupportedFeature)
	}
	active, err := vmHasActiveJob(ctx, tx, spec.ProjectID, spec.VMID)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if active {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	if !catalog.ValidUUID(hostID) || !catalog.ValidUUID(vmPoolID) || !catalog.ValidUUID(rootDiskID) {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}
	var hostReady bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.hosts WHERE id = $1 AND state = 'enabled' AND last_heartbeat_at IS NOT NULL)`, hostID).Scan(&hostReady); err != nil {
		return catalog.VMSnapshot{}, err
	}
	if !hostReady {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}
	rootPoolPath, err := hostPoolPathTx(ctx, tx, hostID, vmPoolID)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	rootFormat := "qcow2"
	if vmRuntime == "firecracker" {
		rootFormat = "firecracker_ext4"
	}
	disks := []catalog.VMSnapshotDisk{{
		Kind:          "root",
		DiskID:        rootDiskID,
		Format:        rootFormat,
		SizeBytes:     rootDiskBytes,
		StoragePoolID: vmPoolID,
	}}
	hostDisks := []catalog.HostStorageDisk{{
		Kind:          "root",
		DiskID:        rootDiskID,
		Format:        rootFormat,
		SizeBytes:     rootDiskBytes,
		StoragePoolID: vmPoolID,
		PoolPath:      rootPoolPath,
	}}
	totalBytes := rootDiskBytes
	vRows, err := tx.Query(ctx, `SELECT v.id::text, v.name, v.device_name, v.size_bytes, v.format,
			coalesce(v.storage_pool_id::text, $2::text), coalesce(hsp.local_path, '')
		FROM latticeve.volumes v
		LEFT JOIN latticeve.host_storage_pools hsp ON hsp.host_id = $1::uuid
			AND hsp.storage_pool_id = coalesce(v.storage_pool_id, $2::uuid) AND hsp.state = 'enabled'
		WHERE v.attached_vm_id = $3::uuid AND v.state = 'attached'
		ORDER BY v.device_name`, hostID, vmPoolID, spec.VMID)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	for vRows.Next() {
		var volumeID, volumeName, deviceName, format, poolID, poolPath string
		var sizeBytes int64
		if err := vRows.Scan(&volumeID, &volumeName, &deviceName, &sizeBytes, &format, &poolID, &poolPath); err != nil {
			vRows.Close()
			return catalog.VMSnapshot{}, err
		}
		if !catalog.ValidUUID(poolID) || poolPath == "" {
			vRows.Close()
			return catalog.VMSnapshot{}, catalog.ErrConflict
		}
		disks = append(disks, catalog.VMSnapshotDisk{
			Kind:          "data",
			VolumeID:      volumeID,
			DeviceName:    deviceName,
			Format:        format,
			SizeBytes:     sizeBytes,
			StoragePoolID: poolID,
		})
		hostDisks = append(hostDisks, catalog.HostStorageDisk{
			Kind:          "data",
			VolumeID:      volumeID,
			DeviceName:    deviceName,
			Format:        format,
			SizeBytes:     sizeBytes,
			StoragePoolID: poolID,
			PoolPath:      poolPath,
		})
		totalBytes += sizeBytes
	}
	if err := vRows.Err(); err != nil {
		vRows.Close()
		return catalog.VMSnapshot{}, err
	}
	vRows.Close()
	disksJSON, err := json.Marshal(disks)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	id, err := newUUID()
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	var policyPtr *string
	if catalog.ValidUUID(spec.PolicyID) {
		policyPtr = &spec.PolicyID
	}
	var item catalog.VMSnapshot
	item, err = scanVMSnapshot(tx.QueryRow(ctx, `INSERT INTO latticeve.vm_snapshots
		(id, project_id, vm_id, policy_id, name, description, include_memory, quiesce, size_bytes, host_id, disks, state)
		VALUES ($1, $2, $3, $4, $5, $6, false, $7, $8, $9, $10::jsonb, 'creating')
		RETURNING id::text, project_id::text, vm_id::text, coalesce(policy_id::text, ''), name, description, include_memory, quiesce, size_bytes,
			coalesce(host_id::text, ''), disks, error, state, created_at`,
		id, spec.ProjectID, spec.VMID, policyPtr, name, description, spec.Quiesce, totalBytes, hostID, disksJSON))
	if err != nil {
		return catalog.VMSnapshot{}, mapConflict(err)
	}
	item.PolicyID = spec.PolicyID
	if err := submitStorageJobTx(ctx, tx, spec.ProjectID, hostID, spec.VMID, "vm_snapshot_create", catalog.HostStorageTask{
		ProjectID:  spec.ProjectID,
		VMID:       spec.VMID,
		VMName:     vmName,
		Runtime:    vmRuntime,
		SnapshotID: id,
		PauseVM:    vmState == "running",
		Quiesce:    spec.Quiesce,
		Disks:      hostDisks,
	}); err != nil {
		return catalog.VMSnapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VMSnapshot{}, err
	}
	c.notifyTaskQueued(hostID)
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

	var snapshot catalog.VMSnapshot
	snapshot, err = scanVMSnapshot(tx.QueryRow(ctx, `SELECT id::text, project_id::text, vm_id::text, coalesce(policy_id::text, ''), name, description, include_memory, quiesce, size_bytes,
			coalesce(host_id::text, ''), disks, error, state, created_at
		FROM latticeve.vm_snapshots WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, snapshotID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VMSnapshot{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if snapshot.State != "ready" && snapshot.State != "error" {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}
	if !catalog.ValidUUID(snapshot.HostID) || len(snapshot.Disks) == 0 {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}
	var vmState, vmRuntime, vmName, vmHostID, vmPoolID string
	err = tx.QueryRow(ctx, `SELECT state, runtime, name, coalesce(host_id::text, ''), coalesce(storage_pool_id::text, '')
		FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting', 'deleted') FOR UPDATE`,
		snapshot.VMID, projectID).Scan(&vmState, &vmRuntime, &vmName, &vmHostID, &vmPoolID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VMSnapshot{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if vmHostID != snapshot.HostID {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: VM has moved to a different host since this snapshot was taken", catalog.ErrConflict)
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, snapshot.VMID)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if active {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	if vmRuntime == "firecracker" && vmState == "running" {
		return catalog.VMSnapshot{}, fmt.Errorf("%w: stop the Firecracker VM before reverting to a snapshot", catalog.ErrUnsupportedFeature)
	}
	expectedVolumes := make(map[string]bool)
	hostDisks := make([]catalog.HostStorageDisk, 0, len(snapshot.Disks))
	for _, disk := range snapshot.Disks {
		poolPath, err := hostPoolPathTx(ctx, tx, snapshot.HostID, disk.StoragePoolID)
		if err != nil {
			return catalog.VMSnapshot{}, err
		}
		if disk.Kind == "data" {
			expectedVolumes[disk.VolumeID] = true
		}
		hostDisks = append(hostDisks, catalog.HostStorageDisk{
			Kind:          disk.Kind,
			DiskID:        disk.DiskID,
			VolumeID:      disk.VolumeID,
			DeviceName:    disk.DeviceName,
			Format:        disk.Format,
			SizeBytes:     disk.SizeBytes,
			StoragePoolID: disk.StoragePoolID,
			PoolPath:      poolPath,
		})
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM latticeve.volumes WHERE attached_vm_id = $1 AND state = 'attached'`, snapshot.VMID)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	for rows.Next() {
		var volumeID string
		if err := rows.Scan(&volumeID); err != nil {
			rows.Close()
			return catalog.VMSnapshot{}, err
		}
		if !expectedVolumes[volumeID] {
			rows.Close()
			return catalog.VMSnapshot{}, catalog.ErrConflict
		}
		delete(expectedVolumes, volumeID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return catalog.VMSnapshot{}, err
	}
	if len(expectedVolumes) != 0 {
		return catalog.VMSnapshot{}, catalog.ErrConflict
	}
	interfaces, err := vmInterfacesTx(ctx, tx, projectID, snapshot.VMID)
	if err != nil {
		return catalog.VMSnapshot{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state = 'reverting', error = '' WHERE id = $1`, snapshotID); err != nil {
		return catalog.VMSnapshot{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'provisioning', updated_at = now() WHERE id = $1`, snapshot.VMID); err != nil {
		return catalog.VMSnapshot{}, err
	}
	if err := submitStorageJobTx(ctx, tx, projectID, snapshot.HostID, snapshot.VMID, "vm_snapshot_revert", catalog.HostStorageTask{
		ProjectID:  projectID,
		VMID:       snapshot.VMID,
		VMName:     vmName,
		Runtime:    vmRuntime,
		SnapshotID: snapshotID,
		WasRunning: vmState == "running",
		Disks:      hostDisks,
		Interfaces: interfaces,
	}); err != nil {
		return catalog.VMSnapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VMSnapshot{}, err
	}
	c.notifyTaskQueued(snapshot.HostID)
	snapshot.State = "reverting"
	snapshot.Error = ""
	return snapshot, nil
}

func (c *Catalog) DeleteVMSnapshot(ctx context.Context, projectID, snapshotID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var snapshot catalog.VMSnapshot
	snapshot, err = scanVMSnapshot(tx.QueryRow(ctx, `SELECT id::text, project_id::text, vm_id::text, coalesce(policy_id::text, ''), name, description, include_memory, quiesce, size_bytes,
			coalesce(host_id::text, ''), disks, error, state, created_at
		FROM latticeve.vm_snapshots WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, snapshotID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if snapshot.State == "creating" || snapshot.State == "reverting" || snapshot.State == "deleting" {
		return catalog.ErrConflict
	}
	var cloneActive bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.jobs
		WHERE project_id = $1 AND resource_type = 'storage'
			AND action IN ('vm_snapshot_clone', 'vm_export_template')
			AND status IN ('queued', 'running')
			AND lower(coalesce(request->>'source_snapshot_id', '')) = lower($2::text)
	)`, projectID, snapshotID).Scan(&cloneActive); err != nil {
		return err
	}
	if cloneActive {
		return catalog.ErrConflict
	}
	if !catalog.ValidUUID(snapshot.HostID) || len(snapshot.Disks) == 0 {
		_, err = tx.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state = 'deleted' WHERE id = $1`, snapshotID)
		if err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	hostDisks := make([]catalog.HostStorageDisk, 0, len(snapshot.Disks))
	for _, disk := range snapshot.Disks {
		poolPath, err := hostPoolPathTx(ctx, tx, snapshot.HostID, disk.StoragePoolID)
		if err != nil {
			if snapshot.State == "error" {
				_, err = tx.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state = 'deleted' WHERE id = $1`, snapshotID)
				if err != nil {
					return err
				}
				return tx.Commit(ctx)
			}
			return err
		}
		hostDisks = append(hostDisks, catalog.HostStorageDisk{
			Kind:          disk.Kind,
			DiskID:        disk.DiskID,
			VolumeID:      disk.VolumeID,
			DeviceName:    disk.DeviceName,
			Format:        disk.Format,
			SizeBytes:     disk.SizeBytes,
			StoragePoolID: disk.StoragePoolID,
			PoolPath:      poolPath,
		})
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state = 'deleting', error = '' WHERE id = $1`, snapshotID); err != nil {
		return err
	}
	if err := submitStorageJobTx(ctx, tx, projectID, snapshot.HostID, snapshotID, "vm_snapshot_delete", catalog.HostStorageTask{
		ProjectID:  projectID,
		VMID:       snapshot.VMID,
		SnapshotID: snapshotID,
		Disks:      hostDisks,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	c.notifyTaskQueued(snapshot.HostID)
	return nil
}
