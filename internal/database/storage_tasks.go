package database

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

func submitStorageJobTx(ctx context.Context, tx pgx.Tx, projectID, hostID, resourceID, action string, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(hostID) || !catalog.ValidUUID(resourceID) || action == "" {
		return catalog.ErrInvalidSpecification
	}
	task.Kind = action
	request, err := json.Marshal(task)
	if err != nil {
		return err
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	key, err := newUUID()
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO latticeve.jobs
		(id, project_id, resource_type, resource_id, action, idempotency_key, request, host_id, max_attempts)
		VALUES ($1, $2, 'storage', $3, $4, $5, $6::jsonb, $7, 5)`,
		id, projectID, resourceID, action, "storage:"+action+":"+key, string(request), hostID)
	return err
}

func activeStorageJobTx(ctx context.Context, tx pgx.Tx, projectID, resourceID string) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.jobs
		WHERE project_id = $1 AND resource_type = 'storage'
			AND status IN ('queued', 'running')
			AND (
				resource_id = $2::uuid
				OR lower(coalesce(request->>'source_vm_id', '')) = lower($2::text)
			)
	)`, projectID, resourceID).Scan(&active)
	return active, err
}

func hostPoolPathTx(ctx context.Context, tx pgx.Tx, hostID, poolID string) (string, error) {
	if !catalog.ValidUUID(hostID) || !catalog.ValidUUID(poolID) {
		return "", catalog.ErrInvalidSpecification
	}
	var path string
	err := tx.QueryRow(ctx, `SELECT local_path FROM latticeve.host_storage_pools
		WHERE host_id = $1 AND storage_pool_id = $2 AND state = 'enabled'`, hostID, poolID).Scan(&path)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrConflict
	}
	if err != nil {
		return "", err
	}
	return path, nil
}

func selectHostForStoragePool(ctx context.Context, tx pgx.Tx, preferredHostID, zoneID, poolID string) (string, error) {
	if preferredHostID != "" && catalog.ValidUUID(preferredHostID) {
		var ok bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.host_storage_pools hsp
			JOIN latticeve.hosts h ON h.id = hsp.host_id
			WHERE hsp.host_id = $1 AND hsp.storage_pool_id = $2 AND hsp.state = 'enabled'
				AND h.state = 'enabled' AND h.last_heartbeat_at IS NOT NULL AND h.zone_id = $3
		)`, preferredHostID, poolID, zoneID).Scan(&ok)
		if err != nil {
			return "", err
		}
		if ok {
			return preferredHostID, nil
		}
	}
	var hostID string
	err := tx.QueryRow(ctx, `SELECT h.id::text
		FROM latticeve.host_storage_pools hsp
		JOIN latticeve.hosts h ON h.id = hsp.host_id
		WHERE hsp.storage_pool_id = $1 AND hsp.state = 'enabled'
			AND h.zone_id = $2 AND h.state = 'enabled' AND h.last_heartbeat_at IS NOT NULL
		ORDER BY hsp.available_bytes DESC, h.id LIMIT 1`, poolID, zoneID).Scan(&hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrConflict
	}
	if err != nil {
		return "", err
	}
	return strings.ToLower(hostID), nil
}

func failExpiredStorageJobsTx(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `UPDATE latticeve.jobs
		SET status = 'failed', lease_owner = NULL, lease_until = NULL,
			last_error = 'lease expired after maximum attempts', updated_at = now()
		WHERE resource_type = 'storage' AND status = 'running'
			AND lease_until <= clock_timestamp() AND attempts >= max_attempts
		RETURNING project_id::text, resource_id::text, action, request, last_error`)
	if err != nil {
		return err
	}
	type failedJob struct {
		projectID, resourceID, action, message string
		request                                []byte
	}
	var jobs []failedJob
	for rows.Next() {
		var job failedJob
		if err := rows.Scan(&job.projectID, &job.resourceID, &job.action, &job.request, &job.message); err != nil {
			rows.Close()
			return err
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, job := range jobs {
		var task catalog.HostStorageTask
		if err := json.Unmarshal(job.request, &task); err != nil {
			continue
		}
		if err := markStorageResourceFailedTx(ctx, tx, job.projectID, job.action, task, job.message); err != nil {
			return err
		}
	}
	return nil
}

func completeStorageTaskTx(ctx context.Context, tx pgx.Tx, projectID, action string, task catalog.HostStorageTask) error {
	return completeStorageTaskTxWithState(ctx, tx, projectID, action, task, "")
}

func completeStorageTaskTxWithState(ctx context.Context, tx pgx.Tx, projectID, action string, task catalog.HostStorageTask, resultVMState string) error {
	return completeStorageTaskTxWithBackupResult(ctx, tx, projectID, action, task, resultVMState, nil)
}

func completeStorageTaskTxWithBackupResult(ctx context.Context, tx pgx.Tx, projectID, action string, task catalog.HostStorageTask, resultVMState string, backupResult *catalog.HostBackupResult) error {
	var query string
	var args []any
	switch action {
	case "volume_attach":
		query = `UPDATE latticeve.volumes SET state = 'attached', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'attaching'`
		args = []any{task.VolumeID, projectID}
	case "volume_detach":
		query = `UPDATE latticeve.volumes SET state = 'available', attached_vm_id = NULL, device_name = '', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'detaching'`
		args = []any{task.VolumeID, projectID}
	case "volume_resize":
		query = `UPDATE latticeve.volumes SET state = 'attached', size_bytes = $3, pending_size_bytes = 0, updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'resizing'`
		args = []any{task.VolumeID, projectID, task.SizeBytes}
	case "volume_delete":
		query = `UPDATE latticeve.volumes SET state = 'deleted', pending_size_bytes = 0, updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'deleting'`
		args = []any{task.VolumeID, projectID}
	case "volume_snapshot_create":
		query = `UPDATE latticeve.volume_snapshots SET state = 'ready', error = ''
			WHERE id = $1 AND project_id = $2 AND state = 'creating'`
		args = []any{task.SnapshotID, projectID}
	case "volume_snapshot_delete":
		query = `UPDATE latticeve.volume_snapshots SET state = 'deleted', error = ''
			WHERE id = $1 AND project_id = $2 AND state = 'deleting'`
		args = []any{task.SnapshotID, projectID}
	case "volume_clone":
		query = `UPDATE latticeve.volumes SET state = 'available', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'creating'`
		args = []any{task.VolumeID, projectID}
	case "vm_snapshot_create":
		query = `UPDATE latticeve.vm_snapshots SET state = 'ready', error = ''
			WHERE id = $1 AND project_id = $2 AND state = 'creating'`
		args = []any{task.SnapshotID, projectID}
	case "vm_snapshot_revert":
		if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state = 'ready', error = ''
			WHERE id = $1 AND project_id = $2 AND state = 'reverting'`, task.SnapshotID, projectID); err != nil {
			return err
		}
		var rootDiskSize int64
		for _, disk := range task.Disks {
			switch disk.Kind {
			case "root":
				rootDiskSize = disk.SizeBytes
			case "data":
				if !catalog.ValidUUID(disk.VolumeID) {
					continue
				}
				tag, err := tx.Exec(ctx, `UPDATE latticeve.volumes SET size_bytes = $3, updated_at = now()
					WHERE id = $1 AND project_id = $2 AND attached_vm_id = $4 AND state <> 'deleted'`,
					disk.VolumeID, projectID, disk.SizeBytes, task.VMID)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 {
					return catalog.ErrConflict
				}
			}
		}
		targetState := "stopped"
		if resultVMState == "running" || resultVMState == "stopped" {
			targetState = resultVMState
		} else if task.WasRunning {
			targetState = "running"
		}
		query = `UPDATE latticeve.virtual_machines SET state = $3,
				root_disk_bytes = CASE WHEN $4::bigint > 0 THEN $4::bigint ELSE root_disk_bytes END,
				updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'provisioning'`
		args = []any{task.VMID, projectID, targetState, rootDiskSize}
	case "vm_snapshot_delete":
		query = `UPDATE latticeve.vm_snapshots SET state = 'deleted', error = ''
			WHERE id = $1 AND project_id = $2 AND state = 'deleting'`
		args = []any{task.SnapshotID, projectID}
	case "vm_snapshot_clone", "vm_clone":
		query = `UPDATE latticeve.virtual_machines SET state = 'stopped', observed_generation = desired_generation, updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'provisioning'`
		args = []any{task.VMID, projectID}
	case "vm_export_template":
		// Template upload already verified SHA-256 and marked the template ready;
		// verify it reached ready state before completing the storage job.
		query = `UPDATE latticeve.templates SET updated_at = clock_timestamp()
			WHERE id = $1 AND state = 'ready'`
		args = []any{task.TemplateID}
	case "backup_create":
		var size int64
		var sha string
		if backupResult != nil {
			size = backupResult.SizeBytes
			sha = backupResult.SHA256
		}
		query = `UPDATE latticeve.backups
			SET state = 'ready', size_bytes = $3, sha256 = $4, error = '',
				completed_at = clock_timestamp(), updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state IN ('queued', 'running')`
		args = []any{task.BackupID, projectID, size, sha}
	case "backup_restore":
		if _, err := tx.Exec(ctx, `UPDATE latticeve.backups
			SET state = 'ready', error = '', updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'restoring'`, task.BackupID, projectID); err != nil {
			return err
		}
		if task.BackupSourceType == "volume" {
			query = `UPDATE latticeve.volumes SET state = 'available', updated_at = clock_timestamp()
				WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'creating'`
			args = []any{task.VolumeID, projectID}
		} else {
			query = `UPDATE latticeve.virtual_machines SET state = 'stopped', observed_generation = desired_generation, updated_at = clock_timestamp()
				WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'provisioning'`
			args = []any{task.VMID, projectID}
		}
	case "backup_delete":
		query = `UPDATE latticeve.backups SET state = 'deleted', error = '', updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'deleting'`
		args = []any{task.BackupID, projectID}
	default:
		return catalog.ErrInvalidSpecification
	}
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return catalog.ErrConflict
	}
	return nil
}

func markStorageResourceFailedTx(ctx context.Context, tx pgx.Tx, projectID, action string, task catalog.HostStorageTask, message string) error {
	message = sanitizeImportError(message)
	var query string
	var args []any
	switch action {
	case "volume_attach":
		query = `UPDATE latticeve.volumes SET state = 'available', attached_vm_id = NULL, device_name = '', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'attaching'`
		args = []any{task.VolumeID, projectID}
	case "volume_detach":
		query = `UPDATE latticeve.volumes SET state = 'attached', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'detaching'`
		args = []any{task.VolumeID, projectID}
	case "volume_resize":
		query = `UPDATE latticeve.volumes SET state = 'attached', pending_size_bytes = 0, updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'resizing'`
		args = []any{task.VolumeID, projectID}
	case "volume_delete":
		query = `UPDATE latticeve.volumes SET state = 'error', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'deleting'`
		args = []any{task.VolumeID, projectID}
	case "volume_clone":
		query = `UPDATE latticeve.volumes SET state = 'error', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'creating'`
		args = []any{task.VolumeID, projectID}
	case "volume_snapshot_create":
		query = `UPDATE latticeve.volume_snapshots SET state = 'error', error = $3
			WHERE id = $1 AND project_id = $2 AND state = 'creating'`
		args = []any{task.SnapshotID, projectID, message}
	case "volume_snapshot_delete":
		query = `UPDATE latticeve.volume_snapshots SET state = 'error', error = $3
			WHERE id = $1 AND project_id = $2 AND state = 'deleting'`
		args = []any{task.SnapshotID, projectID, message}
	case "vm_snapshot_create":
		query = `UPDATE latticeve.vm_snapshots SET state = 'error', error = $3
			WHERE id = $1 AND project_id = $2 AND state = 'creating'`
		args = []any{task.SnapshotID, projectID, message}
	case "vm_snapshot_revert":
		if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state = 'ready', error = $3
			WHERE id = $1 AND project_id = $2 AND state = 'reverting'`, task.SnapshotID, projectID, message); err != nil {
			return err
		}
		query = `UPDATE latticeve.virtual_machines SET state = 'error', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'provisioning'`
		args = []any{task.VMID, projectID}
	case "vm_snapshot_clone", "vm_clone":
		if err := releaseVMRootDiskReservationTx(ctx, tx, task.VMID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes
			SET state = 'error', attached_vm_id = NULL, device_name = '', updated_at = clock_timestamp()
			WHERE project_id = $2 AND attached_vm_id = $1 AND state IN ('attached', 'creating')`, task.VMID, projectID); err != nil {
			return err
		}
		query = `UPDATE latticeve.virtual_machines SET state = 'error', updated_at = now()
			WHERE id = $1 AND project_id = $2 AND state = 'provisioning'`
		args = []any{task.VMID, projectID}
	case "vm_snapshot_delete":
		query = `UPDATE latticeve.vm_snapshots SET state = 'error', error = $3
			WHERE id = $1 AND project_id = $2 AND state = 'deleting'`
		args = []any{task.SnapshotID, projectID, message}
	case "vm_export_template":
		query = `UPDATE latticeve.templates SET state = 'error', import_error = $2, updated_at = clock_timestamp()
			WHERE id = $1 AND state = 'preparing'`
		args = []any{task.TemplateID, message}
	case "backup_create":
		query = `UPDATE latticeve.backups SET state = 'error', error = $3, updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state IN ('queued', 'running')`
		args = []any{task.BackupID, projectID, message}
	case "backup_restore":
		if _, err := tx.Exec(ctx, `UPDATE latticeve.backups SET state = 'ready', error = $3, updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'restoring'`, task.BackupID, projectID, message); err != nil {
			return err
		}
		if task.BackupSourceType == "volume" {
			query = `UPDATE latticeve.volumes SET state = 'error', updated_at = clock_timestamp()
				WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'creating'`
			args = []any{task.VolumeID, projectID}
		} else {
			_ = releaseVMRootDiskReservationTx(ctx, tx, task.VMID)
			query = `UPDATE latticeve.virtual_machines SET state = 'error', updated_at = clock_timestamp()
				WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'provisioning'`
			args = []any{task.VMID, projectID}
		}
	case "backup_delete":
		query = `UPDATE latticeve.backups SET state = 'error', error = $3, updated_at = clock_timestamp()
			WHERE id = $1::uuid AND project_id = $2::uuid AND state = 'deleting'`
		args = []any{task.BackupID, projectID, message}
	default:
		return catalog.ErrInvalidSpecification
	}
	_, err := tx.Exec(ctx, query, args...)
	return err
}

func vmInterfacesTx(ctx context.Context, tx pgx.Tx, projectID, vmID string) ([]catalog.HostVMInterface, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, mac_address::text
		FROM latticeve.network_ports
		WHERE project_id = $2 AND state <> 'deleting' AND (
			(owner_type = 'vm' AND owner_id = $1)
			OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1 AND port_id IS NOT NULL)
		)
		ORDER BY nic_index, created_at, id`, vmID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var interfaces []catalog.HostVMInterface
	for rows.Next() {
		var portID, mac string
		if err := rows.Scan(&portID, &mac); err != nil {
			return nil, err
		}
		interfaces = append(interfaces, catalog.HostVMInterface{
			PortID:     portID,
			MACAddress: mac,
			Bridge:     "br-int",
			OVNPort:    strings.ToLower(portID),
		})
	}
	return interfaces, rows.Err()
}
