package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
)

func hostLeaseOwner(hostID string) string {
	return "host:" + strings.ToLower(hostID)
}

func (c *Catalog) HostCanDownloadTemplate(ctx context.Context, hostID string, fingerprint []byte, templateID string) error {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || !catalog.ValidUUID(templateID) {
		return catalog.ErrInvalidSpecification
	}
	if err := c.VerifyHostCertificate(ctx, hostID, fingerprint); err != nil {
		return err
	}
	var allowed bool
	err := c.pool.QueryRow(ctx, `SELECT
		EXISTS (
			SELECT 1 FROM latticeve.vm_root_disk_intents i
			JOIN latticeve.virtual_machines vm ON vm.id = i.vm_id
			WHERE (i.host_id = $1::uuid OR vm.host_id = $1::uuid)
				AND i.template_id = $2::uuid
				AND i.released_at IS NULL
				AND vm.state <> 'deleted'
		)
		OR EXISTS (
			SELECT 1 FROM latticeve.virtual_machines vm
			WHERE vm.host_id = $1::uuid
				AND vm.template_id = $2::uuid
				AND vm.state <> 'deleted'
		)`, hostID, templateID).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return catalog.ErrForbidden
	}
	return nil
}

func (c *Catalog) HostCanDownloadISO(ctx context.Context, hostID string, fingerprint []byte, isoID string) error {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || !catalog.ValidUUID(isoID) {
		return catalog.ErrInvalidSpecification
	}
	if err := c.VerifyHostCertificate(ctx, hostID, fingerprint); err != nil {
		return err
	}
	var allowed bool
	err := c.pool.QueryRow(ctx, `SELECT
		EXISTS (
			SELECT 1 FROM latticeve.virtual_machines vm
			WHERE vm.host_id = $1::uuid
				AND vm.iso_id = $2::uuid
				AND vm.state <> 'deleted'
		)
		OR EXISTS (
			SELECT 1 FROM latticeve.jobs j
			JOIN latticeve.virtual_machines vm ON vm.id = j.resource_id
			WHERE j.resource_type = 'vm'
				AND j.status = 'running'
				AND j.lease_owner = $3
				AND vm.iso_id = $2::uuid
				AND vm.state <> 'deleted'
		)`, hostID, isoID, hostLeaseOwner(hostID)).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return catalog.ErrForbidden
	}
	return nil
}

func (c *Catalog) HostTemplateKernelSHA256(ctx context.Context, templateID string) (string, error) {
	if !catalog.ValidUUID(templateID) {
		return "", catalog.ErrInvalidSpecification
	}
	var kernelSHA256 string
	err := c.pool.QueryRow(ctx, `SELECT kernel_sha256 FROM latticeve.templates WHERE id = $1`, templateID).Scan(&kernelSHA256)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(kernelSHA256), nil
}

func (c *Catalog) VerifyHostCertificate(ctx context.Context, hostID string, fingerprint []byte) error {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size {
		return catalog.ErrNotFound
	}
	var state string
	err := c.pool.QueryRow(ctx, `SELECT h.state FROM latticeve.hosts h
		JOIN latticeve.host_agent_certificates c ON c.host_id = h.id
		WHERE h.id = $1 AND c.fingerprint = $2 AND c.revoked_at IS NULL AND c.not_after > clock_timestamp()
			AND (
				(c.issuer_ca_fingerprint IS NOT NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.fingerprint = c.issuer_ca_fingerprint AND ca.state = 'retired'
				))
				OR (c.issuer_ca_fingerprint IS NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.state = 'retired'
				))
			)`,
		hostID, fingerprint).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != "discovered" && state != "enabled" && state != "unreachable" {
		return catalog.ErrConflict
	}
	return nil
}

func verifyHostInTx(ctx context.Context, tx pgx.Tx, hostID string, fingerprint []byte, requireEnabled bool) (zoneID, arch string, err error) {
	var state string
	var hasHeartbeat bool
	err = tx.QueryRow(ctx, `SELECT zone_id::text, state, architecture, last_heartbeat_at IS NOT NULL
		FROM latticeve.hosts WHERE id = $1 FOR SHARE`, hostID).Scan(&zoneID, &state, &arch, &hasHeartbeat)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", catalog.ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if state != "discovered" && state != "enabled" && state != "unreachable" {
		return "", "", catalog.ErrConflict
	}
	var certActive bool
	err = tx.QueryRow(ctx, `SELECT c.revoked_at IS NULL AND c.not_after > clock_timestamp()
			AND (
				(c.issuer_ca_fingerprint IS NOT NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.fingerprint = c.issuer_ca_fingerprint AND ca.state = 'retired'
				))
				OR (c.issuer_ca_fingerprint IS NULL AND NOT EXISTS (
					SELECT 1 FROM latticeve.installation_ca_certificates ca
					WHERE ca.state = 'retired'
				))
			)
		FROM latticeve.host_agent_certificates c WHERE c.host_id = $1 AND c.fingerprint = $2 FOR SHARE`, hostID, fingerprint).Scan(&certActive)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !certActive) {
		return "", "", catalog.ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if requireEnabled && (state != "enabled" || !hasHeartbeat) {
		return "", "", catalog.ErrConflict
	}
	return zoneID, arch, nil
}

const markFailedHostVM = `
	UPDATE latticeve.virtual_machines AS vm SET state='error', updated_at=now()
	FROM finished AS j WHERE j.status='failed' AND vm.id=j.resource_id AND vm.project_id=j.project_id
		AND vm.desired_generation=j.vm_generation AND vm.observed_generation<j.vm_generation
		AND vm.state=CASE j.action WHEN 'create' THEN 'queued' WHEN 'delete' THEN 'deleting' WHEN 'migrate' THEN 'migrating' ELSE 'provisioning' END
`

func failExpiredJobsTx(ctx context.Context, tx pgx.Tx) error {
	expiredRows, err := tx.Query(ctx, `WITH finished AS (
		UPDATE latticeve.jobs SET status = 'failed', lease_owner = NULL,
		lease_until = NULL, last_error = 'lease expired after maximum attempts', updated_at = now()
		WHERE resource_type = 'vm' AND status = 'running' AND lease_until <= clock_timestamp() AND attempts >= max_attempts
		RETURNING resource_id, project_id, vm_generation, action, status
	), marked AS (`+markFailedHostVM+` RETURNING vm.id),
	failed_migs AS (
		UPDATE latticeve.vm_migrations m
		SET state = 'failed', error = 'migration lease expired after maximum attempts', completed_at = clock_timestamp()
		FROM finished f
		WHERE f.action = 'migrate' AND m.vm_id = f.resource_id AND m.project_id = f.project_id AND m.state IN ('queued', 'migrating')
		RETURNING m.id
	)
	SELECT resource_id::text FROM finished WHERE status = 'failed' AND action = 'create'`)
	if err != nil {
		return err
	}
	var expiredCreateVMs []string
	for expiredRows.Next() {
		var expiredVMID string
		if err := expiredRows.Scan(&expiredVMID); err != nil {
			expiredRows.Close()
			return err
		}
		expiredCreateVMs = append(expiredCreateVMs, expiredVMID)
	}
	if err := expiredRows.Err(); err != nil {
		expiredRows.Close()
		return err
	}
	expiredRows.Close()
	for _, expiredVMID := range expiredCreateVMs {
		if err := releaseVMRootDiskReservationTx(ctx, tx, expiredVMID); err != nil {
			return err
		}
		if err := releaseVMPCIDevicesTx(ctx, tx, expiredVMID); err != nil {
			return err
		}
	}
	if err := failExpiredStorageJobsTx(ctx, tx); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM latticeve.api_idempotency_keys WHERE expires_at <= clock_timestamp()`)
	return err
}

// ReapExpiredJobs fails expired VM and storage jobs that have exhausted max
// attempts without waiting for an enabled host to poll for work.
func (c *Catalog) ReapExpiredJobs(ctx context.Context) error {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback(context.Background())
		}
	}()
	if err := failExpiredJobsTx(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	tx = nil
	return nil
}

func (c *Catalog) ClaimHostVMTask(ctx context.Context, hostID string, fingerprint []byte, lease time.Duration) (catalog.HostVMTask, bool, error) {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || lease < 5*time.Second || lease > time.Hour {
		return catalog.HostVMTask{}, false, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.HostVMTask{}, false, err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback(context.Background())
		}
	}()

	zoneID, arch, err := verifyHostInTx(ctx, tx, hostID, fingerprint, true)
	if err != nil {
		return catalog.HostVMTask{}, false, err
	}
	if err := failExpiredJobsTx(ctx, tx); err != nil {
		return catalog.HostVMTask{}, false, err
	}

	for {
		var jobID, projectID, action, vmID, vmName, templateID string
		var vmGen, fence, memoryBytes, rootDiskBytes int64
		var cpus int
		var vmJobRequest []byte
		err = tx.QueryRow(ctx, `WITH candidate AS (
		SELECT j.id AS candidate_id
		FROM latticeve.jobs j
		JOIN latticeve.virtual_machines vm ON vm.id = j.resource_id AND vm.project_id = j.project_id
		LEFT JOIN latticeve.vm_root_disk_intents i ON i.vm_id = vm.id
		WHERE j.resource_type = 'vm'
			AND (j.attempts = 0 OR j.available_at <= clock_timestamp())
			AND j.attempts < j.max_attempts
			AND (j.status = 'queued' OR (j.status = 'running' AND j.lease_until <= clock_timestamp()))
			AND j.vm_generation IS NOT NULL
			AND vm.desired_generation = j.vm_generation
			AND (
						(j.action = 'create' AND vm.state = 'queued' AND (
							(i.id IS NOT NULL AND i.host_id = $1::uuid AND i.released_at IS NULL
								AND (
									(vm.template_id IS NOT NULL AND EXISTS (
										SELECT 1 FROM latticeve.templates t
										WHERE t.id = vm.template_id AND t.state = 'ready'
											AND ($5 = '' OR t.architecture = $5)
									))
									OR (vm.template_id IS NULL AND vm.iso_id IS NOT NULL AND EXISTS (
										SELECT 1 FROM latticeve.isos iso
										WHERE iso.id = vm.iso_id AND iso.state = 'ready' AND iso.bootable = true
											AND iso.raw_sha256 IS NOT NULL AND ($5 = '' OR iso.architecture = $5)
									))
								))
							OR (
						(i.id IS NULL OR NOT EXISTS (
							SELECT 1 FROM latticeve.hosts ih
							WHERE ih.id = i.host_id AND ih.state = 'enabled' AND ih.last_heartbeat_at IS NOT NULL
						))
						AND EXISTS (
							SELECT 1 FROM latticeve.host_storage_pools hsp
							JOIN latticeve.storage_pools sp ON sp.id = hsp.storage_pool_id
							JOIN latticeve.zones z ON z.id = sp.zone_id
							WHERE hsp.host_id = $1::uuid AND hsp.state = 'enabled'
								AND sp.state = 'enabled' AND sp.zone_id = $2::uuid AND z.state = 'enabled'
								AND (vm.preferred_storage_pool_id IS NULL OR hsp.storage_pool_id = vm.preferred_storage_pool_id)
								AND hsp.available_bytes >= vm.root_disk_bytes
								AND sp.capacity_bytes - sp.reserved_bytes
									+ CASE WHEN i.id IS NOT NULL AND i.storage_pool_id = sp.id AND i.released_at IS NULL THEN i.size_bytes ELSE 0 END
									>= vm.root_disk_bytes
						) AND (
							(vm.template_id IS NOT NULL AND EXISTS (
								SELECT 1 FROM latticeve.templates t
								WHERE t.id = vm.template_id AND t.state = 'ready'
									AND ($5 = '' OR t.architecture = $5)
									AND t.raw_size_bytes IS NOT NULL AND t.raw_size_bytes <= vm.root_disk_bytes
									AND vm.root_disk_bytes % 512 = 0
							))
							OR (vm.template_id IS NULL AND vm.iso_id IS NOT NULL AND vm.root_disk_bytes % 512 = 0 AND EXISTS (
								SELECT 1 FROM latticeve.isos iso
								WHERE iso.id = vm.iso_id AND iso.state = 'ready' AND iso.bootable = true
									AND iso.raw_sha256 IS NOT NULL AND ($5 = '' OR iso.architecture = $5)
							))
						) AND NOT EXISTS (
							SELECT 1 FROM latticeve.affinity_group_members agm
							JOIN latticeve.affinity_groups ag ON ag.id = agm.affinity_group_id
							JOIN latticeve.affinity_group_members peer ON peer.affinity_group_id = ag.id AND peer.vm_id <> vm.id
							JOIN latticeve.virtual_machines pvm ON pvm.id = peer.vm_id AND pvm.state <> 'deleted'
							WHERE agm.vm_id = vm.id AND ag.type = 'host_anti_affinity' AND pvm.host_id = $1::uuid
						) AND NOT EXISTS (
							SELECT 1 FROM latticeve.affinity_group_members agm
							JOIN latticeve.affinity_groups ag ON ag.id = agm.affinity_group_id
							JOIN latticeve.affinity_group_members peer ON peer.affinity_group_id = ag.id AND peer.vm_id <> vm.id
							JOIN latticeve.virtual_machines pvm ON pvm.id = peer.vm_id AND pvm.state <> 'deleted'
							WHERE agm.vm_id = vm.id AND ag.type = 'host_affinity' AND pvm.host_id IS NOT NULL AND pvm.host_id <> $1::uuid
						) AND NOT EXISTS (
							SELECT 1 FROM latticeve.host_pci_devices pd
							WHERE pd.attached_vm_id = vm.id AND pd.host_id <> $1::uuid
						) AND NOT EXISTS (
							SELECT 1 FROM latticeve.volumes v
							WHERE v.attached_vm_id = vm.id AND v.state = 'attached'
								AND (v.zone_id <> $2::uuid
									OR (v.storage_pool_id IS NOT NULL AND NOT EXISTS (
										SELECT 1 FROM latticeve.host_storage_pools vhsp
										WHERE vhsp.host_id = $1::uuid AND vhsp.storage_pool_id = v.storage_pool_id AND vhsp.state = 'enabled'
									)))
						)
					)
				))
					OR (j.action IN ('start', 'stop', 'delete', 'migrate') AND COALESCE(vm.host_id, i.host_id) = $1::uuid
						AND (j.action IN ('stop', 'delete')
							OR vm.template_id IS NULL
							OR EXISTS (
								SELECT 1 FROM latticeve.templates t
								WHERE t.id = vm.template_id
									AND ($5 = '' OR t.architecture = $5)
							)))
			)
		ORDER BY j.available_at, j.created_at, j.id
		FOR UPDATE OF j SKIP LOCKED LIMIT 1
	)
	UPDATE latticeve.jobs AS j SET status = 'running', lease_owner = $3,
		lease_until = clock_timestamp() + make_interval(secs => $4::double precision),
		attempts = j.attempts + 1, fencing_token = j.fencing_token + 1, updated_at = now()
	FROM candidate WHERE j.id = candidate.candidate_id
	RETURNING j.id::text, j.project_id::text, j.action, j.resource_id::text, j.vm_generation, j.fencing_token, j.request`,
			hostID, zoneID, hostLeaseOwner(hostID), lease.Seconds(), arch).Scan(&jobID, &projectID, &action, &vmID, &vmGen, &fence, &vmJobRequest)
		if errors.Is(err, pgx.ErrNoRows) {
			var storageJobID, storageProjectID, storageAction, storageResourceID string
			var storageRequest []byte
			var storageFence int64
			err = tx.QueryRow(ctx, `WITH candidate AS (
			SELECT id AS candidate_id
			FROM latticeve.jobs
			WHERE resource_type = 'storage' AND host_id = $1::uuid
				AND (attempts = 0 OR available_at <= clock_timestamp()) AND attempts < max_attempts
				AND (status = 'queued' OR (status = 'running' AND lease_until <= clock_timestamp()))
			ORDER BY available_at, created_at, id
			FOR UPDATE SKIP LOCKED LIMIT 1
		)
		UPDATE latticeve.jobs AS j SET status = 'running', lease_owner = $2,
			lease_until = clock_timestamp() + make_interval(secs => $3::double precision),
			attempts = j.attempts + 1, fencing_token = j.fencing_token + 1, updated_at = now()
		FROM candidate WHERE j.id = candidate.candidate_id
		RETURNING j.id::text, j.project_id::text, j.action, j.resource_id::text, j.request, j.fencing_token`,
				hostID, hostLeaseOwner(hostID), lease.Seconds()).
				Scan(&storageJobID, &storageProjectID, &storageAction, &storageResourceID, &storageRequest, &storageFence)
			if errors.Is(err, pgx.ErrNoRows) {
				if err := tx.Commit(ctx); err != nil {
					return catalog.HostVMTask{}, false, err
				}
				return catalog.HostVMTask{}, false, nil
			}
			if err != nil {
				return catalog.HostVMTask{}, false, err
			}
			_ = storageResourceID
			var storageTask catalog.HostStorageTask
			if err := json.Unmarshal(storageRequest, &storageTask); err != nil || storageTask.Kind != storageAction {
				return catalog.HostVMTask{}, false, catalog.ErrInvalidSpecification
			}
			// Hydrate backup target credentials inside the claim transaction so a
			// transient decryption/query failure rolls the claim back instead of
			// consuming an attempt before the task is ever delivered.
			if storageTask.BackupTargetID != "" && (storageAction == "backup_create" || storageAction == "backup_restore" || storageAction == "backup_delete") {
				creds, credErr := getBackupTargetCredentialsTx(ctx, tx, storageTask.BackupTargetID)
				if credErr != nil {
					return catalog.HostVMTask{}, false, credErr
				}
				storageTask.BackupTarget = &catalog.HostBackupTargetConfig{
					Kind:                 creds.Target.Kind,
					S3Endpoint:           creds.Target.S3Endpoint,
					S3Region:             creds.Target.S3Region,
					S3Bucket:             creds.Target.S3Bucket,
					S3Prefix:             creds.Target.S3Prefix,
					S3AccessKeyID:        creds.Target.S3AccessKeyID,
					S3SecretAccessKey:    creds.S3SecretAccessKey,
					S3ForcePathStyle:     creds.Target.S3ForcePathStyle,
					S3InsecureSkipVerify: creds.Target.S3InsecureSkipVerify,
					S3CACertPEM:          creds.S3CACertPEM,
					NFSServer:            creds.Target.NFSServer,
					NFSExportPath:        creds.Target.NFSExportPath,
					NFSMountOptions:      creds.Target.NFSMountOptions,
					NFSLocalPath:         creds.Target.NFSLocalPath,
				}
			}
			if err := tx.Commit(ctx); err != nil {
				return catalog.HostVMTask{}, false, err
			}
			return catalog.HostVMTask{
				JobID:        storageJobID,
				Action:       storageAction,
				ProjectID:    storageProjectID,
				VMID:         storageTask.VMID,
				FencingToken: storageFence,
				LeaseSeconds: int(lease.Seconds()),
				Storage:      &storageTask,
			}, true, nil
		}
		if err != nil {
			return catalog.HostVMTask{}, false, err
		}

		var vmPoolID, preferredPoolID, vmDiskID pgtype.Text
		var vmRuntime, vmFirmware, tplFormat, tplKernelVersion, tplKernelSHA256, cloudInitUserData, cloudInitNetCfg, mmdsJSON, bootArgs string
		var vmTPMEnabled bool
		var bootISOID, bootISOSHA256 string
		var bootISOSizeBytes int64
		var bootISOBootable bool
		var cloudInitEncrypted bool
		if err := tx.QueryRow(ctx, `SELECT vm.name, coalesce(vm.template_id::text, ''), coalesce(t.format, 'raw'), coalesce(t.kernel_version, ''), coalesce(t.kernel_sha256, ''),
			vm.runtime, vm.firmware, vm.tpm_enabled, vm.cpus, vm.memory_bytes, vm.root_disk_bytes,
			vm.storage_pool_id::text, vm.preferred_storage_pool_id::text, vm.root_disk_id::text, vm.cloud_init_user_data, vm.cloud_init_network_config, vm.mmds_json, vm.boot_args, vm.cloud_init_encrypted,
			coalesce(iso.id::text, ''), coalesce(encode(iso.raw_sha256, 'hex'), ''), coalesce(iso.size_bytes, 0), coalesce(iso.bootable, false)
		FROM latticeve.virtual_machines vm
		LEFT JOIN latticeve.templates t ON t.id = vm.template_id
		LEFT JOIN latticeve.isos iso ON iso.id = vm.iso_id AND iso.state = 'ready' AND iso.raw_sha256 IS NOT NULL
		WHERE vm.id = $1 AND vm.project_id = $2 FOR UPDATE OF vm`,
			vmID, projectID).Scan(&vmName, &templateID, &tplFormat, &tplKernelVersion, &tplKernelSHA256, &vmRuntime, &vmFirmware, &vmTPMEnabled, &cpus, &memoryBytes, &rootDiskBytes, &vmPoolID, &preferredPoolID, &vmDiskID, &cloudInitUserData, &cloudInitNetCfg, &mmdsJSON, &bootArgs, &cloudInitEncrypted,
			&bootISOID, &bootISOSHA256, &bootISOSizeBytes, &bootISOBootable); err != nil {
			return catalog.HostVMTask{}, false, err
		}
		if cloudInitEncrypted {
			if cloudInitUserData != "" {
				cloudInitUserData, err = decryptScopedText("k3s_vm_bootstrap", "virtual_machines:cloud_init_user_data:"+vmID, cloudInitUserData, true)
				if err != nil {
					return catalog.HostVMTask{}, false, err
				}
			}
			if mmdsJSON != "" {
				mmdsJSON, err = decryptScopedText("k3s_vm_bootstrap", "virtual_machines:mmds_json:"+vmID, mmdsJSON, true)
				if err != nil {
					return catalog.HostVMTask{}, false, err
				}
			}
		}

		task := catalog.HostVMTask{
			JobID:            jobID,
			Action:           action,
			ProjectID:        projectID,
			VMID:             vmID,
			VMName:           vmName,
			Runtime:          vmRuntime,
			Architecture:     arch,
			Firmware:         vmFirmware,
			TPMEnabled:       vmTPMEnabled,
			CPUs:             cpus,
			MemoryBytes:      memoryBytes,
			RootDiskBytes:    rootDiskBytes,
			TemplateID:       templateID,
			TemplateFormat:   tplFormat,
			KernelVersion:    tplKernelVersion,
			KernelSHA256:     tplKernelSHA256,
			BootISOID:        bootISOID,
			BootISOSHA256:    bootISOSHA256,
			BootISOSizeBytes: bootISOSizeBytes,
			BootFromISO:      bootISOID != "" && bootISOBootable,
			MMDSJSON:         mmdsJSON,
			BootArgs:         bootArgs,
			FencingToken:     fence,
			VMGeneration:     vmGen,
			LeaseSeconds:     int(lease.Seconds()),
		}
		if action == "migrate" && len(vmJobRequest) > 0 {
			var migReq struct {
				TargetHostID      string `json:"target_host_id"`
				TargetHostAddress string `json:"target_host_address"`
				Live              bool   `json:"live"`
			}
			if err := json.Unmarshal(vmJobRequest, &migReq); err == nil {
				task.MigrationTargetHostID = migReq.TargetHostID
				task.MigrationTargetAddress = migReq.TargetHostAddress
				task.MigrationLive = migReq.Live
			}
		}
		if cloudInitUserData != "" || cloudInitNetCfg != "" {
			task.CloudInit = &catalog.HostVMCloudInit{
				InstanceID:    vmID,
				Hostname:      sanitizeCloudInitHostname(vmName, vmID),
				UserData:      cloudInitUserData,
				NetworkConfig: cloudInitNetCfg,
			}
		}
		pRows, err := tx.Query(ctx, `SELECT id::text, mac_address::text
		FROM latticeve.network_ports
		WHERE project_id = $2 AND state <> 'deleting' AND (
			(owner_type = 'vm' AND owner_id = $1)
			OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1 AND port_id IS NOT NULL)
		)
		ORDER BY nic_index, created_at, id`, vmID, projectID)
		if err != nil {
			return catalog.HostVMTask{}, false, err
		}
		for pRows.Next() {
			var portID, mac string
			if err := pRows.Scan(&portID, &mac); err != nil {
				pRows.Close()
				return catalog.HostVMTask{}, false, err
			}
			task.Interfaces = append(task.Interfaces, catalog.HostVMInterface{
				PortID:     portID,
				MACAddress: mac,
				Bridge:     "br-int",
				OVNPort:    strings.ToLower(portID),
			})
		}
		if err := pRows.Err(); err != nil {
			pRows.Close()
			return catalog.HostVMTask{}, false, err
		}
		pRows.Close()

		if action == "create" {
			if prepErr := c.prepareCreateTask(ctx, tx, hostID, zoneID, &task, templateID, preferredPoolID.String); prepErr != nil {
				if errors.Is(prepErr, catalog.ErrInvalidState) || errors.Is(prepErr, catalog.ErrConflict) || errors.Is(prepErr, catalog.ErrOfferingUnavailable) {
					if err := handleCreatePrepareFailureTx(ctx, tx, jobID, fence, projectID, vmID, vmGen, prepErr); err != nil {
						return catalog.HostVMTask{}, false, err
					}
					if err := tx.Commit(ctx); err != nil {
						return catalog.HostVMTask{}, false, err
					}
					tx, err = c.pool.Begin(ctx)
					if err != nil {
						return catalog.HostVMTask{}, false, err
					}
					continue
				}
				return catalog.HostVMTask{}, false, prepErr
			}
		} else {
			if vmDiskID.Valid {
				task.DiskID = vmDiskID.String
			}
			if vmPoolID.Valid {
				task.StoragePoolID = vmPoolID.String
			}
			if task.DiskID == "" || task.StoragePoolID == "" || task.DiskGeneration == 0 || task.DiskHostID == "" {
				var intentDisk, intentPool, intentHost pgtype.Text
				var intentGen pgtype.Int8
				err = tx.QueryRow(ctx, `SELECT id::text, storage_pool_id::text, host_id::text, vm_generation FROM latticeve.vm_root_disk_intents WHERE vm_id = $1`, vmID).
					Scan(&intentDisk, &intentPool, &intentHost, &intentGen)
				if err == nil {
					if task.DiskID == "" && intentDisk.Valid {
						task.DiskID = intentDisk.String
					}
					if task.StoragePoolID == "" && intentPool.Valid {
						task.StoragePoolID = intentPool.String
					}
					if intentHost.Valid {
						task.DiskHostID = intentHost.String
					}
					if intentGen.Valid {
						task.DiskGeneration = intentGen.Int64
					}
				} else if !errors.Is(err, pgx.ErrNoRows) {
					return catalog.HostVMTask{}, false, err
				}
			}
			if task.StoragePoolID != "" {
				if err := tx.QueryRow(ctx, `SELECT local_path FROM latticeve.host_storage_pools
				WHERE host_id = $1 AND storage_pool_id = $2`, hostID, task.StoragePoolID).Scan(&task.PoolPath); err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return catalog.HostVMTask{}, false, err
				}
			}
		}

		if (action == "create" || action == "start") && task.StoragePoolID != "" {
			if action == "create" {
				if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes
					SET storage_pool_id = $2::uuid, updated_at = now()
					WHERE attached_vm_id = $1::uuid AND state = 'attached' AND storage_pool_id IS NULL`, vmID, task.StoragePoolID); err != nil {
					return catalog.HostVMTask{}, false, err
				}
			}
			vRows, err := tx.Query(ctx, `SELECT v.id::text, v.name, v.device_name, v.size_bytes, v.format,
				COALESCE(v.storage_pool_id::text, $2::text),
				COALESCE(hsp.local_path, $3::text)
			FROM latticeve.volumes v
			LEFT JOIN latticeve.host_storage_pools hsp
				ON hsp.host_id = $1::uuid AND hsp.storage_pool_id = COALESCE(v.storage_pool_id, $2::uuid) AND hsp.state = 'enabled'
			WHERE v.attached_vm_id = $4::uuid AND v.state = 'attached'
			ORDER BY v.device_name ASC`, hostID, task.StoragePoolID, task.PoolPath, vmID)
			if err != nil {
				return catalog.HostVMTask{}, false, err
			}
			for vRows.Next() {
				var vol catalog.HostVMVolume
				if err := vRows.Scan(&vol.VolumeID, &vol.Name, &vol.DeviceName, &vol.SizeBytes, &vol.Format, &vol.StoragePoolID, &vol.PoolPath); err != nil {
					vRows.Close()
					return catalog.HostVMTask{}, false, err
				}
				task.DataVolumes = append(task.DataVolumes, vol)
			}
			if err := vRows.Err(); err != nil {
				vRows.Close()
				return catalog.HostVMTask{}, false, err
			}
			vRows.Close()
		}

		if action == "create" || action == "start" {
			pciRows, err := tx.Query(ctx, `SELECT id::text, pci_address, vendor_id, device_id, device_type, iommu_group
				FROM latticeve.host_pci_devices
				WHERE attached_vm_id = $1::uuid
				ORDER BY pci_address ASC`, vmID)
			if err != nil {
				return catalog.HostVMTask{}, false, err
			}
			for pciRows.Next() {
				var dev catalog.HostVMPCIDevice
				if err := pciRows.Scan(&dev.ID, &dev.PCIAddress, &dev.VendorID, &dev.DeviceID, &dev.DeviceType, &dev.IOMMUGroup); err != nil {
					pciRows.Close()
					return catalog.HostVMTask{}, false, err
				}
				task.PCIDevices = append(task.PCIDevices, dev)
			}
			if err := pciRows.Err(); err != nil {
				pciRows.Close()
				return catalog.HostVMTask{}, false, err
			}
			pciRows.Close()
		}

		if err := tx.Commit(ctx); err != nil {
			return catalog.HostVMTask{}, false, err
		}
		return task, true, nil
	}
}

func handleCreatePrepareFailureTx(ctx context.Context, tx pgx.Tx, jobID string, fence int64, projectID, vmID string, vmGen int64, cause error) error {
	message := sanitizeImportError("create preparation failed: " + cause.Error())
	var status string
	err := tx.QueryRow(ctx, `UPDATE latticeve.jobs SET
		status = CASE WHEN attempts < max_attempts THEN 'queued' ELSE 'failed' END,
		available_at = CASE WHEN attempts < max_attempts
			THEN clock_timestamp() + make_interval(secs => LEAST(attempts * 5, 300)::double precision)
			ELSE available_at END,
		lease_owner = NULL, lease_until = NULL, last_error = $3, updated_at = now()
		WHERE id = $1 AND status = 'running' AND fencing_token = $2
		RETURNING status`, jobID, fence, message).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return jobs.ErrStaleLease
	}
	if err != nil {
		return err
	}
	if status != "failed" {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'error', updated_at = now()
		WHERE id = $1 AND project_id = $2 AND desired_generation = $3 AND observed_generation < $3 AND state = 'queued'`,
		vmID, projectID, vmGen); err != nil {
		return err
	}
	if err := releaseVMPCIDevicesTx(ctx, tx, vmID); err != nil {
		return err
	}
	return releaseVMRootDiskReservationTx(ctx, tx, vmID)
}

func releaseVMRootDiskReservationTx(ctx context.Context, tx pgx.Tx, vmID string) error {
	var poolID string
	var sizeBytes int64
	err := tx.QueryRow(ctx, `UPDATE latticeve.vm_root_disk_intents
		SET released_at = clock_timestamp()
		WHERE vm_id = $1 AND released_at IS NULL
		RETURNING storage_pool_id::text, size_bytes`, vmID).Scan(&poolID, &sizeBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE latticeve.storage_pools
		SET reserved_bytes = GREATEST(0, reserved_bytes - $2), updated_at = clock_timestamp()
		WHERE id = $1`, poolID, sizeBytes)
	return err
}

func (c *Catalog) prepareCreateTask(ctx context.Context, tx pgx.Tx, hostID, zoneID string, task *catalog.HostVMTask, templateID, preferredPoolID string) error {
	var existingID, existingHost, existingPool, existingJob, existingTemplate string
	var existingGen, existingSize, rawSize int64
	var existingActive bool
	var digest []byte
	err := tx.QueryRow(ctx, `SELECT id::text, host_id::text, storage_pool_id::text, create_job_id::text, vm_generation, size_bytes,
			coalesce(template_id::text,''), coalesce(raw_size_bytes,0), raw_sha256, released_at IS NULL
		FROM latticeve.vm_root_disk_intents WHERE vm_id = $1 FOR UPDATE`, task.VMID).
		Scan(&existingID, &existingHost, &existingPool, &existingJob, &existingGen, &existingSize, &existingTemplate, &rawSize, &digest, &existingActive)
	switch {
	case err == nil:
		digestOK := (templateID != "" && len(digest) == sha256.Size) || (templateID == "" && len(digest) == 0)
		if !existingActive || !strings.EqualFold(existingJob, task.JobID) ||
			existingGen != task.VMGeneration || existingSize != task.RootDiskBytes ||
			!strings.EqualFold(existingTemplate, templateID) || !digestOK {
			return catalog.ErrConflict
		}
		task.DiskID = existingID
		task.TemplateID = existingTemplate
		task.RawSizeBytes = rawSize
		if len(digest) == sha256.Size {
			task.RawSHA256 = hex.EncodeToString(digest)
		}
		if strings.EqualFold(existingHost, hostID) {
			var localPath string
			if err := tx.QueryRow(ctx, `SELECT local_path FROM latticeve.host_storage_pools
				WHERE host_id = $1 AND storage_pool_id = $2 AND state = 'enabled'`, hostID, existingPool).Scan(&localPath); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return catalog.ErrInvalidState
				}
				return err
			}
			task.StoragePoolID = existingPool
			task.PoolPath = localPath
			task.DiskHostID = existingHost
			return nil
		}
		// Reclaim the intent from a host that is no longer able to run it.
		var oldEnabled, oldHeartbeat bool
		err := tx.QueryRow(ctx, `SELECT state = 'enabled', last_heartbeat_at IS NOT NULL
			FROM latticeve.hosts WHERE id = $1 FOR SHARE`, existingHost).Scan(&oldEnabled, &oldHeartbeat)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && oldEnabled && oldHeartbeat {
			return catalog.ErrConflict
		}
		var samePoolPath, samePoolZone, samePoolState, sameZoneState string
		var capacityBytes, reservedBytes, availBytes int64
		err = tx.QueryRow(ctx, `SELECT hsp.local_path, sp.zone_id::text, sp.state, z.state, sp.capacity_bytes, sp.reserved_bytes, hsp.available_bytes
			FROM latticeve.host_storage_pools hsp
			JOIN latticeve.storage_pools sp ON sp.id = hsp.storage_pool_id
			JOIN latticeve.zones z ON z.id = sp.zone_id
			WHERE hsp.host_id = $1 AND hsp.storage_pool_id = $2 AND hsp.state = 'enabled'
			FOR UPDATE OF sp, hsp`, hostID, existingPool).
			Scan(&samePoolPath, &samePoolZone, &samePoolState, &sameZoneState, &capacityBytes, &reservedBytes, &availBytes)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && samePoolZone == zoneID && samePoolState == "enabled" && sameZoneState == "enabled" &&
			(preferredPoolID == "" || strings.EqualFold(existingPool, preferredPoolID)) &&
			availBytes >= existingSize && capacityBytes-reservedBytes >= 0 {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_root_disk_intents SET host_id = $2 WHERE id = $1`, existingID, hostID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
				SET host_id = $2, root_disk_id = $3, updated_at = now() WHERE id = $1`, task.VMID, hostID, existingID); err != nil {
				return err
			}
			task.StoragePoolID = existingPool
			task.PoolPath = samePoolPath
			task.DiskHostID = hostID
			return nil
		}
		var prefArg any
		if catalog.ValidUUID(preferredPoolID) {
			prefArg = preferredPoolID
		}
		var poolID, localPath string
		err = tx.QueryRow(ctx, `SELECT sp.id::text, hsp.local_path
			FROM latticeve.host_storage_pools hsp
			JOIN latticeve.storage_pools sp ON sp.id = hsp.storage_pool_id
			JOIN latticeve.zones z ON z.id = sp.zone_id
			WHERE hsp.host_id = $1 AND hsp.state = 'enabled'
				AND sp.state = 'enabled' AND sp.zone_id = $2 AND z.state = 'enabled'
				AND ($4::uuid IS NULL OR sp.id = $4::uuid)
				AND hsp.available_bytes >= $3
				AND sp.capacity_bytes - sp.reserved_bytes >= $3
			ORDER BY hsp.available_bytes DESC, sp.id
			LIMIT 1`, hostID, zoneID, existingSize, prefArg).Scan(&poolID, &localPath)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.ErrInvalidState
		}
		if err != nil {
			return err
		}
		if !strings.EqualFold(existingPool, poolID) {
			// Lock both storage_pools rows in canonical UUID order before re-verifying and updating reservations.
			lockRows, lockErr := tx.Query(ctx, `SELECT id FROM latticeve.storage_pools WHERE id IN ($1::uuid, $2::uuid) ORDER BY id FOR UPDATE`, existingPool, poolID)
			if lockErr != nil {
				return lockErr
			}
			lockRows.Close()
			if err := lockRows.Err(); err != nil {
				return err
			}
			var recheckOK bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM latticeve.host_storage_pools hsp
				JOIN latticeve.storage_pools sp ON sp.id = hsp.storage_pool_id
				JOIN latticeve.zones z ON z.id = sp.zone_id
				WHERE hsp.host_id = $1 AND hsp.storage_pool_id = $2 AND hsp.state = 'enabled'
					AND sp.state = 'enabled' AND sp.zone_id = $3 AND z.state = 'enabled'
					AND hsp.available_bytes >= $4 AND sp.capacity_bytes - sp.reserved_bytes >= $4
			)`, hostID, poolID, zoneID, existingSize).Scan(&recheckOK); err != nil {
				return err
			}
			if !recheckOK {
				return catalog.ErrInvalidState
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools
			SET reserved_bytes = GREATEST(0, reserved_bytes - $2), updated_at = clock_timestamp()
			WHERE id = $1`, existingPool, existingSize); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools
			SET reserved_bytes = reserved_bytes + $2, updated_at = clock_timestamp()
			WHERE id = $1`, poolID, existingSize); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_root_disk_intents
			SET host_id = $2, storage_pool_id = $3 WHERE id = $1`, existingID, hostID, poolID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
			SET host_id = $2, storage_pool_id = $3, root_disk_id = $4, updated_at = now() WHERE id = $1`,
			task.VMID, hostID, poolID, existingID); err != nil {
			return err
		}
		task.StoragePoolID = poolID
		task.PoolPath = localPath
		task.DiskHostID = hostID
		return nil
	case errors.Is(err, pgx.ErrNoRows):
		var poolID, localPath string
		var prefArg any
		if catalog.ValidUUID(preferredPoolID) {
			prefArg = preferredPoolID
		}
		err = tx.QueryRow(ctx, `SELECT sp.id::text, hsp.local_path
			FROM latticeve.host_storage_pools hsp
			JOIN latticeve.storage_pools sp ON sp.id = hsp.storage_pool_id
			JOIN latticeve.zones z ON z.id = sp.zone_id
			WHERE hsp.host_id = $1 AND hsp.state = 'enabled'
				AND sp.state = 'enabled' AND sp.zone_id = $2 AND z.state = 'enabled'
				AND ($4::uuid IS NULL OR sp.id = $4::uuid)
				AND hsp.available_bytes >= $3
				AND sp.capacity_bytes - sp.reserved_bytes >= $3
			ORDER BY hsp.available_bytes DESC, sp.id
			FOR UPDATE OF sp, hsp LIMIT 1`, hostID, zoneID, task.RootDiskBytes, prefArg).Scan(&poolID, &localPath)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.ErrInvalidState
		}
		if err != nil {
			return err
		}
		var tplIDArg, rawSizeArg, digestArg any
		if templateID != "" {
			err = tx.QueryRow(ctx, `SELECT raw_size_bytes, raw_sha256 FROM latticeve.templates
				WHERE id = $1 AND state = 'ready' AND raw_size_bytes IS NOT NULL AND raw_size_bytes <= $2 AND $2::bigint % 512 = 0
				FOR SHARE`, templateID, task.RootDiskBytes).Scan(&rawSize, &digest)
			if errors.Is(err, pgx.ErrNoRows) {
				return catalog.ErrOfferingUnavailable
			}
			if err != nil {
				return err
			}
			tplIDArg, rawSizeArg, digestArg = templateID, rawSize, digest
		} else if task.RootDiskBytes <= 0 || task.RootDiskBytes%512 != 0 {
			return catalog.ErrOfferingUnavailable
		}
		diskID, err := newUUID()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.vm_root_disk_intents
			(id, vm_id, create_job_id, vm_generation, host_id, storage_pool_id, size_bytes, template_id, raw_size_bytes, raw_sha256)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			diskID, task.VMID, task.JobID, task.VMGeneration, hostID, poolID, task.RootDiskBytes, tplIDArg, rawSizeArg, digestArg); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools SET reserved_bytes = reserved_bytes + $2, updated_at = clock_timestamp() WHERE id = $1`,
			poolID, task.RootDiskBytes); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET host_id = $2, storage_pool_id = $3, root_disk_id = $4, updated_at = now() WHERE id = $1`,
			task.VMID, hostID, poolID, diskID); err != nil {
			return err
		}
		task.DiskID = diskID
		task.StoragePoolID = poolID
		task.PoolPath = localPath
		task.TemplateID = templateID
		task.RawSizeBytes = rawSize
		if len(digest) == sha256.Size {
			task.RawSHA256 = hex.EncodeToString(digest)
		}
		task.DiskHostID = hostID
		return nil
	default:
		return err
	}
}

func (c *Catalog) RenewHostVMTask(ctx context.Context, hostID string, fingerprint []byte, jobID string, fencingToken int64, lease time.Duration) error {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || !catalog.ValidUUID(jobID) || fencingToken <= 0 || lease < 5*time.Second || lease > time.Hour {
		return catalog.ErrInvalidSpecification
	}
	if err := c.VerifyHostCertificate(ctx, hostID, fingerprint); err != nil {
		return err
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.jobs
		SET lease_until = clock_timestamp() + make_interval(secs => $4::double precision), updated_at = now()
		WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND fencing_token = $3 AND lease_until > clock_timestamp()`,
		jobID, hostLeaseOwner(hostID), fencingToken, lease.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return jobs.ErrStaleLease
	}
	return nil
}

func (c *Catalog) CompleteHostVMTask(ctx context.Context, hostID string, fingerprint []byte, jobID string, fencingToken int64) error {
	return c.CompleteHostVMTaskWithResult(ctx, hostID, fingerprint, jobID, fencingToken, "")
}

func (c *Catalog) CompleteHostVMTaskWithResult(ctx context.Context, hostID string, fingerprint []byte, jobID string, fencingToken int64, resultVMState string) error {
	return c.CompleteHostVMTaskWithBackupResult(ctx, hostID, fingerprint, jobID, fencingToken, resultVMState, nil)
}

func (c *Catalog) CompleteHostVMTaskWithBackupResult(ctx context.Context, hostID string, fingerprint []byte, jobID string, fencingToken int64, resultVMState string, backupResult *catalog.HostBackupResult) error {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || !catalog.ValidUUID(jobID) || fencingToken <= 0 {
		return catalog.ErrInvalidSpecification
	}
	if resultVMState != "" && resultVMState != "running" && resultVMState != "stopped" {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	if _, _, err := verifyHostInTx(ctx, tx, hostID, fingerprint, false); err != nil {
		return err
	}
	var projectID, vmID, action, resourceType string
	var generation pgtype.Int8
	var requestRaw []byte
	err = tx.QueryRow(ctx, `UPDATE latticeve.jobs SET status = 'succeeded', lease_owner = NULL,
		lease_until = NULL, last_error = '', updated_at = now()
		WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND fencing_token = $3 AND lease_until > clock_timestamp()
		RETURNING project_id::text, resource_id::text, action, vm_generation, resource_type, request`,
		jobID, hostLeaseOwner(hostID), fencingToken).Scan(&projectID, &vmID, &action, &generation, &resourceType, &requestRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return jobs.ErrStaleLease
	}
	if err != nil {
		return err
	}
	if resourceType == "storage" {
		var storageTask catalog.HostStorageTask
		if err := json.Unmarshal(requestRaw, &storageTask); err != nil {
			return catalog.ErrInvalidSpecification
		}
		if err := completeStorageTaskTxWithBackupResult(ctx, tx, projectID, action, storageTask, resultVMState, backupResult); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if !generation.Valid {
		return jobs.ErrStaleLease
	}
	expected, target := "provisioning", "stopped"
	switch action {
	case "create":
		expected = "queued"
	case "start":
		target = "running"
	case "delete":
		expected, target = "deleting", "deleted"
	case "migrate":
		var migReq struct {
			MigrationID  string `json:"migration_id"`
			TargetHostID string `json:"target_host_id"`
		}
		if err := json.Unmarshal(requestRaw, &migReq); err != nil || !catalog.ValidUUID(migReq.TargetHostID) {
			return catalog.ErrInvalidSpecification
		}
		tag, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
			SET host_id = $4, state = 'running', observed_generation = $3, updated_at = now()
			WHERE project_id = $1 AND id = $2 AND desired_generation = $3 AND state = 'migrating' AND observed_generation < $3`,
			projectID, vmID, generation.Int64, migReq.TargetHostID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return jobs.ErrStaleLease
		}
		if err := relocateVMOwnedResourcesTx(ctx, tx, projectID, vmID, migReq.TargetHostID); err != nil {
			return err
		}
		if catalog.ValidUUID(migReq.MigrationID) {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_migrations
				SET state = 'completed', completed_at = clock_timestamp()
				WHERE id = $1 AND project_id = $2`, migReq.MigrationID, projectID); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}
	tag, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
		SET state = $4, observed_generation = $3, updated_at = now()
		WHERE project_id = $1 AND id = $2 AND desired_generation = $3 AND state = $5 AND observed_generation < $3`,
		projectID, vmID, generation.Int64, target, expected)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return jobs.ErrStaleLease
	}
	if action == "delete" {
		var poolID string
		var sizeBytes int64
		err = tx.QueryRow(ctx, `UPDATE latticeve.vm_root_disk_intents
			SET released_at = clock_timestamp()
			WHERE vm_id = $1 AND released_at IS NULL
			RETURNING storage_pool_id::text, size_bytes`, vmID).Scan(&poolID, &sizeBytes)
		if err == nil {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools
				SET reserved_bytes = GREATEST(0, reserved_bytes - $2), updated_at = clock_timestamp()
				WHERE id = $1`, poolID, sizeBytes); err != nil {
				return err
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET state = 'deleting', updated_at = now()
			WHERE project_id = $2 AND state <> 'deleting' AND (
				(owner_type = 'vm' AND owner_id = $1)
				OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1 AND port_id IS NOT NULL)
			)`, vmID, projectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.floating_ips
			SET port_id = NULL, fixed_ip = NULL,
				state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'pending' END,
				desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE project_id = $2 AND port_id IN (
				SELECT id FROM latticeve.network_ports
				WHERE project_id = $2 AND (
					(owner_type = 'vm' AND owner_id = $1)
					OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1 AND port_id IS NOT NULL)
				)
			)`, vmID, projectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET port_id = NULL, updated_at = clock_timestamp()
			WHERE project_id = $2 AND vm_id = $1 AND port_id IS NOT NULL`, vmID, projectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes
			SET state = 'available', attached_vm_id = NULL, device_name = '', updated_at = clock_timestamp()
			WHERE project_id = $2 AND attached_vm_id = $1 AND state IN ('attached', 'attaching', 'detaching')`, vmID, projectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.isos
			SET attached_vm_id = NULL, updated_at = clock_timestamp()
			WHERE attached_vm_id = $1 AND (project_id = $2 OR project_id IS NULL)`, vmID, projectID); err != nil {
			return err
		}
		if err := releaseVMPCIDevicesTx(ctx, tx, vmID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (c *Catalog) FailHostVMTask(ctx context.Context, hostID string, fingerprint []byte, jobID string, fencingToken int64, cause error, retryAfter time.Duration) error {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || !catalog.ValidUUID(jobID) || fencingToken <= 0 || cause == nil || retryAfter < 0 || retryAfter > 24*time.Hour {
		return catalog.ErrInvalidSpecification
	}
	if err := c.VerifyHostCertificate(ctx, hostID, fingerprint); err != nil {
		return err
	}
	message := strings.ReplaceAll(strings.ToValidUTF8(cause.Error(), "?"), "\x00", "?")
	if len(message) > 2048 {
		message = message[:2048]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var projectID, resourceID, action, resourceType, status string
	var requestRaw []byte
	var generation pgtype.Int8
	err = tx.QueryRow(ctx, `UPDATE latticeve.jobs SET
		status = CASE WHEN attempts < max_attempts THEN 'queued' ELSE 'failed' END,
		available_at = clock_timestamp() + make_interval(secs => $5::double precision),
		lease_owner = NULL, lease_until = NULL, last_error = $4, updated_at = now()
		WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND fencing_token = $3 AND lease_until > clock_timestamp()
		RETURNING project_id::text, resource_id::text, action, resource_type, request, status, vm_generation`,
		jobID, hostLeaseOwner(hostID), fencingToken, message, retryAfter.Seconds()).
		Scan(&projectID, &resourceID, &action, &resourceType, &requestRaw, &status, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return jobs.ErrStaleLease
	}
	if err != nil {
		return err
	}
	if status == "failed" {
		if resourceType == "storage" {
			var storageTask catalog.HostStorageTask
			if err := json.Unmarshal(requestRaw, &storageTask); err != nil {
				return catalog.ErrInvalidSpecification
			}
			if err := markStorageResourceFailedTx(ctx, tx, projectID, action, storageTask, message); err != nil {
				return err
			}
		} else if resourceType == "vm" {
			if action == "migrate" {
				if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines
					SET state = 'running', observed_generation = desired_generation, updated_at = now()
					WHERE id = $1 AND project_id = $2 AND state = 'migrating'`, resourceID, projectID); err != nil {
					return err
				}
				var migReq struct {
					MigrationID string `json:"migration_id"`
				}
				if err := json.Unmarshal(requestRaw, &migReq); err == nil && catalog.ValidUUID(migReq.MigrationID) {
					if _, err := tx.Exec(ctx, `UPDATE latticeve.vm_migrations
						SET state = 'failed', error = $3, completed_at = clock_timestamp()
						WHERE id = $1 AND project_id = $2`, migReq.MigrationID, projectID, message); err != nil {
						return err
					}
				}
			} else {
				if _, err := tx.Exec(ctx, `WITH finished AS (
					SELECT $1::uuid AS id, $2::uuid AS resource_id, $3::uuid AS project_id,
						$4::bigint AS vm_generation, $5::text AS action, 'failed'::text AS status
				)`+markFailedHostVM, jobID, resourceID, projectID, generation.Int64, action); err != nil {
					return err
				}
				if action == "create" {
					if err := releaseVMPCIDevicesTx(ctx, tx, resourceID); err != nil {
						return err
					}
					if err := releaseVMRootDiskReservationTx(ctx, tx, resourceID); err != nil {
						return err
					}
				}
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if status == "queued" && retryAfter <= 0 {
		c.notifyTaskQueued("")
	}
	return nil
}
