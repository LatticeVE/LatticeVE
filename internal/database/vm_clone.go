package database

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) CloneVMFromSnapshot(ctx context.Context, actor catalog.Principal, spec catalog.VMCloneFromSnapshotSpec) (catalog.VM, error) {
	name := strings.TrimSpace(spec.Name)
	if !validIdentity(actor) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.SnapshotID) ||
		name == "" || len([]rune(name)) > 128 || !utf8.ValidString(name) || strings.ContainsRune(name, '\x00') ||
		(spec.OfferingID != "" && !catalog.ValidUUID(spec.OfferingID)) ||
		(spec.NetworkID != "" && !catalog.ValidUUID(spec.NetworkID)) ||
		len(spec.SSHAuthorizedKeys) > 16 || len(spec.SSHKeyIDs) > 16 {
		return catalog.VM{}, catalog.ErrInvalidSpecification
	}
	for _, id := range spec.SSHKeyIDs {
		if !catalog.ValidUUID(id) {
			return catalog.VM{}, catalog.ErrInvalidSpecification
		}
	}
	for _, key := range spec.SSHAuthorizedKeys {
		if strings.TrimSpace(key) == "" || len(key) > 2048 || !utf8.ValidString(key) || strings.ContainsAny(key, "\r\n\x00") {
			return catalog.VM{}, catalog.ErrInvalidSpecification
		}
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.VM{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, spec.ProjectID); err != nil {
		return catalog.VM{}, err
	}

	snap, err := scanVMSnapshot(tx.QueryRow(ctx, `SELECT id::text, project_id::text, vm_id::text, coalesce(policy_id::text, ''), name, description, include_memory, quiesce, size_bytes,
			coalesce(host_id::text, ''), disks, error, state, created_at
		FROM latticeve.vm_snapshots WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR SHARE`, spec.SnapshotID, spec.ProjectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, fmt.Errorf("%w: VM snapshot not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.VM{}, err
	}
	if snap.State != "ready" {
		return catalog.VM{}, fmt.Errorf("%w: snapshot must be in ready state to clone (current state: %q)", catalog.ErrConflict, snap.State)
	}
	if len(snap.Disks) == 0 {
		return catalog.VM{}, fmt.Errorf("%w: snapshot has no disk artifacts recorded", catalog.ErrConflict)
	}

	var srcTemplateID, srcOfferingID, srcRuntime, srcFirmware, srcPoolID string
	var srcTPMEnabled bool
	var srcRootDiskBytes int64
	err = tx.QueryRow(ctx, `SELECT coalesce(template_id::text, ''), offering_id::text, runtime, firmware, tpm_enabled, coalesce(storage_pool_id::text, ''), root_disk_bytes
		FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2`,
		snap.VMID, spec.ProjectID).Scan(&srcTemplateID, &srcOfferingID, &srcRuntime, &srcFirmware, &srcTPMEnabled, &srcPoolID, &srcRootDiskBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VM{}, err
	}

	offeringID := srcOfferingID
	if spec.OfferingID != "" {
		offeringID = spec.OfferingID
	}

	var cpus, minCPUs int
	var memoryBytes, diskBytes, minMemoryBytes, tplRawSize int64
	var tplFormat string
	var tplRawSHA []byte
	if srcTemplateID != "" {
		err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes, t.minimum_cpus, t.minimum_memory_bytes, t.format, coalesce(t.raw_size_bytes, 0), t.raw_sha256
			FROM latticeve.vm_offerings o CROSS JOIN latticeve.templates t
			WHERE o.id = $1 AND o.state = 'enabled' AND (o.project_id IS NULL OR o.project_id = $3)
				AND t.id = $2 AND (t.project_id IS NULL OR t.project_id = $3) FOR SHARE OF o, t`,
			offeringID, srcTemplateID, spec.ProjectID).Scan(&cpus, &memoryBytes, &diskBytes, &minCPUs, &minMemoryBytes, &tplFormat, &tplRawSize, &tplRawSHA)
	} else {
		err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes
			FROM latticeve.vm_offerings o
			WHERE o.id = $1 AND o.state = 'enabled' AND (o.project_id IS NULL OR o.project_id = $2) FOR SHARE OF o`,
			offeringID, spec.ProjectID).Scan(&cpus, &memoryBytes, &diskBytes)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VM{}, err
	}
	if cpus < minCPUs {
		return catalog.VM{}, fmt.Errorf("%w: instance type provides %d vCPU(s), but source template requires at least %d", catalog.ErrOfferingUnavailable, cpus, minCPUs)
	}
	if memoryBytes < minMemoryBytes {
		return catalog.VM{}, fmt.Errorf("%w: instance type provides %s memory, but source template requires at least %s", catalog.ErrOfferingUnavailable, formatHumanBytes(memoryBytes), formatHumanBytes(minMemoryBytes))
	}

	var rootDisk *catalog.VMSnapshotDisk
	var totalDataBytes int64
	for i := range snap.Disks {
		if snap.Disks[i].Kind == "root" {
			rootDisk = &snap.Disks[i]
		} else if snap.Disks[i].Kind == "data" {
			totalDataBytes += snap.Disks[i].SizeBytes
		}
	}
	if rootDisk == nil || !catalog.ValidUUID(rootDisk.StoragePoolID) {
		return catalog.VM{}, catalog.ErrConflict
	}
	if rootDisk.SizeBytes > 0 {
		diskBytes = rootDisk.SizeBytes
	} else if srcRootDiskBytes > 0 {
		diskBytes = srcRootDiskBytes
	}
	if diskBytes <= 0 || diskBytes%512 != 0 {
		return catalog.VM{}, catalog.ErrConflict
	}
	rootPoolID := rootDisk.StoragePoolID

	// Check project quotas (instances, vcpus, memory_bytes, storage_bytes).
	if err := lockProjectQuotaTx(ctx, tx, spec.ProjectID); err != nil {
		return catalog.VM{}, err
	}
	var usedInstances, usedCPUs, usedMemory int64
	if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(sum(cpus),0), COALESCE(sum(memory_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, spec.ProjectID).
		Scan(&usedInstances, &usedCPUs, &usedMemory); err != nil {
		return catalog.VM{}, err
	}
	usedDisk, err := storageUsedBytesTx(ctx, tx, spec.ProjectID)
	if err != nil {
		return catalog.VM{}, err
	}
	limits := make(map[string]int64)
	qRows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id = $1`, spec.ProjectID)
	if err != nil {
		return catalog.VM{}, err
	}
	for qRows.Next() {
		var r string
		var l int64
		if err := qRows.Scan(&r, &l); err != nil {
			qRows.Close()
			return catalog.VM{}, err
		}
		limits[r] = l
	}
	if err := qRows.Err(); err != nil {
		qRows.Close()
		return catalog.VM{}, err
	}
	qRows.Close()
	if err := quotaExceededErr(limits, "instances", usedInstances, 1); err != nil {
		return catalog.VM{}, err
	}
	if err := quotaExceededErr(limits, "vcpus", usedCPUs, int64(cpus)); err != nil {
		return catalog.VM{}, err
	}
	if err := quotaExceededErr(limits, "memory_bytes", usedMemory, memoryBytes); err != nil {
		return catalog.VM{}, err
	}
	if err := quotaExceededErr(limits, "storage_bytes", usedDisk, diskBytes+totalDataBytes); err != nil {
		return catalog.VM{}, err
	}

	var zoneID string
	var capacityBytes, reservedBytes int64
	if err := tx.QueryRow(ctx, `SELECT zone_id::text, capacity_bytes, reserved_bytes
		FROM latticeve.storage_pools WHERE id = $1 FOR UPDATE`, rootPoolID).
		Scan(&zoneID, &capacityBytes, &reservedBytes); err != nil {
		return catalog.VM{}, err
	}
	if capacityBytes-reservedBytes < diskBytes {
		return catalog.VM{}, fmt.Errorf("%w: storage pool has %s available, but clone requires %s", catalog.ErrConflict, formatHumanBytes(capacityBytes-reservedBytes), formatHumanBytes(diskBytes))
	}

	targetHostID, err := selectHostForStoragePool(ctx, tx, snap.HostID, zoneID, rootPoolID)
	if err != nil {
		return catalog.VM{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools SET reserved_bytes = reserved_bytes + $2, updated_at = clock_timestamp()
		WHERE id = $1`, rootPoolID, diskBytes); err != nil {
		return catalog.VM{}, err
	}

	newVMID, err := newUUID()
	if err != nil {
		return catalog.VM{}, err
	}
	newRootDiskID, err := newUUID()
	if err != nil {
		return catalog.VM{}, err
	}

	var userData string
	if len(spec.SSHAuthorizedKeys) > 0 {
		validatedKeys := make([]string, 0, len(spec.SSHAuthorizedKeys))
		for _, rawKey := range spec.SSHAuthorizedKeys {
			normKey, _, kErr := validateOpenSSHPublicKey(rawKey)
			if kErr != nil {
				return catalog.VM{}, kErr
			}
			validatedKeys = append(validatedKeys, normKey)
		}
		userData = injectCloudInitSSHKeys("", validatedKeys)
	}
	if len(spec.SSHKeyIDs) > 0 {
		pubKeys, err := resolveProjectSSHKeys(ctx, tx, spec.ProjectID, spec.SSHKeyIDs)
		if err != nil {
			return catalog.VM{}, err
		}
		userData = injectCloudInitSSHKeys(userData, pubKeys)
	}

	cloudInitEncrypted := false
	if userData != "" {
		userData, err = encryptScopedText("k3s_vm_bootstrap", "virtual_machines:cloud_init_user_data:"+newVMID, userData)
		if err != nil {
			return catalog.VM{}, err
		}
		cloudInitEncrypted = true
	}

	if srcFirmware == "" {
		srcFirmware = "bios"
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, firmware, tpm_enabled, state, cpus, memory_bytes, root_disk_bytes,
			host_id, storage_pool_id, preferred_storage_pool_id, root_disk_id, cloud_init_user_data, cloud_init_encrypted, desired_generation, observed_generation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'provisioning', $9, $10, $11, $12, $13, $13, $14, $15, $16, 1, 0)
		RETURNING `+vmColumns,
		newVMID, spec.ProjectID, name, nullableText(srcTemplateID), offeringID, srcRuntime, srcFirmware, srcTPMEnabled, cpus, memoryBytes, diskBytes,
		targetHostID, rootPoolID, newRootDiskID, userData, cloudInitEncrypted))
	if err != nil {
		return catalog.VM{}, mapConflict(err)
	}

	if spec.NetworkID != "" {
		var netState string
		err = tx.QueryRow(ctx, `SELECT state FROM latticeve.networks WHERE id = $1 AND project_id = $2 FOR SHARE`, spec.NetworkID, spec.ProjectID).Scan(&netState)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.VM{}, err
		}
		if netState == "deleting" || netState == "error" {
			return catalog.VM{}, catalog.ErrConflict
		}
		portID, err := newUUID()
		if err != nil {
			return catalog.VM{}, err
		}
		portMAC := deterministicPortMAC("latticeve-vm-" + newVMID)
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, host_id)
			VALUES ($1, $2, $3, 'vm', $4, $5::macaddr, $6)`,
			portID, spec.ProjectID, spec.NetworkID, newVMID, portMAC, targetHostID); err != nil {
			return catalog.VM{}, mapConflict(err)
		}
		if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, spec.ProjectID, portID); err != nil {
			return catalog.VM{}, err
		}
		alloc, err := allocateAutoPortIPsInTx(ctx, tx, spec.ProjectID, spec.NetworkID, portID, portMAC)
		if err != nil {
			return catalog.VM{}, err
		}
		if alloc.IPv4 != "" || alloc.IPv6 != "" {
			netCfg := renderCloudInitNetworkConfig(portMAC, alloc)
			if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET cloud_init_network_config = $2 WHERE id = $1`, newVMID, netCfg); err != nil {
				return catalog.VM{}, err
			}
		}
	}

	sourceHostDisks := make([]catalog.HostStorageDisk, 0, len(snap.Disks))
	targetHostDisks := make([]catalog.HostStorageDisk, 0, len(snap.Disks))
	for _, d := range snap.Disks {
		poolPath, err := hostPoolPathTx(ctx, tx, targetHostID, d.StoragePoolID)
		if err != nil {
			return catalog.VM{}, err
		}
		sourceHostDisks = append(sourceHostDisks, catalog.HostStorageDisk{
			Kind:          d.Kind,
			DiskID:        d.DiskID,
			VolumeID:      d.VolumeID,
			DeviceName:    d.DeviceName,
			Format:        d.Format,
			SizeBytes:     d.SizeBytes,
			StoragePoolID: d.StoragePoolID,
			PoolPath:      poolPath,
		})
		if d.Kind == "root" {
			targetHostDisks = append(targetHostDisks, catalog.HostStorageDisk{
				Kind:          "root",
				DiskID:        newRootDiskID,
				Format:        d.Format,
				SizeBytes:     diskBytes,
				StoragePoolID: rootPoolID,
				PoolPath:      poolPath,
			})
			continue
		}
		if d.Kind == "data" {
			newVolID, err := newUUID()
			if err != nil {
				return catalog.VM{}, err
			}
			volName := cloneVolumeName(name, d.DeviceName)
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.volumes
				(id, project_id, zone_id, storage_pool_id, name, size_bytes, format, state, attached_vm_id, device_name)
				VALUES ($1, $2, $3, $4, $5, $6, $7, 'attached', $8, $9)`,
				newVolID, spec.ProjectID, zoneID, d.StoragePoolID, volName, d.SizeBytes, d.Format, newVMID, d.DeviceName); err != nil {
				return catalog.VM{}, mapConflict(err)
			}
			targetHostDisks = append(targetHostDisks, catalog.HostStorageDisk{
				Kind:          "data",
				VolumeID:      newVolID,
				DeviceName:    d.DeviceName,
				Format:        d.Format,
				SizeBytes:     d.SizeBytes,
				StoragePoolID: d.StoragePoolID,
				PoolPath:      poolPath,
			})
		}
	}

	if err := submitStorageJobTx(ctx, tx, spec.ProjectID, targetHostID, newVMID, "vm_snapshot_clone", catalog.HostStorageTask{
		ProjectID:        spec.ProjectID,
		VMID:             newVMID,
		VMName:           name,
		Runtime:          srcRuntime,
		SourceSnapshotID: snap.ID,
		Disks:            sourceHostDisks,
		TargetDisks:      targetHostDisks,
	}); err != nil {
		return catalog.VM{}, err
	}

	var cloneJobID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.jobs
		WHERE project_id = $1 AND resource_id = $2 AND action = 'vm_snapshot_clone'
		ORDER BY created_at DESC LIMIT 1`, spec.ProjectID, newVMID).Scan(&cloneJobID); err != nil {
		return catalog.VM{}, err
	}
	var tplIDArg, tplSizeArg, tplSHAArg any
	if srcTemplateID != "" && tplRawSize > 0 && len(tplRawSHA) == 32 {
		tplIDArg, tplSizeArg, tplSHAArg = srcTemplateID, tplRawSize, tplRawSHA
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.vm_root_disk_intents
		(id, vm_id, create_job_id, vm_generation, host_id, storage_pool_id, size_bytes, template_id, raw_size_bytes, raw_sha256)
		VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8, $9)`,
		newRootDiskID, newVMID, cloneJobID, targetHostID, rootPoolID, diskBytes, tplIDArg, tplSizeArg, tplSHAArg); err != nil {
		return catalog.VM{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return catalog.VM{}, err
	}
	c.notifyTaskQueued(targetHostID)
	return vm, nil
}

// CloneVM directly clones a stopped VM (or a running KVM VM with optional
// filesystem quiescing/pause) into a new VM on the same host and storage pool.
func cloneVolumeName(name, deviceName string) string {
	suffix := "-" + deviceName
	runes := []rune(name)
	maxPrefix := 128 - len([]rune(suffix))
	if maxPrefix < 1 {
		maxPrefix = 1
	}
	if len(runes) > maxPrefix {
		runes = runes[:maxPrefix]
	}
	return strings.TrimRight(string(runes), "-") + suffix
}

func (c *Catalog) CloneVM(ctx context.Context, actor catalog.Principal, spec catalog.VMCloneSpec) (catalog.VM, error) {
	name := strings.TrimSpace(spec.Name)
	if !validIdentity(actor) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.SourceVMID) ||
		name == "" || len([]rune(name)) > 128 || !utf8.ValidString(name) || strings.ContainsRune(name, '\x00') ||
		(spec.OfferingID != "" && !catalog.ValidUUID(spec.OfferingID)) ||
		(spec.NetworkID != "" && !catalog.ValidUUID(spec.NetworkID)) ||
		len(spec.SSHAuthorizedKeys) > 16 || len(spec.SSHKeyIDs) > 16 {
		return catalog.VM{}, catalog.ErrInvalidSpecification
	}
	for _, id := range spec.SSHKeyIDs {
		if !catalog.ValidUUID(id) {
			return catalog.VM{}, catalog.ErrInvalidSpecification
		}
	}
	for _, key := range spec.SSHAuthorizedKeys {
		if strings.TrimSpace(key) == "" || len(key) > 2048 || !utf8.ValidString(key) || strings.ContainsAny(key, "\r\n\x00") {
			return catalog.VM{}, catalog.ErrInvalidSpecification
		}
	}

	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return catalog.VM{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, spec.ProjectID); err != nil {
		return catalog.VM{}, err
	}
	// Lock attached data volumes before the source VM to match AttachVolume and
	// other volume operations, which lock volume rows before the VM row.
	if spec.IncludeVolumes {
		lockRows, lockErr := tx.Query(ctx, `SELECT id FROM latticeve.volumes
			WHERE project_id = $1 AND attached_vm_id = $2 AND state = 'attached'
			ORDER BY id FOR SHARE`, spec.ProjectID, spec.SourceVMID)
		if lockErr != nil {
			return catalog.VM{}, lockErr
		}
		for lockRows.Next() {
		}
		if err := lockRows.Err(); err != nil {
			lockRows.Close()
			return catalog.VM{}, err
		}
		lockRows.Close()
	}

	var srcTemplateID, srcOfferingID, srcRuntime, srcFirmware, srcState, srcHostID, srcPoolID, srcRootDiskID string
	var srcTPMEnabled bool
	var srcRootDiskBytes int64
	err = tx.QueryRow(ctx, `SELECT coalesce(template_id::text, ''), offering_id::text, runtime, firmware, tpm_enabled,
			state, coalesce(host_id::text, ''), coalesce(storage_pool_id::text, ''), coalesce(root_disk_id::text, ''), root_disk_bytes
		FROM latticeve.virtual_machines
		WHERE id = $1 AND project_id = $2 AND state <> 'deleted'
		FOR UPDATE`, spec.SourceVMID, spec.ProjectID).
		Scan(&srcTemplateID, &srcOfferingID, &srcRuntime, &srcFirmware, &srcTPMEnabled,
			&srcState, &srcHostID, &srcPoolID, &srcRootDiskID, &srcRootDiskBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, fmt.Errorf("%w: source VM not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.VM{}, err
	}
	if srcState != "stopped" && srcState != "running" {
		return catalog.VM{}, fmt.Errorf("%w: source VM must be stopped or running to clone (current state: %q)", catalog.ErrConflict, srcState)
	}
	if srcRuntime == "firecracker" && (srcState == "running" || spec.Quiesce) {
		return catalog.VM{}, fmt.Errorf("%w: stop Firecracker VM before cloning (quiesce is KVM-only)", catalog.ErrUnsupportedFeature)
	}
	if !catalog.ValidUUID(srcHostID) || !catalog.ValidUUID(srcPoolID) || !catalog.ValidUUID(srcRootDiskID) {
		return catalog.VM{}, fmt.Errorf("%w: source VM does not have a provisioned root disk on a host and storage pool", catalog.ErrConflict)
	}
	var hostReady bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.hosts WHERE id = $1 AND state = 'enabled' AND last_heartbeat_at IS NOT NULL)`, srcHostID).Scan(&hostReady); err != nil {
		return catalog.VM{}, err
	}
	if !hostReady {
		return catalog.VM{}, fmt.Errorf("%w: source VM's compute host is offline or disabled", catalog.ErrConflict)
	}
	busy, err := activeStorageJobTx(ctx, tx, spec.ProjectID, spec.SourceVMID)
	if err != nil {
		return catalog.VM{}, err
	}
	if busy {
		return catalog.VM{}, fmt.Errorf("%w: source VM already has an active storage operation in progress", catalog.ErrConflict)
	}

	offeringID := srcOfferingID
	if spec.OfferingID != "" {
		offeringID = spec.OfferingID
	}

	var cpus, minCPUs int
	var memoryBytes, diskBytes, minMemoryBytes, tplRawSize int64
	var tplFormat string
	var tplRawSHA []byte
	if srcTemplateID != "" {
		err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes, t.minimum_cpus, t.minimum_memory_bytes, t.format, coalesce(t.raw_size_bytes, 0), t.raw_sha256
			FROM latticeve.vm_offerings o CROSS JOIN latticeve.templates t
			WHERE o.id = $1 AND o.state = 'enabled' AND (o.project_id IS NULL OR o.project_id = $3)
				AND t.id = $2 AND (t.project_id IS NULL OR t.project_id = $3) FOR SHARE OF o, t`,
			offeringID, srcTemplateID, spec.ProjectID).Scan(&cpus, &memoryBytes, &diskBytes, &minCPUs, &minMemoryBytes, &tplFormat, &tplRawSize, &tplRawSHA)
	} else {
		err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes
			FROM latticeve.vm_offerings o
			WHERE o.id = $1 AND o.state = 'enabled' AND (o.project_id IS NULL OR o.project_id = $2) FOR SHARE OF o`,
			offeringID, spec.ProjectID).Scan(&cpus, &memoryBytes, &diskBytes)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VM{}, err
	}
	if cpus < minCPUs {
		return catalog.VM{}, fmt.Errorf("%w: instance type provides %d vCPU(s), but source template requires at least %d", catalog.ErrOfferingUnavailable, cpus, minCPUs)
	}
	if memoryBytes < minMemoryBytes {
		return catalog.VM{}, fmt.Errorf("%w: instance type provides %s memory, but source template requires at least %s", catalog.ErrOfferingUnavailable, formatHumanBytes(memoryBytes), formatHumanBytes(minMemoryBytes))
	}
	if srcRootDiskBytes > 0 {
		diskBytes = srcRootDiskBytes
	}
	if diskBytes <= 0 || diskBytes%512 != 0 {
		return catalog.VM{}, catalog.ErrConflict
	}

	type srcVol struct {
		id, poolID, format, deviceName string
		sizeBytes                      int64
	}
	var srcVols []srcVol
	var totalDataBytes int64
	if spec.IncludeVolumes {
		vRows, err := tx.Query(ctx, `SELECT id::text, coalesce(storage_pool_id::text, ''), size_bytes, format, device_name
			FROM latticeve.volumes
			WHERE project_id = $1 AND attached_vm_id = $2 AND state = 'attached'
			ORDER BY device_name FOR SHARE`, spec.ProjectID, spec.SourceVMID)
		if err != nil {
			return catalog.VM{}, err
		}
		for vRows.Next() {
			var v srcVol
			if err := vRows.Scan(&v.id, &v.poolID, &v.sizeBytes, &v.format, &v.deviceName); err != nil {
				vRows.Close()
				return catalog.VM{}, err
			}
			if v.poolID == "" {
				v.poolID = srcPoolID
			}
			if !catalog.ValidUUID(v.poolID) {
				vRows.Close()
				return catalog.VM{}, fmt.Errorf("%w: source volume has no storage pool", catalog.ErrConflict)
			}
			totalDataBytes += v.sizeBytes
			srcVols = append(srcVols, v)
		}
		if err := vRows.Err(); err != nil {
			vRows.Close()
			return catalog.VM{}, err
		}
		vRows.Close()
	}

	// Check project quotas (instances, vcpus, memory_bytes, storage_bytes).
	if err := lockProjectQuotaTx(ctx, tx, spec.ProjectID); err != nil {
		return catalog.VM{}, err
	}
	var usedInstances, usedCPUs, usedMemory int64
	if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(sum(cpus),0), COALESCE(sum(memory_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, spec.ProjectID).
		Scan(&usedInstances, &usedCPUs, &usedMemory); err != nil {
		return catalog.VM{}, err
	}
	usedDisk, err := storageUsedBytesTx(ctx, tx, spec.ProjectID)
	if err != nil {
		return catalog.VM{}, err
	}
	limits := make(map[string]int64)
	qRows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id = $1`, spec.ProjectID)
	if err != nil {
		return catalog.VM{}, err
	}
	for qRows.Next() {
		var r string
		var l int64
		if err := qRows.Scan(&r, &l); err != nil {
			qRows.Close()
			return catalog.VM{}, err
		}
		limits[r] = l
	}
	if err := qRows.Err(); err != nil {
		qRows.Close()
		return catalog.VM{}, err
	}
	qRows.Close()
	if err := quotaExceededErr(limits, "instances", usedInstances, 1); err != nil {
		return catalog.VM{}, err
	}
	if err := quotaExceededErr(limits, "vcpus", usedCPUs, int64(cpus)); err != nil {
		return catalog.VM{}, err
	}
	if err := quotaExceededErr(limits, "memory_bytes", usedMemory, memoryBytes); err != nil {
		return catalog.VM{}, err
	}
	if err := quotaExceededErr(limits, "storage_bytes", usedDisk, diskBytes+totalDataBytes); err != nil {
		return catalog.VM{}, err
	}

	// Lock all needed storage pools in deterministic UUID order to prevent deadlocks.
	poolNeeded := map[string]int64{srcPoolID: diskBytes}
	for _, v := range srcVols {
		poolNeeded[v.poolID] += v.sizeBytes
	}
	poolIDs := make([]string, 0, len(poolNeeded))
	for pid := range poolNeeded {
		poolIDs = append(poolIDs, pid)
	}
	sort.Strings(poolIDs)
	var zoneID string
	for _, pid := range poolIDs {
		var pZone string
		var capBytes, resBytes int64
		if err := tx.QueryRow(ctx, `SELECT zone_id::text, capacity_bytes, reserved_bytes
			FROM latticeve.storage_pools WHERE id = $1 FOR UPDATE`, pid).
			Scan(&pZone, &capBytes, &resBytes); err != nil {
			return catalog.VM{}, err
		}
		if pid == srcPoolID {
			zoneID = pZone
		}
		if capBytes-resBytes < poolNeeded[pid] {
			return catalog.VM{}, fmt.Errorf("%w: storage pool has %s available, but clone requires %s", catalog.ErrConflict, formatHumanBytes(capBytes-resBytes), formatHumanBytes(poolNeeded[pid]))
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.storage_pools SET reserved_bytes = reserved_bytes + $2, updated_at = clock_timestamp()
		WHERE id = $1`, srcPoolID, diskBytes); err != nil {
		return catalog.VM{}, err
	}

	networkID := spec.NetworkID
	if networkID == "" {
		_ = tx.QueryRow(ctx, `SELECT p.network_id::text
			FROM latticeve.network_ports p
			JOIN latticeve.networks n ON n.id = p.network_id
			WHERE p.project_id = $1 AND p.owner_type = 'vm' AND p.owner_id = $2
				AND p.state <> 'deleting' AND n.state NOT IN ('deleting', 'error')
			ORDER BY p.nic_index, p.created_at LIMIT 1`, spec.ProjectID, spec.SourceVMID).Scan(&networkID)
	}

	newVMID, err := newUUID()
	if err != nil {
		return catalog.VM{}, err
	}
	newRootDiskID, err := newUUID()
	if err != nil {
		return catalog.VM{}, err
	}

	var userData string
	if len(spec.SSHAuthorizedKeys) > 0 {
		validatedKeys := make([]string, 0, len(spec.SSHAuthorizedKeys))
		for _, rawKey := range spec.SSHAuthorizedKeys {
			normKey, _, kErr := validateOpenSSHPublicKey(rawKey)
			if kErr != nil {
				return catalog.VM{}, kErr
			}
			validatedKeys = append(validatedKeys, normKey)
		}
		userData = injectCloudInitSSHKeys("", validatedKeys)
	}
	if len(spec.SSHKeyIDs) > 0 {
		pubKeys, err := resolveProjectSSHKeys(ctx, tx, spec.ProjectID, spec.SSHKeyIDs)
		if err != nil {
			return catalog.VM{}, err
		}
		userData = injectCloudInitSSHKeys(userData, pubKeys)
	}
	cloudInitEncrypted := false
	if userData != "" {
		userData, err = encryptScopedText("k3s_vm_bootstrap", "virtual_machines:cloud_init_user_data:"+newVMID, userData)
		if err != nil {
			return catalog.VM{}, err
		}
		cloudInitEncrypted = true
	}

	if srcFirmware == "" {
		srcFirmware = "bios"
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, firmware, tpm_enabled, state, cpus, memory_bytes, root_disk_bytes,
			host_id, storage_pool_id, preferred_storage_pool_id, root_disk_id, cloud_init_user_data, cloud_init_encrypted, desired_generation, observed_generation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'provisioning', $9, $10, $11, $12, $13, $13, $14, $15, $16, 1, 0)
		RETURNING `+vmColumns,
		newVMID, spec.ProjectID, name, nullableText(srcTemplateID), offeringID, srcRuntime, srcFirmware, srcTPMEnabled, cpus, memoryBytes, diskBytes,
		srcHostID, srcPoolID, newRootDiskID, userData, cloudInitEncrypted))
	if err != nil {
		return catalog.VM{}, mapConflict(err)
	}

	if networkID != "" {
		var netState string
		err = tx.QueryRow(ctx, `SELECT state FROM latticeve.networks WHERE id = $1 AND project_id = $2 FOR SHARE`, networkID, spec.ProjectID).Scan(&netState)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, catalog.ErrNotFound
		}
		if err != nil {
			return catalog.VM{}, err
		}
		if netState == "deleting" || netState == "error" {
			return catalog.VM{}, catalog.ErrConflict
		}
		portID, err := newUUID()
		if err != nil {
			return catalog.VM{}, err
		}
		portMAC := deterministicPortMAC("latticeve-vm-" + newVMID)
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, host_id)
			VALUES ($1, $2, $3, 'vm', $4, $5::macaddr, $6)`,
			portID, spec.ProjectID, networkID, newVMID, portMAC, srcHostID); err != nil {
			return catalog.VM{}, mapConflict(err)
		}
		if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, spec.ProjectID, portID); err != nil {
			return catalog.VM{}, err
		}
		alloc, err := allocateAutoPortIPsInTx(ctx, tx, spec.ProjectID, networkID, portID, portMAC)
		if err != nil {
			return catalog.VM{}, err
		}
		if alloc.IPv4 != "" || alloc.IPv6 != "" {
			netCfg := renderCloudInitNetworkConfig(portMAC, alloc)
			if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET cloud_init_network_config = $2 WHERE id = $1`, newVMID, netCfg); err != nil {
				return catalog.VM{}, err
			}
		}
	}

	rootPoolPath, err := hostPoolPathTx(ctx, tx, srcHostID, srcPoolID)
	if err != nil {
		return catalog.VM{}, err
	}
	rootFormat := "qcow2"
	if srcRuntime == "firecracker" {
		rootFormat = "raw"
	}
	sourceHostDisks := []catalog.HostStorageDisk{{
		Kind:          "root",
		DiskID:        srcRootDiskID,
		Format:        rootFormat,
		SizeBytes:     diskBytes,
		StoragePoolID: srcPoolID,
		PoolPath:      rootPoolPath,
	}}
	targetHostDisks := []catalog.HostStorageDisk{{
		Kind:          "root",
		DiskID:        newRootDiskID,
		Format:        rootFormat,
		SizeBytes:     diskBytes,
		StoragePoolID: srcPoolID,
		PoolPath:      rootPoolPath,
	}}
	for _, v := range srcVols {
		poolPath, err := hostPoolPathTx(ctx, tx, srcHostID, v.poolID)
		if err != nil {
			return catalog.VM{}, err
		}
		newVolID, err := newUUID()
		if err != nil {
			return catalog.VM{}, err
		}
		volName := cloneVolumeName(name, v.deviceName)
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.volumes
			(id, project_id, zone_id, storage_pool_id, name, size_bytes, format, state, attached_vm_id, device_name)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'attached', $8, $9)`,
			newVolID, spec.ProjectID, zoneID, v.poolID, volName, v.sizeBytes, v.format, newVMID, v.deviceName); err != nil {
			return catalog.VM{}, mapConflict(err)
		}
		sourceHostDisks = append(sourceHostDisks, catalog.HostStorageDisk{
			Kind:          "data",
			VolumeID:      v.id,
			DeviceName:    v.deviceName,
			Format:        v.format,
			SizeBytes:     v.sizeBytes,
			StoragePoolID: v.poolID,
			PoolPath:      poolPath,
		})
		targetHostDisks = append(targetHostDisks, catalog.HostStorageDisk{
			Kind:          "data",
			VolumeID:      newVolID,
			DeviceName:    v.deviceName,
			Format:        v.format,
			SizeBytes:     v.sizeBytes,
			StoragePoolID: v.poolID,
			PoolPath:      poolPath,
		})
	}

	if err := submitStorageJobTx(ctx, tx, spec.ProjectID, srcHostID, newVMID, "vm_clone", catalog.HostStorageTask{
		ProjectID:   spec.ProjectID,
		SourceVMID:  spec.SourceVMID,
		VMID:        newVMID,
		VMName:      name,
		Runtime:     srcRuntime,
		Quiesce:     spec.Quiesce && srcState == "running",
		PauseVM:     srcState == "running",
		Disks:       sourceHostDisks,
		TargetDisks: targetHostDisks,
	}); err != nil {
		return catalog.VM{}, err
	}

	var cloneJobID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.jobs
		WHERE project_id = $1 AND resource_id = $2 AND action = 'vm_clone'
		ORDER BY created_at DESC LIMIT 1`, spec.ProjectID, newVMID).Scan(&cloneJobID); err != nil {
		return catalog.VM{}, err
	}
	var tplIDArg, tplSizeArg, tplSHAArg any
	if srcTemplateID != "" && tplRawSize > 0 && len(tplRawSHA) == 32 {
		tplIDArg, tplSizeArg, tplSHAArg = srcTemplateID, tplRawSize, tplRawSHA
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.vm_root_disk_intents
		(id, vm_id, create_job_id, vm_generation, host_id, storage_pool_id, size_bytes, template_id, raw_size_bytes, raw_sha256)
		VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8, $9)`,
		newRootDiskID, newVMID, cloneJobID, srcHostID, srcPoolID, diskBytes, tplIDArg, tplSizeArg, tplSHAArg); err != nil {
		return catalog.VM{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return catalog.VM{}, err
	}
	c.notifyTaskQueued(srcHostID)
	return vm, nil
}
