package database

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

// CreateTemplateFromVM creates a preparing template from a stopped VM's root disk
// and queues a host storage task (vm_export_template) to convert/stream the root
// disk image into controller Secondary Storage.
func (c *Catalog) CreateTemplateFromVM(ctx context.Context, actor catalog.Principal, spec catalog.CreateTemplateFromVMSpec) (catalog.Template, error) {
	name := strings.TrimSpace(spec.Name)
	osType := strings.TrimSpace(spec.OSType)
	if osType == "" {
		osType = "linux"
	}
	if !validIdentity(actor) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VMID) ||
		name == "" || len([]rune(name)) > 128 || !utf8.ValidString(name) || strings.ContainsRune(name, '\x00') ||
		len([]rune(osType)) > 64 || !utf8.ValidString(osType) || strings.ContainsRune(osType, '\x00') ||
		spec.MinimumCPUs < 0 || spec.MinimumMemoryBytes < 0 {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Template{}, err
	}
	defer tx.Rollback(context.Background())

	var vmName, vmState, vmRuntime, vmFirmware, hostID, poolID, rootDiskID, hostArch string
	var vmTPMEnabled bool
	var vmCPUs int
	var vmMemBytes, vmRootDiskBytes int64
	err = tx.QueryRow(ctx, `SELECT vm.name, vm.state, vm.runtime, vm.firmware, vm.tpm_enabled,
			coalesce(vm.host_id::text, ''), coalesce(vm.storage_pool_id::text, ''), coalesce(vm.root_disk_id::text, ''),
			vm.cpus, vm.memory_bytes, vm.root_disk_bytes, coalesce(h.architecture, '')
		FROM latticeve.virtual_machines vm
		LEFT JOIN latticeve.hosts h ON h.id = vm.host_id
		WHERE vm.id = $1 AND vm.project_id = $2 AND vm.state <> 'deleted'
		FOR UPDATE OF vm`, spec.VMID, spec.ProjectID).
		Scan(&vmName, &vmState, &vmRuntime, &vmFirmware, &vmTPMEnabled, &hostID, &poolID, &rootDiskID, &vmCPUs, &vmMemBytes, &vmRootDiskBytes, &hostArch)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Template{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Template{}, err
	}
	if vmState != "stopped" {
		return catalog.Template{}, fmt.Errorf("%w: VM must be stopped before exporting as a template (current state: %q)", catalog.ErrConflict, vmState)
	}
	if !catalog.ValidUUID(hostID) || !catalog.ValidUUID(poolID) || !catalog.ValidUUID(rootDiskID) {
		return catalog.Template{}, fmt.Errorf("%w: VM does not have a provisioned root disk on a host and storage pool", catalog.ErrConflict)
	}
	var hostReady bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.hosts WHERE id = $1 AND state = 'enabled' AND last_heartbeat_at IS NOT NULL)`, hostID).Scan(&hostReady); err != nil {
		return catalog.Template{}, err
	}
	if !hostReady {
		return catalog.Template{}, fmt.Errorf("%w: VM's compute host is offline or disabled", catalog.ErrConflict)
	}
	busy, err := activeStorageJobTx(ctx, tx, spec.ProjectID, spec.VMID)
	if err != nil {
		return catalog.Template{}, err
	}
	if busy {
		return catalog.Template{}, fmt.Errorf("%w: VM already has an active storage operation in progress", catalog.ErrConflict)
	}
	poolPath, err := hostPoolPathTx(ctx, tx, hostID, poolID)
	if err != nil {
		return catalog.Template{}, err
	}

	hostArch = strings.ToLower(strings.TrimSpace(hostArch))
	if hostArch == "" {
		hostArch = "amd64"
	}
	arch := strings.ToLower(strings.TrimSpace(spec.Architecture))
	if arch == "" {
		arch = hostArch
	}
	if arch != hostArch {
		return catalog.Template{}, fmt.Errorf("%w: requested architecture %q does not match VM host architecture %q", catalog.ErrInvalidSpecification, arch, hostArch)
	}
	if arch != "amd64" && arch != "arm64" {
		return catalog.Template{}, fmt.Errorf("%w: architecture must be amd64 or arm64", catalog.ErrInvalidSpecification)
	}

	format := "raw"
	if vmRuntime == "firecracker" {
		format = "firecracker_ext4"
	}
	if vmFirmware == "" {
		vmFirmware = "bios"
	}
	minCPUs := spec.MinimumCPUs
	if minCPUs <= 0 {
		minCPUs = 1
	}
	minMem := spec.MinimumMemoryBytes
	if minMem <= 0 {
		minMem = 512 << 20
	}

	var projectArg any
	if !spec.Global {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.templates WHERE project_id = $1`, spec.ProjectID).Scan(&count); err != nil {
			return catalog.Template{}, err
		}
		if count >= maxProjectTemplates {
			return catalog.Template{}, catalog.ErrQuotaExceeded
		}
		hasLimit, remaining, err := templateQuotaRemaining(ctx, tx, spec.ProjectID, "00000000-0000-0000-0000-000000000000")
		if err != nil {
			return catalog.Template{}, err
		}
		if hasLimit && vmRootDiskBytes > remaining {
			return catalog.Template{}, catalog.ErrQuotaExceeded
		}
		projectArg = spec.ProjectID
	}

	templateID, err := newUUID()
	if err != nil {
		return catalog.Template{}, err
	}
	imageRef := "vm://" + spec.VMID
	item, err := scanTemplate(tx.QueryRow(ctx, `INSERT INTO latticeve.templates
		(id, project_id, name, image_ref, os_type, format, architecture, firmware, tpm_enabled, minimum_cpus, minimum_memory_bytes, state, source_vm_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'preparing', $12)
		RETURNING `+templateColumns,
		templateID, projectArg, name, imageRef, osType, format, arch, vmFirmware, vmTPMEnabled, minCPUs, minMem, spec.VMID))
	if err != nil {
		return catalog.Template{}, mapConflict(err)
	}

	if err := submitStorageJobTx(ctx, tx, spec.ProjectID, hostID, spec.VMID, "vm_export_template", catalog.HostStorageTask{
		ProjectID:     spec.ProjectID,
		VMID:          spec.VMID,
		VMName:        vmName,
		Runtime:       vmRuntime,
		Format:        format,
		SizeBytes:     vmRootDiskBytes,
		StoragePoolID: poolID,
		PoolPath:      poolPath,
		TemplateID:    templateID,
		RootDiskID:    rootDiskID,
	}); err != nil {
		return catalog.Template{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return catalog.Template{}, err
	}
	c.notifyTaskQueued(hostID)
	return item, nil
}

// CreateTemplateFromSnapshot creates a preparing template from a ready VM
// snapshot's immutable root disk artifact without requiring the source VM to be
// stopped, and queues a vm_export_template storage job.
func (c *Catalog) CreateTemplateFromSnapshot(ctx context.Context, actor catalog.Principal, spec catalog.CreateTemplateFromSnapshotSpec) (catalog.Template, error) {
	name := strings.TrimSpace(spec.Name)
	osType := strings.TrimSpace(spec.OSType)
	if osType == "" {
		osType = "linux"
	}
	if !validIdentity(actor) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.SnapshotID) ||
		name == "" || len([]rune(name)) > 128 || !utf8.ValidString(name) || strings.ContainsRune(name, '\x00') ||
		len([]rune(osType)) > 64 || !utf8.ValidString(osType) || strings.ContainsRune(osType, '\x00') ||
		spec.MinimumCPUs < 0 || spec.MinimumMemoryBytes < 0 {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Template{}, err
	}
	defer tx.Rollback(context.Background())

	snap, err := scanVMSnapshot(tx.QueryRow(ctx, `SELECT id::text, project_id::text, vm_id::text, coalesce(policy_id::text, ''), name, description, include_memory, quiesce, size_bytes,
			coalesce(host_id::text, ''), disks, error, state, created_at
		FROM latticeve.vm_snapshots WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR SHARE`, spec.SnapshotID, spec.ProjectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Template{}, fmt.Errorf("%w: VM snapshot not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.Template{}, err
	}
	if snap.State != "ready" {
		return catalog.Template{}, fmt.Errorf("%w: snapshot must be in ready state to export as a template (current state: %q)", catalog.ErrConflict, snap.State)
	}
	var rootDisk *catalog.VMSnapshotDisk
	for i := range snap.Disks {
		if snap.Disks[i].Kind == "root" {
			rootDisk = &snap.Disks[i]
			break
		}
	}
	if rootDisk == nil || !catalog.ValidUUID(rootDisk.StoragePoolID) || !catalog.ValidUUID(rootDisk.DiskID) {
		return catalog.Template{}, fmt.Errorf("%w: snapshot has no root disk artifact recorded", catalog.ErrConflict)
	}

	var vmName, vmRuntime, vmFirmware string
	var vmTPMEnabled bool
	var vmRootDiskBytes int64
	err = tx.QueryRow(ctx, `SELECT name, runtime, firmware, tpm_enabled, root_disk_bytes
		FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2`,
		snap.VMID, spec.ProjectID).Scan(&vmName, &vmRuntime, &vmFirmware, &vmTPMEnabled, &vmRootDiskBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Template{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Template{}, err
	}

	var zoneID string
	if err := tx.QueryRow(ctx, `SELECT zone_id::text FROM latticeve.storage_pools WHERE id = $1`, rootDisk.StoragePoolID).Scan(&zoneID); err != nil {
		return catalog.Template{}, err
	}
	targetHostID, err := selectHostForStoragePool(ctx, tx, snap.HostID, zoneID, rootDisk.StoragePoolID)
	if err != nil {
		return catalog.Template{}, err
	}
	var hostReady bool
	var hostArch string
	if err := tx.QueryRow(ctx, `SELECT (state = 'enabled' AND last_heartbeat_at IS NOT NULL), coalesce(architecture, '')
		FROM latticeve.hosts WHERE id = $1`, targetHostID).Scan(&hostReady, &hostArch); err != nil {
		return catalog.Template{}, err
	}
	if !hostReady {
		return catalog.Template{}, fmt.Errorf("%w: compute host for snapshot storage pool is offline or disabled", catalog.ErrConflict)
	}
	poolPath, err := hostPoolPathTx(ctx, tx, targetHostID, rootDisk.StoragePoolID)
	if err != nil {
		return catalog.Template{}, err
	}

	hostArch = strings.ToLower(strings.TrimSpace(hostArch))
	if hostArch == "" {
		hostArch = "amd64"
	}
	arch := strings.ToLower(strings.TrimSpace(spec.Architecture))
	if arch == "" {
		arch = hostArch
	}
	if arch != hostArch {
		return catalog.Template{}, fmt.Errorf("%w: requested architecture %q does not match host architecture %q", catalog.ErrInvalidSpecification, arch, hostArch)
	}
	if arch != "amd64" && arch != "arm64" {
		return catalog.Template{}, fmt.Errorf("%w: architecture must be amd64 or arm64", catalog.ErrInvalidSpecification)
	}

	format := "raw"
	if vmRuntime == "firecracker" {
		format = "firecracker_ext4"
	}
	if vmFirmware == "" {
		vmFirmware = "bios"
	}
	sizeBytes := rootDisk.SizeBytes
	if sizeBytes <= 0 {
		sizeBytes = vmRootDiskBytes
	}
	minCPUs := spec.MinimumCPUs
	if minCPUs <= 0 {
		minCPUs = 1
	}
	minMem := spec.MinimumMemoryBytes
	if minMem <= 0 {
		minMem = 512 << 20
	}

	var projectArg any
	if !spec.Global {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.templates WHERE project_id = $1`, spec.ProjectID).Scan(&count); err != nil {
			return catalog.Template{}, err
		}
		if count >= maxProjectTemplates {
			return catalog.Template{}, catalog.ErrQuotaExceeded
		}
		hasLimit, remaining, err := templateQuotaRemaining(ctx, tx, spec.ProjectID, "00000000-0000-0000-0000-000000000000")
		if err != nil {
			return catalog.Template{}, err
		}
		if hasLimit && sizeBytes > remaining {
			return catalog.Template{}, catalog.ErrQuotaExceeded
		}
		projectArg = spec.ProjectID
	}

	templateID, err := newUUID()
	if err != nil {
		return catalog.Template{}, err
	}
	imageRef := "vm-snapshot://" + spec.SnapshotID
	item, err := scanTemplate(tx.QueryRow(ctx, `INSERT INTO latticeve.templates
		(id, project_id, name, image_ref, os_type, format, architecture, firmware, tpm_enabled, minimum_cpus, minimum_memory_bytes, state, source_vm_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'preparing', $12)
		RETURNING `+templateColumns,
		templateID, projectArg, name, imageRef, osType, format, arch, vmFirmware, vmTPMEnabled, minCPUs, minMem, snap.VMID))
	if err != nil {
		return catalog.Template{}, mapConflict(err)
	}

	if err := submitStorageJobTx(ctx, tx, spec.ProjectID, targetHostID, snap.ID, "vm_export_template", catalog.HostStorageTask{
		ProjectID:        spec.ProjectID,
		VMID:             snap.VMID,
		VMName:           vmName,
		Runtime:          vmRuntime,
		Format:           format,
		SizeBytes:        sizeBytes,
		StoragePoolID:    rootDisk.StoragePoolID,
		PoolPath:         poolPath,
		SourceSnapshotID: snap.ID,
		TemplateID:       templateID,
		RootDiskID:       rootDisk.DiskID,
		Disks: []catalog.HostStorageDisk{{
			Kind:          "root",
			DiskID:        rootDisk.DiskID,
			Format:        rootDisk.Format,
			SizeBytes:     sizeBytes,
			StoragePoolID: rootDisk.StoragePoolID,
			PoolPath:      poolPath,
		}},
	}); err != nil {
		return catalog.Template{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return catalog.Template{}, err
	}
	c.notifyTaskQueued(targetHostID)
	return item, nil
}

// HostCanUploadExportTemplate verifies that the authenticated host holds an
// active vm_export_template storage job lease for templateID.
func (c *Catalog) HostCanUploadExportTemplate(ctx context.Context, hostID string, fingerprint []byte, jobID string, fence int64, templateID string) error {
	if !catalog.ValidUUID(hostID) || len(fingerprint) != sha256.Size || !catalog.ValidUUID(jobID) || fence <= 0 || !catalog.ValidUUID(templateID) {
		return catalog.ErrInvalidSpecification
	}
	if err := c.VerifyHostCertificate(ctx, hostID, fingerprint); err != nil {
		return err
	}
	var allowed bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.jobs j
		WHERE j.id = $1::uuid
			AND j.resource_type = 'storage'
			AND j.action = 'vm_export_template'
			AND j.status = 'running'
			AND j.lease_owner = $2
			AND j.fencing_token = $3
			AND j.lease_until > clock_timestamp()
			AND lower(coalesce(j.request->>'template_id', '')) = lower($4)
	)`, jobID, hostLeaseOwner(hostID), fence, templateID).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return catalog.ErrForbidden
	}
	return nil
}
