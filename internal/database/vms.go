package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
)

const vmColumns = `id::text, project_id::text, name, coalesce(template_id::text, ''), coalesce(iso_id::text, ''), offering_id::text, runtime,
	firmware, tpm_enabled,
	state, cpus, memory_bytes, root_disk_bytes, coalesce(host_id::text, ''), coalesce(storage_pool_id::text, ''), coalesce(preferred_storage_pool_id::text, ''), coalesce(root_disk_id::text, ''),
	desired_generation, observed_generation, created_at`

func scanVMRow(row interface{ Scan(...any) error }) (catalog.VM, error) {
	var vm catalog.VM
	err := row.Scan(&vm.ID, &vm.ProjectID, &vm.Name, &vm.TemplateID, &vm.ISOID, &vm.OfferingID, &vm.Runtime,
		&vm.Firmware, &vm.TPMEnabled,
		&vm.State, &vm.CPUs, &vm.MemoryBytes, &vm.RootDiskBytes, &vm.HostID, &vm.StoragePoolID, &vm.PreferredStoragePoolID, &vm.RootDiskID,
		&vm.DesiredGeneration, &vm.ObservedGeneration, &vm.CreatedAt)
	if err != nil {
		return catalog.VM{}, err
	}
	return vm, nil
}

func (c *Catalog) CreateVM(ctx context.Context, actor catalog.Principal, projectID string, spec catalog.VMCreateSpec) (catalog.VM, string, error) {
	hasTemplate := spec.TemplateID != ""
	hasISO := spec.ISOID != ""
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(spec.OfferingID) ||
		hasTemplate == hasISO ||
		(hasTemplate && !catalog.ValidUUID(spec.TemplateID)) ||
		(hasISO && !catalog.ValidUUID(spec.ISOID)) ||
		spec.RootDiskBytes < 0 || (spec.RootDiskBytes > 0 && spec.RootDiskBytes%512 != 0) ||
		len(spec.DataDisks) > 8 ||
		(spec.NetworkID != "" && !catalog.ValidUUID(spec.NetworkID)) ||
		(spec.StoragePoolID != "" && !catalog.ValidUUID(spec.StoragePoolID)) ||
		!utf8.ValidString(spec.CloudInitUserData) || strings.ContainsRune(spec.CloudInitUserData, '\x00') || len(spec.CloudInitUserData) > 32768 ||
		!utf8.ValidString(spec.Name) || strings.ContainsRune(spec.Name, '\x00') || strings.TrimSpace(spec.Name) == "" || len([]rune(spec.Name)) > 128 ||
		!utf8.ValidString(spec.IdempotencyKey) || strings.ContainsRune(spec.IdempotencyKey, '\x00') || strings.TrimSpace(spec.IdempotencyKey) == "" || len([]rune(spec.IdempotencyKey)) > 200 {
		return catalog.VM{}, "", errors.New("invalid VM identity, project, boot source, offering, root disk size, or name")
	}
	normalizedDisks := make([]catalog.VMDataDiskSpec, 0, len(spec.DataDisks))
	var dataDisksBytes int64
	for idx, d := range spec.DataDisks {
		if d.SizeBytes < (1<<30) || d.SizeBytes%512 != 0 {
			return catalog.VM{}, "", fmt.Errorf("%w: data_disks[%d].size_bytes must be at least 1 GiB and 512-byte aligned", catalog.ErrInvalidSpecification, idx)
		}
		if d.SizeBytes > (1<<62)-dataDisksBytes {
			return catalog.VM{}, "", fmt.Errorf("%w: total data_disks size overflows limit", catalog.ErrInvalidSpecification)
		}
		fmtName := strings.TrimSpace(d.Format)
		if fmtName == "" {
			fmtName = "raw"
		}
		if fmtName != "raw" && fmtName != "qcow2" {
			return catalog.VM{}, "", fmt.Errorf("%w: data_disks[%d].format must be raw or qcow2", catalog.ErrInvalidSpecification, idx)
		}
		diskName := strings.TrimSpace(d.Name)
		if diskName != "" && (!utf8.ValidString(diskName) || strings.ContainsRune(diskName, '\x00') || len([]rune(diskName)) > 128) {
			return catalog.VM{}, "", fmt.Errorf("%w: data_disks[%d].name must be at most 128 characters", catalog.ErrInvalidSpecification, idx)
		}
		poolID := strings.TrimSpace(d.StoragePoolID)
		if poolID != "" && !catalog.ValidUUID(poolID) {
			return catalog.VM{}, "", fmt.Errorf("%w: data_disks[%d].storage_pool_id must be a valid UUID", catalog.ErrInvalidSpecification, idx)
		}
		dataDisksBytes += d.SizeBytes
		normalizedDisks = append(normalizedDisks, catalog.VMDataDiskSpec{
			Name:          diskName,
			SizeBytes:     d.SizeBytes,
			Format:        fmtName,
			StoragePoolID: poolID,
		})
	}
	spec.Firmware = strings.ToLower(strings.TrimSpace(spec.Firmware))
	if spec.Firmware != "" && spec.Firmware != "bios" && spec.Firmware != "uefi" && spec.Firmware != "uefi_secure" {
		return catalog.VM{}, "", fmt.Errorf("%w: firmware must be bios, uefi, or uefi_secure", catalog.ErrInvalidSpecification)
	}
	if len(spec.AdditionalNetworkIDs) > 7 {
		return catalog.VM{}, "", fmt.Errorf("%w: at most 7 additional_network_ids are allowed (8 total NICs)", catalog.ErrInvalidSpecification)
	}
	if len(spec.AdditionalNetworkIDs) > 0 && spec.NetworkID == "" {
		return catalog.VM{}, "", fmt.Errorf("%w: network_id is required when specifying additional_network_ids", catalog.ErrInvalidSpecification)
	}
	normalizedPCIIDs, err := normalizePCIDeviceIDs(spec.PCIDeviceIDs)
	if err != nil {
		return catalog.VM{}, "", err
	}
	seenNetIDs := make(map[string]struct{}, len(spec.AdditionalNetworkIDs)+1)
	if spec.NetworkID != "" {
		seenNetIDs[strings.ToLower(spec.NetworkID)] = struct{}{}
	}
	normalizedExtraNetIDs := make([]string, 0, len(spec.AdditionalNetworkIDs))
	for i, netID := range spec.AdditionalNetworkIDs {
		netID = strings.TrimSpace(netID)
		if !catalog.ValidUUID(netID) {
			return catalog.VM{}, "", fmt.Errorf("%w: additional_network_ids[%d] must be a valid UUID", catalog.ErrInvalidSpecification, i)
		}
		lower := strings.ToLower(netID)
		if _, dup := seenNetIDs[lower]; dup {
			return catalog.VM{}, "", fmt.Errorf("%w: duplicate network ID %s in additional_network_ids", catalog.ErrInvalidSpecification, netID)
		}
		seenNetIDs[lower] = struct{}{}
		normalizedExtraNetIDs = append(normalizedExtraNetIDs, netID)
	}
	var cloudInitHash string
	if spec.CloudInitUserData != "" {
		sum := sha256.Sum256([]byte(spec.CloudInitUserData))
		cloudInitHash = hex.EncodeToString(sum[:])
	}
	request, err := json.Marshal(struct {
		Name                 string                   `json:"name"`
		TemplateID           string                   `json:"template_id,omitempty"`
		ISOID                string                   `json:"iso_id,omitempty"`
		OfferingID           string                   `json:"offering_id"`
		RootDiskBytes        int64                    `json:"root_disk_bytes,omitempty"`
		DataDisks            []catalog.VMDataDiskSpec `json:"data_disks,omitempty"`
		NetworkID            string                   `json:"network_id,omitempty"`
		AdditionalNetworkIDs []string                 `json:"additional_network_ids,omitempty"`
		PCIDeviceIDs         []string                 `json:"pci_device_ids,omitempty"`
		StoragePoolID        string                   `json:"storage_pool_id,omitempty"`
		Firmware             string                   `json:"firmware,omitempty"`
		TPMEnabled           *bool                    `json:"tpm_enabled,omitempty"`
		CloudInitSHA256      string                   `json:"cloud_init_sha256,omitempty"`
	}{strings.TrimSpace(spec.Name), spec.TemplateID, spec.ISOID, spec.OfferingID, spec.RootDiskBytes, normalizedDisks, spec.NetworkID, normalizedExtraNetIDs, normalizedPCIIDs, spec.StoragePoolID, spec.Firmware, spec.TPMEnabled, cloudInitHash})
	if err != nil {
		return catalog.VM{}, "", err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VM{}, "", err
	}
	defer tx.Rollback(context.Background())
	_, err = authorizeVMCreate(ctx, tx, actor, projectID)
	if err != nil {
		return catalog.VM{}, "", err
	}
	var priorResourceID, priorJobID, priorAction string
	var sameRequest bool
	err = tx.QueryRow(ctx, `SELECT resource_id::text, id::text, action, resource_type='vm' AND request=$3::jsonb
		FROM latticeve.jobs WHERE project_id=$1 AND idempotency_key=$2`, projectID, spec.IdempotencyKey, string(request)).
		Scan(&priorResourceID, &priorJobID, &priorAction, &sameRequest)
	if err == nil {
		if !sameRequest || priorAction != "create" {
			return catalog.VM{}, "", jobs.ErrIdempotencyConflict
		}
		vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines WHERE id=$1 AND project_id=$2`, priorResourceID, projectID))
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", catalog.ErrConflict
		}
		if err != nil {
			return catalog.VM{}, "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.VM{}, "", err
		}
		return vm, priorJobID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, "", err
	}
	var cpus, minCPUs int
	var memoryBytes, diskBytes, minMemoryBytes, tplRawSize int64
	var tplFormat, sourceFirmware string
	var sourceTPM bool
	if hasTemplate {
		err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes, t.minimum_cpus, t.minimum_memory_bytes, t.format, coalesce(t.raw_size_bytes, 0), t.firmware, t.tpm_enabled
			FROM latticeve.vm_offerings o CROSS JOIN latticeve.templates t
			WHERE o.id=$1 AND o.state='enabled' AND (o.project_id IS NULL OR o.project_id=$3)
				AND t.id=$2 AND t.state='ready' AND (t.project_id IS NULL OR t.project_id=$3) FOR SHARE OF o,t`,
			spec.OfferingID, spec.TemplateID, projectID).Scan(&cpus, &memoryBytes, &diskBytes, &minCPUs, &minMemoryBytes, &tplFormat, &tplRawSize, &sourceFirmware, &sourceTPM)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", fmt.Errorf("%w: instance type or ready template not found in project", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.VM{}, "", err
		}
		if spec.RootDiskBytes > 0 {
			diskBytes = spec.RootDiskBytes
		}
		if cpus < minCPUs {
			return catalog.VM{}, "", fmt.Errorf("%w: instance type provides %d vCPU(s), but template requires at least %d", catalog.ErrOfferingUnavailable, cpus, minCPUs)
		}
		if memoryBytes < minMemoryBytes {
			return catalog.VM{}, "", fmt.Errorf("%w: instance type provides %s memory, but template requires at least %s", catalog.ErrOfferingUnavailable, formatHumanBytes(memoryBytes), formatHumanBytes(minMemoryBytes))
		}
		if tplRawSize > 0 && diskBytes < tplRawSize {
			return catalog.VM{}, "", fmt.Errorf("%w: root disk size (%s) is smaller than template image size (%s)", catalog.ErrOfferingUnavailable, formatHumanBytes(diskBytes), formatHumanBytes(tplRawSize))
		}
		if diskBytes%512 != 0 {
			return catalog.VM{}, "", fmt.Errorf("%w: root disk size must be 512-byte aligned", catalog.ErrOfferingUnavailable)
		}
	} else {
		var isoBootable, isoStored bool
		var isoAttachedVM string
		err = tx.QueryRow(ctx, `SELECT o.cpus, o.memory_bytes, o.root_disk_bytes, i.bootable, (i.raw_sha256 IS NOT NULL), coalesce(i.attached_vm_id::text, ''), i.firmware, i.tpm_enabled
				FROM latticeve.vm_offerings o CROSS JOIN latticeve.isos i
				WHERE o.id=$1 AND o.state='enabled' AND (o.project_id IS NULL OR o.project_id=$3)
					AND i.id=$2 AND i.state='ready' AND (i.project_id IS NULL OR i.project_id=$3) FOR UPDATE OF o,i`,
			spec.OfferingID, spec.ISOID, projectID).Scan(&cpus, &memoryBytes, &diskBytes, &isoBootable, &isoStored, &isoAttachedVM, &sourceFirmware, &sourceTPM)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", fmt.Errorf("%w: instance type or ready ISO not found in project", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.VM{}, "", err
		}
		if !isoBootable {
			return catalog.VM{}, "", fmt.Errorf("%w: selected ISO is not marked as bootable", catalog.ErrConflict)
		}
		if !isoStored {
			return catalog.VM{}, "", fmt.Errorf("%w: selected ISO image has not finished uploading to secondary storage", catalog.ErrConflict)
		}
		if isoAttachedVM != "" {
			return catalog.VM{}, "", fmt.Errorf("%w: selected ISO is already attached to another VM", catalog.ErrConflict)
		}
		if spec.RootDiskBytes > 0 {
			diskBytes = spec.RootDiskBytes
		}
		if diskBytes <= 0 || diskBytes%512 != 0 {
			return catalog.VM{}, "", fmt.Errorf("%w: root disk size must be positive and 512-byte aligned", catalog.ErrOfferingUnavailable)
		}
		tplFormat = "raw"
	}
	var usedInstances, usedCPUs int64
	var usedMemory int64
	err = tx.QueryRow(ctx, `SELECT count(*), COALESCE(sum(cpus),0), COALESCE(sum(memory_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id=$1 AND state <> 'deleted'`, projectID).
		Scan(&usedInstances, &usedCPUs, &usedMemory)
	if err != nil {
		return catalog.VM{}, "", err
	}
	usedDisk, err := storageUsedBytesTx(ctx, tx, projectID)
	if err != nil {
		return catalog.VM{}, "", err
	}
	var limits map[string]int64 = make(map[string]int64)
	rows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id=$1`, projectID)
	if err != nil {
		return catalog.VM{}, "", err
	}
	for rows.Next() {
		var resource string
		var limit int64
		if err := rows.Scan(&resource, &limit); err != nil {
			rows.Close()
			return catalog.VM{}, "", err
		}
		limits[resource] = limit
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return catalog.VM{}, "", err
	}
	rows.Close()
	if err := quotaExceededErr(limits, "instances", usedInstances, 1); err != nil {
		return catalog.VM{}, "", err
	}
	if err := quotaExceededErr(limits, "vcpus", usedCPUs, int64(cpus)); err != nil {
		return catalog.VM{}, "", err
	}
	if err := quotaExceededErr(limits, "memory_bytes", usedMemory, memoryBytes); err != nil {
		return catalog.VM{}, "", err
	}
	if err := quotaExceededErr(limits, "storage_bytes", usedDisk, diskBytes+dataDisksBytes); err != nil {
		return catalog.VM{}, "", err
	}
	vmID, err := newUUID()
	if err != nil {
		return catalog.VM{}, "", err
	}
	var netConfig string
	var portID, portMAC string
	var vmZoneID string
	if spec.NetworkID != "" {
		var netState, netZoneID string
		err = tx.QueryRow(ctx, `SELECT state, zone_id::text FROM latticeve.networks WHERE id = $1 AND project_id = $2 FOR SHARE`, spec.NetworkID, projectID).Scan(&netState, &netZoneID)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", fmt.Errorf("%w: network not found in project", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.VM{}, "", err
		}
		if netState == "deleting" || netState == "error" {
			return catalog.VM{}, "", fmt.Errorf("%w: network is in state %q and cannot attach new VMs", catalog.ErrConflict, netState)
		}
		vmZoneID = netZoneID
		portID, err = newUUID()
		if err != nil {
			return catalog.VM{}, "", err
		}
		portMAC = deterministicPortMAC("latticeve-vm-" + vmID)
	}
	var preferredPool *string
	if spec.StoragePoolID != "" {
		var poolState, poolZoneID string
		err = tx.QueryRow(ctx, `SELECT state, zone_id::text FROM latticeve.storage_pools WHERE id = $1 FOR SHARE`, spec.StoragePoolID).Scan(&poolState, &poolZoneID)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", fmt.Errorf("%w: storage pool not found", catalog.ErrNotFound)
		}
		if err != nil {
			return catalog.VM{}, "", err
		}
		if poolState != "enabled" {
			return catalog.VM{}, "", fmt.Errorf("%w: storage pool is in state %q and must be enabled", catalog.ErrConflict, poolState)
		}
		if vmZoneID != "" && !strings.EqualFold(vmZoneID, poolZoneID) {
			return catalog.VM{}, "", fmt.Errorf("%w: storage pool belongs to a different zone than the selected network", catalog.ErrConflict)
		}
		vmZoneID = poolZoneID
		preferredPool = &spec.StoragePoolID
	}
	runtime := "libvirt"
	if tplFormat == "firecracker_ext4" {
		runtime = "firecracker"
	}
	firmware := spec.Firmware
	if firmware == "" {
		firmware = sourceFirmware
	}
	if firmware == "" {
		firmware = "bios"
	}
	tpmEnabled := sourceTPM
	if spec.TPMEnabled != nil {
		tpmEnabled = *spec.TPMEnabled
	}
	if runtime == "firecracker" && (firmware != "bios" || tpmEnabled) {
		return catalog.VM{}, "", fmt.Errorf("%w: UEFI firmware and vTPM are only supported for KVM (libvirt) VMs, not Firecracker", catalog.ErrInvalidSpecification)
	}
	if runtime == "firecracker" && len(normalizedPCIIDs) > 0 {
		return catalog.VM{}, "", fmt.Errorf("%w: PCI/GPU passthrough is only supported for KVM (libvirt) VMs, not Firecracker", catalog.ErrInvalidSpecification)
	}
	for i, extraNetID := range normalizedExtraNetIDs {
		var netState, netZoneID string
		err = tx.QueryRow(ctx, `SELECT state, zone_id::text FROM latticeve.networks WHERE id = $1 AND project_id = $2 FOR SHARE`, extraNetID, projectID).Scan(&netState, &netZoneID)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", fmt.Errorf("%w: additional_network_ids[%d] not found in project", catalog.ErrNotFound, i)
		}
		if err != nil {
			return catalog.VM{}, "", err
		}
		if netState == "deleting" || netState == "error" {
			return catalog.VM{}, "", fmt.Errorf("%w: additional network %s is in state %q and cannot attach new VMs", catalog.ErrConflict, extraNetID, netState)
		}
		if vmZoneID != "" && !strings.EqualFold(vmZoneID, netZoneID) {
			return catalog.VM{}, "", fmt.Errorf("%w: additional network %s belongs to a different zone than the primary network", catalog.ErrConflict, extraNetID)
		}
	}
	if len(normalizedDisks) > 0 {
		for idx, d := range normalizedDisks {
			if runtime == "firecracker" && d.Format != "raw" {
				return catalog.VM{}, "", fmt.Errorf("%w: data_disks[%d] format %q is unsupported on Firecracker VMs (raw required)", catalog.ErrInvalidSpecification, idx, d.Format)
			}
			if d.StoragePoolID != "" {
				var pState, pZone string
				err = tx.QueryRow(ctx, `SELECT state, zone_id::text FROM latticeve.storage_pools WHERE id = $1 FOR SHARE`, d.StoragePoolID).Scan(&pState, &pZone)
				if errors.Is(err, pgx.ErrNoRows) {
					return catalog.VM{}, "", fmt.Errorf("%w: storage pool for data_disks[%d] not found", catalog.ErrNotFound, idx)
				}
				if err != nil {
					return catalog.VM{}, "", err
				}
				if pState != "enabled" {
					return catalog.VM{}, "", fmt.Errorf("%w: storage pool for data_disks[%d] is in state %q and must be enabled", catalog.ErrConflict, idx, pState)
				}
				if vmZoneID != "" && !strings.EqualFold(vmZoneID, pZone) {
					return catalog.VM{}, "", fmt.Errorf("%w: storage pool for data_disks[%d] belongs to a different zone than the VM", catalog.ErrConflict, idx)
				}
				vmZoneID = pZone
			}
		}
		if vmZoneID == "" {
			zRows, err := tx.Query(ctx, `SELECT id::text FROM latticeve.zones WHERE state = 'enabled' ORDER BY created_at ASC LIMIT 2`)
			if err != nil {
				return catalog.VM{}, "", err
			}
			var enabledZones []string
			for zRows.Next() {
				var zid string
				if err := zRows.Scan(&zid); err != nil {
					zRows.Close()
					return catalog.VM{}, "", err
				}
				enabledZones = append(enabledZones, zid)
			}
			zRows.Close()
			if err := zRows.Err(); err != nil {
				return catalog.VM{}, "", err
			}
			if len(enabledZones) != 1 {
				return catalog.VM{}, "", fmt.Errorf("%w: creating a VM with data_disks across multiple zones requires specifying network_id or storage_pool_id", catalog.ErrInvalidSpecification)
			}
			vmZoneID = enabledZones[0]
		}
	}
	userData := spec.CloudInitUserData
	if len(spec.SSHKeyIDs) > 0 {
		pubKeys, err := resolveProjectSSHKeys(ctx, tx, projectID, spec.SSHKeyIDs)
		if err != nil {
			return catalog.VM{}, "", err
		}
		userData = injectCloudInitSSHKeys(userData, pubKeys)
	}
	cloudInitEncrypted := false
	if userData != "" {
		userData, err = encryptScopedText("k3s_vm_bootstrap", "virtual_machines:cloud_init_user_data:"+vmID, userData)
		if err != nil {
			return catalog.VM{}, "", err
		}
		cloudInitEncrypted = true
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `INSERT INTO latticeve.virtual_machines
		(id,project_id,name,template_id,iso_id,offering_id,runtime,firmware,tpm_enabled,cpus,memory_bytes,root_disk_bytes,preferred_storage_pool_id,cloud_init_user_data,cloud_init_encrypted,cloud_init_network_config)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING `+vmColumns,
		vmID, projectID, strings.TrimSpace(spec.Name), nullableText(spec.TemplateID), nullableText(spec.ISOID), spec.OfferingID, runtime, firmware, tpmEnabled, cpus, memoryBytes, diskBytes, preferredPool, userData, cloudInitEncrypted, netConfig))
	if err != nil {
		return catalog.VM{}, "", mapConflict(err)
	}
	if len(normalizedDisks) > 0 {
		baseNameRunes := []rune(strings.TrimSpace(spec.Name))
		if len(baseNameRunes) > 118 {
			baseNameRunes = baseNameRunes[:118]
		}
		baseName := string(baseNameRunes)
		for idx, d := range normalizedDisks {
			volID, err := newUUID()
			if err != nil {
				return catalog.VM{}, "", err
			}
			volName := d.Name
			if volName == "" {
				volName = fmt.Sprintf("%s-disk-%d", baseName, idx+1)
			}
			devName := fmt.Sprintf("vd%c", 'b'+idx)
			var volPool *string
			if d.StoragePoolID != "" {
				p := d.StoragePoolID
				volPool = &p
			} else if preferredPool != nil {
				p := *preferredPool
				volPool = &p
			}
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.volumes
				(id, project_id, zone_id, storage_pool_id, name, size_bytes, format, state, attached_vm_id, device_name)
				VALUES ($1, $2, $3, $4, $5, $6, $7, 'attached', $8, $9)`,
				volID, projectID, vmZoneID, volPool, volName, d.SizeBytes, d.Format, vmID, devName); err != nil {
				return catalog.VM{}, "", mapConflict(err)
			}
		}
	}
	if spec.NetworkID != "" {
		var nicEntries []cloudInitNICEntry
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, nic_index)
			VALUES ($1, $2, $3, 'vm', $4, $5::macaddr, 0)`, portID, projectID, spec.NetworkID, vmID, portMAC); err != nil {
			return catalog.VM{}, "", mapConflict(err)
		}
		if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, projectID, portID); err != nil {
			return catalog.VM{}, "", err
		}
		alloc, err := allocateAutoPortIPsInTx(ctx, tx, projectID, spec.NetworkID, portID, portMAC)
		if err != nil {
			return catalog.VM{}, "", err
		}
		nicEntries = append(nicEntries, cloudInitNICEntry{MAC: portMAC, Alloc: alloc})
		for idx, extraNetID := range normalizedExtraNetIDs {
			extraPortID, err := newUUID()
			if err != nil {
				return catalog.VM{}, "", err
			}
			extraMAC := deterministicPortMAC(fmt.Sprintf("latticeve-vm-%s-nic-%d", vmID, idx+1))
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, nic_index)
				VALUES ($1, $2, $3, 'vm', $4, $5::macaddr, $6)`, extraPortID, projectID, extraNetID, vmID, extraMAC, idx+1); err != nil {
				return catalog.VM{}, "", mapConflict(err)
			}
			if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, projectID, extraPortID); err != nil {
				return catalog.VM{}, "", err
			}
			extraAlloc, err := allocateAutoPortIPsInTx(ctx, tx, projectID, extraNetID, extraPortID, extraMAC)
			if err != nil {
				return catalog.VM{}, "", err
			}
			nicEntries = append(nicEntries, cloudInitNICEntry{MAC: extraMAC, Alloc: extraAlloc})
		}
		netConfig = renderCloudInitMultiNICConfig(nicEntries)
		if netConfig != "" && netConfig != "version: 2\nethernets:\n" {
			if _, err := tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET cloud_init_network_config = $2 WHERE id = $1`, vmID, netConfig); err != nil {
				return catalog.VM{}, "", err
			}
		}
	}
	if spec.ISOID != "" {
		tag, err := tx.Exec(ctx, `UPDATE latticeve.isos
			SET attached_vm_id = $1, updated_at = now()
			WHERE id = $2 AND attached_vm_id IS NULL`, vmID, spec.ISOID)
		if err != nil {
			return catalog.VM{}, "", err
		}
		if tag.RowsAffected() != 1 {
			return catalog.VM{}, "", catalog.ErrConflict
		}
	}
	if len(normalizedPCIIDs) > 0 {
		if err := lockPCIDeviceGroupsForIDsTx(ctx, tx, normalizedPCIIDs); err != nil {
			return catalog.VM{}, "", err
		}
		var pciHostID string
		for _, devID := range normalizedPCIIDs {
			var hostID, hostState, hostZoneID, pciAddr, attachedVM string
			var present, passthrough bool
			var iommuGroup int
			err := tx.QueryRow(ctx, `SELECT d.host_id::text, h.state, h.zone_id::text, d.pci_address, d.present, d.passthrough_enabled, d.iommu_group, coalesce(d.attached_vm_id::text, '')
				FROM latticeve.host_pci_devices d
				JOIN latticeve.hosts h ON h.id = d.host_id
				WHERE d.id = $1::uuid
				FOR UPDATE OF d`, devID).
				Scan(&hostID, &hostState, &hostZoneID, &pciAddr, &present, &passthrough, &iommuGroup, &attachedVM)
			if errors.Is(err, pgx.ErrNoRows) {
				return catalog.VM{}, "", fmt.Errorf("%w: PCI device %s not found", catalog.ErrNotFound, devID)
			}
			if err != nil {
				return catalog.VM{}, "", err
			}
			if hostState != "enabled" {
				return catalog.VM{}, "", fmt.Errorf("%w: host for PCI device %s is in state %q and must be enabled", catalog.ErrConflict, pciAddr, hostState)
			}
			if !present || !passthrough || iommuGroup < 0 {
				return catalog.VM{}, "", fmt.Errorf("%w: PCI device %s is not available for passthrough", catalog.ErrConflict, pciAddr)
			}
			if attachedVM != "" {
				return catalog.VM{}, "", fmt.Errorf("%w: PCI device %s is already attached to another VM", catalog.ErrConflict, pciAddr)
			}
			if vmZoneID != "" && !strings.EqualFold(vmZoneID, hostZoneID) {
				return catalog.VM{}, "", fmt.Errorf("%w: PCI device %s belongs to a different zone than the VM", catalog.ErrConflict, pciAddr)
			}
			vmZoneID = hostZoneID
			if pciHostID != "" && !strings.EqualFold(pciHostID, hostID) {
				return catalog.VM{}, "", fmt.Errorf("%w: all PCI devices attached to a VM must be on the same host", catalog.ErrConflict)
			}
			pciHostID = hostID
			var groupConflict bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM latticeve.host_pci_devices
				WHERE host_id = $1::uuid AND iommu_group = $2 AND attached_vm_id IS NOT NULL AND attached_vm_id <> $3::uuid
			)`, hostID, iommuGroup, vmID).Scan(&groupConflict); err != nil {
				return catalog.VM{}, "", err
			}
			if groupConflict {
				return catalog.VM{}, "", fmt.Errorf("%w: IOMMU group %d on this host is already in use by another VM", catalog.ErrConflict, iommuGroup)
			}
			if _, err := tx.Exec(ctx, `UPDATE latticeve.host_pci_devices
				SET attached_vm_id = $2::uuid, attached_project_id = $3::uuid, updated_at = clock_timestamp()
				WHERE id = $1::uuid`, devID, vmID, projectID); err != nil {
				return catalog.VM{}, "", err
			}
		}
	}
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{ProjectID: projectID, ResourceID: vm.ID, Action: "create", IdempotencyKey: spec.IdempotencyKey, Request: request})
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation=$2 WHERE id=$1`, job.ID, vm.DesiredGeneration)
	}
	if err != nil {
		return catalog.VM{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VM{}, "", err
	}
	c.notifyTaskQueued(vm.HostID)
	return vm, job.ID, nil
}

func (c *Catalog) QueueVMAction(ctx context.Context, actor catalog.Principal, projectID, vmID, action, idempotencyKey string) (catalog.VM, string, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) || action != "start" && action != "stop" && action != "delete" || !utf8.ValidString(idempotencyKey) || strings.TrimSpace(idempotencyKey) == "" || strings.ContainsRune(idempotencyKey, '\x00') || len([]rune(idempotencyKey)) > 200 {
		return catalog.VM{}, "", errors.New("invalid VM action request")
	}
	request, err := json.Marshal(struct {
		Action string `json:"action"`
	}{action})
	if err != nil {
		return catalog.VM{}, "", err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VM{}, "", err
	}
	defer tx.Rollback(context.Background())
	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.VM{}, "", err
	}
	var priorResource, priorJob, priorAction string
	var sameRequest bool
	err = tx.QueryRow(ctx, `SELECT resource_id::text,id::text,action,resource_type='vm' AND request=$3::jsonb FROM latticeve.jobs WHERE project_id=$1 AND idempotency_key=$2`, projectID, idempotencyKey, string(request)).
		Scan(&priorResource, &priorJob, &priorAction, &sameRequest)
	if err == nil {
		if !sameRequest || !strings.EqualFold(priorResource, vmID) || priorAction != action {
			return catalog.VM{}, "", jobs.ErrIdempotencyConflict
		}
		vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines WHERE project_id=$1 AND id=$2`, projectID, vmID))
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", catalog.ErrNotFound
		}
		if err != nil {
			return catalog.VM{}, "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.VM{}, "", err
		}
		return vm, priorJob, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, "", err
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines WHERE project_id=$1 AND id=$2 FOR UPDATE`, projectID, vmID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, "", catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VM{}, "", err
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return catalog.VM{}, "", err
	}
	if active {
		return catalog.VM{}, "", fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	valid := action == "start" && vm.State == "stopped" || action == "stop" && vm.State == "running" ||
		action == "delete" && (vm.State == "stopped" || vm.State == "running" || vm.State == "error")
	if !valid {
		return catalog.VM{}, "", fmt.Errorf("%w: cannot %s VM while in state %q", catalog.ErrInvalidState, action, vm.State)
	}
	if action == "delete" && vm.State == "error" && vm.HostID == "" {
		updated, err := scanVMRow(tx.QueryRow(ctx, `UPDATE latticeve.virtual_machines
			SET state = 'deleted', observed_generation = desired_generation, updated_at = now()
			WHERE id = $1 AND project_id = $2 RETURNING `+vmColumns, vmID, projectID))
		if err != nil {
			return catalog.VM{}, "", err
		}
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
				return catalog.VM{}, "", err
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET state = 'deleting', updated_at = now()
			WHERE project_id = $2 AND state <> 'deleting' AND (
				(owner_type = 'vm' AND owner_id = $1)
				OR id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $1 AND port_id IS NOT NULL)
			)`, vmID, projectID); err != nil {
			return catalog.VM{}, "", err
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
			return catalog.VM{}, "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET port_id = NULL, updated_at = clock_timestamp()
			WHERE project_id = $2 AND vm_id = $1 AND port_id IS NOT NULL`, vmID, projectID); err != nil {
			return catalog.VM{}, "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.volumes
			SET state = 'available', attached_vm_id = NULL, device_name = '', updated_at = clock_timestamp()
			WHERE project_id = $2 AND attached_vm_id = $1 AND state IN ('attached', 'attaching', 'detaching')`, vmID, projectID); err != nil {
			return catalog.VM{}, "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.isos
			SET attached_vm_id = NULL, updated_at = clock_timestamp()
			WHERE attached_vm_id = $1 AND (project_id = $2 OR project_id IS NULL)`, vmID, projectID); err != nil {
			return catalog.VM{}, "", err
		}
		if err := releaseVMPCIDevicesTx(ctx, tx, vmID); err != nil {
			return catalog.VM{}, "", err
		}
		job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{ProjectID: projectID, ResourceID: vmID, Action: action, IdempotencyKey: idempotencyKey, Request: request})
		if err != nil {
			return catalog.VM{}, "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded', updated_at = now() WHERE id = $1`, job.ID); err != nil {
			return catalog.VM{}, "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.VM{}, "", err
		}
		return updated, job.ID, nil
	}
	newState := "provisioning"
	if action == "delete" {
		newState = "deleting"
	}
	vm, err = scanVMRow(tx.QueryRow(ctx, `UPDATE latticeve.virtual_machines SET state=$3,desired_generation=desired_generation+1,updated_at=now() WHERE id=$1 AND project_id=$2 RETURNING `+vmColumns, vmID, projectID, newState))
	if err != nil {
		return catalog.VM{}, "", err
	}
	job, err := jobs.SubmitInTx(ctx, tx, jobs.Operation{ProjectID: projectID, ResourceID: vmID, Action: action, IdempotencyKey: idempotencyKey, Request: request})
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE latticeve.jobs SET vm_generation=$2 WHERE id=$1`, job.ID, vm.DesiredGeneration)
	}
	if errors.Is(err, jobs.ErrIdempotencyConflict) {
		return catalog.VM{}, "", err
	}
	if err != nil {
		return catalog.VM{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VM{}, "", err
	}
	c.notifyTaskQueued(vm.HostID)
	return vm, job.ID, nil
}

const vmListColumns = `vm.id::text, vm.project_id::text, vm.name, coalesce(vm.template_id::text, ''), coalesce(vm.iso_id::text, ''), vm.offering_id::text, vm.runtime,
	vm.firmware, vm.tpm_enabled,
	vm.state, vm.cpus, vm.memory_bytes, vm.root_disk_bytes, coalesce(vm.host_id::text, ''), coalesce(vm.storage_pool_id::text, ''), coalesce(vm.preferred_storage_pool_id::text, ''), coalesce(vm.root_disk_id::text, ''),
	vm.desired_generation, vm.observed_generation, vm.created_at, coalesce(kn.cluster_id::text, ''), coalesce(kc.name, '')`

const vmListJoins = `FROM latticeve.virtual_machines vm
	LEFT JOIN latticeve.k3s_nodes kn ON kn.vm_id = vm.id AND kn.project_id = vm.project_id
	LEFT JOIN latticeve.k3s_clusters kc ON kc.id = kn.cluster_id AND kc.project_id = vm.project_id`

func scanVMListRow(row interface{ Scan(...any) error }) (catalog.VM, error) {
	var vm catalog.VM
	err := row.Scan(&vm.ID, &vm.ProjectID, &vm.Name, &vm.TemplateID, &vm.ISOID, &vm.OfferingID, &vm.Runtime,
		&vm.Firmware, &vm.TPMEnabled,
		&vm.State, &vm.CPUs, &vm.MemoryBytes, &vm.RootDiskBytes, &vm.HostID, &vm.StoragePoolID, &vm.PreferredStoragePoolID, &vm.RootDiskID,
		&vm.DesiredGeneration, &vm.ObservedGeneration, &vm.CreatedAt, &vm.K3sClusterID, &vm.K3sClusterName)
	if err != nil {
		return catalog.VM{}, err
	}
	return vm, nil
}

func (c *Catalog) ListVMs(ctx context.Context, projectID string) ([]catalog.VM, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, errors.New("project ID must be a UUID")
	}
	var (
		rows pgx.Rows
		err  error
	)
	window := c.deletedVisibilityWindow()
	switch {
	case catalog.IncludeDeleted(ctx):
		rows, err = c.pool.Query(ctx, `SELECT `+vmListColumns+` `+vmListJoins+` WHERE vm.project_id=$1 ORDER BY vm.name, vm.id`, projectID)
	case window <= 0:
		rows, err = c.pool.Query(ctx, `SELECT `+vmListColumns+` `+vmListJoins+` WHERE vm.project_id=$1 AND vm.state <> 'deleted' ORDER BY vm.name, vm.id`, projectID)
	default:
		rows, err = c.pool.Query(ctx, `SELECT `+vmListColumns+` `+vmListJoins+`
			WHERE vm.project_id=$1 AND (vm.state <> 'deleted' OR vm.updated_at >= clock_timestamp() - make_interval(secs => $2::double precision))
			ORDER BY vm.name, vm.id`, projectID, window.Seconds())
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.VM, 0)
	for rows.Next() {
		item, err := scanVMListRow(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) > 0 {
		ipRows, err := c.pool.Query(ctx, `SELECT coalesce(kn.vm_id::text, p.owner_id::text) AS vm_id,
				coalesce(array_agg(DISTINCT host(a.address)) FILTER (WHERE a.address IS NOT NULL), '{}'),
				coalesce(array_agg(DISTINCT host(f.address)) FILTER (WHERE f.address IS NOT NULL AND f.state <> 'deleting'), '{}')
			FROM latticeve.network_ports p
			LEFT JOIN latticeve.k3s_nodes kn ON kn.port_id = p.id
			LEFT JOIN latticeve.ip_allocations a ON a.port_id = p.id
			LEFT JOIN latticeve.floating_ips f ON f.port_id = p.id
			WHERE p.project_id = $1 AND p.state <> 'deleting' AND (p.owner_type = 'vm' OR kn.vm_id IS NOT NULL)
			GROUP BY coalesce(kn.vm_id::text, p.owner_id::text)`, projectID)
		if err == nil {
			ipMap := make(map[string][]string)
			fipMap := make(map[string][]string)
			for ipRows.Next() {
				var id string
				var ips, fips []string
				if err := ipRows.Scan(&id, &ips, &fips); err == nil {
					if len(ips) > 0 {
						ipMap[id] = append(ipMap[id], ips...)
					}
					if len(fips) > 0 {
						fipMap[id] = append(fipMap[id], fips...)
					}
				}
			}
			ipRows.Close()
			for i := range items {
				items[i].IPAddresses = ipMap[items[i].ID]
				items[i].FloatingIPs = fipMap[items[i].ID]
			}
		}
		allMetricsCached := false
		if c.cache != nil && c.cache.Backend() == "valkey" {
			allMetricsCached = c.overlayCachedVMMetrics(ctx, items)
		}
		if !allMetricsCached {
			mRows, err := c.pool.Query(ctx, `SELECT m.vm_id::text, m.cpu_percent, m.memory_used_bytes
				FROM latticeve.vm_metrics m
				JOIN latticeve.virtual_machines vm ON vm.id = m.vm_id
				WHERE vm.project_id = $1 AND m.observed_at > now() - interval '5 minutes'`, projectID)
			if err == nil {
				cpuMap := make(map[string]float64)
				memMap := make(map[string]int64)
				for mRows.Next() {
					var id string
					var cpu float64
					var mem int64
					if err := mRows.Scan(&id, &cpu, &mem); err == nil {
						cpuMap[id] = cpu
						memMap[id] = mem
					}
				}
				mRows.Close()
				for i := range items {
					if items[i].CPUPercent != nil {
						continue
					}
					if cpu, ok := cpuMap[items[i].ID]; ok {
						cVal := cpu
						mVal := memMap[items[i].ID]
						items[i].CPUPercent = &cVal
						items[i].MemoryUsedBytes = &mVal
					}
				}
			}
		}
	}
	return items, nil
}

const projectJobColumns = `id::text, project_id::text, resource_type, resource_id::text, action, status,
	attempts, max_attempts, created_at, updated_at, last_error,
	CASE WHEN status = 'queued' AND attempts > 0 THEN available_at END`

func scanProjectJob(row pgx.Row) (catalog.Job, error) {
	var job catalog.Job
	var lastError string
	err := row.Scan(&job.ID, &job.ProjectID, &job.ResourceType, &job.ResourceID, &job.Action, &job.Status,
		&job.Attempts, &job.MaxAttempts, &job.CreatedAt, &job.UpdatedAt, &lastError, &job.RetryAt)
	if err != nil {
		return catalog.Job{}, err
	}
	if job.Status == "failed" || job.RetryAt != nil {
		job.FailureCategory, job.FailureReason = publicJobFailure(lastError)
	}
	return job, nil
}

func publicJobFailure(message string) (category, reason string) {
	// Match only exact lifecycle messages. Worker and host errors can include
	// arbitrary command output, so never echo the stored message.
	switch message {
	case "lease expired after maximum attempts":
		return "lease_expired", "The job lost contact with its executor and exhausted its attempts."
	case "invalid VM task or executor configuration", "firecracker runtime is not configured on this host":
		return "configuration", "The host runtime could not run this VM task."
	case "template downloader is not configured", "invalid template SHA-256 digest", "firecracker create requires ext4 template metadata and downloader":
		return "template", "The host could not prepare the VM template."
	case "vTPM requires swtpm to be installed on the host":
		return "configuration", "The host does not have swtpm installed for vTPM 2.0."
	default:
		return "execution", "The executor did not complete the VM operation."
	}
}

func (c *Catalog) ListJobs(ctx context.Context, projectID string) ([]catalog.Job, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, errors.New("project ID must be a UUID")
	}
	rows, err := c.pool.Query(ctx, `SELECT `+projectJobColumns+`
		FROM latticeve.jobs WHERE project_id = $1 ORDER BY updated_at DESC, id LIMIT 100`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.Job, 0)
	for rows.Next() {
		job, err := scanProjectJob(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, job)
	}
	return items, rows.Err()
}

func (c *Catalog) GetJob(ctx context.Context, projectID, jobID string) (catalog.Job, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(jobID) {
		return catalog.Job{}, errors.New("project and job IDs must be UUIDs")
	}
	job, err := scanProjectJob(c.pool.QueryRow(ctx, `SELECT `+projectJobColumns+`
		FROM latticeve.jobs WHERE project_id=$1 AND id=$2`, projectID, jobID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Job{}, catalog.ErrNotFound
	}
	return job, err
}

func authorizeVMCreate(ctx context.Context, tx pgx.Tx, actor catalog.Principal, projectID string) (string, error) {
	var project string
	err := tx.QueryRow(ctx, `SELECT p.id::text FROM latticeve.projects p JOIN latticeve.accounts a ON a.id=p.account_id
		WHERE p.id=$1 AND p.state='enabled' AND a.state='enabled' FOR UPDATE OF p,a`, projectID).Scan(&project)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	var actorID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.principals WHERE issuer=$1 AND subject=$2 AND state='active' FOR SHARE`, actor.Issuer, actor.Subject).Scan(&actorID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", catalog.ErrForbidden
	}
	if err != nil {
		return "", err
	}
	var allowed bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.system_role_bindings WHERE principal_id=$1 AND role='system_admin'
		UNION ALL SELECT 1 FROM latticeve.projects p JOIN latticeve.account_role_bindings b ON b.account_id=p.account_id
			WHERE p.id=$2 AND b.principal_id=$1 AND b.role='account_admin'
		UNION ALL SELECT 1 FROM latticeve.project_role_bindings WHERE project_id=$2 AND principal_id=$1 AND role IN ('project_admin','project_operator')
	)`, actorID, projectID).Scan(&allowed)
	if err != nil {
		return "", err
	}
	if !allowed {
		return "", catalog.ErrForbidden
	}
	return actorID, nil
}

func quotaExceeded(limits map[string]int64, resource string, used, requested int64) bool {
	limit, constrained := limits[resource]
	return constrained && (used > limit || requested > limit-used)
}

func quotaExceededErr(limits map[string]int64, resource string, used, requested int64) error {
	limit, constrained := limits[resource]
	if !constrained || (used <= limit && requested <= limit-used) {
		return nil
	}
	switch resource {
	case "memory_bytes", "storage_bytes":
		return fmt.Errorf("%w: project %s quota exceeded (used %s + requested %s exceeds limit %s)",
			catalog.ErrQuotaExceeded, resource, formatHumanBytes(used), formatHumanBytes(requested), formatHumanBytes(limit))
	default:
		return fmt.Errorf("%w: project %s quota exceeded (used %d + requested %d exceeds limit %d)",
			catalog.ErrQuotaExceeded, resource, used, requested, limit)
	}
}

func formatHumanBytes(b int64) string {
	const (
		kib = 1 << 10
		mib = 1 << 20
		gib = 1 << 30
		tib = 1 << 40
	)
	switch {
	case b >= tib:
		return fmt.Sprintf("%.1f TiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// MigratePlaintextCloudInit encrypts any legacy unencrypted VM cloud-init /
// MMDS payloads in place and removes plaintext cloud_init_user_data from
// historical VM job requests.
func (c *Catalog) MigratePlaintextCloudInit(ctx context.Context) error {
	if _, err := c.pool.Exec(ctx, `UPDATE latticeve.jobs
		SET request = request - 'cloud_init_user_data'
		WHERE resource_type = 'vm' AND request ? 'cloud_init_user_data'`); err != nil {
		return err
	}
	rows, err := c.pool.Query(ctx, `SELECT id::text, cloud_init_user_data, mmds_json
		FROM latticeve.virtual_machines
		WHERE cloud_init_encrypted = false AND (cloud_init_user_data <> '' OR mmds_json <> '')`)
	if err != nil {
		return err
	}
	type legacyRow struct {
		id, userData, mmds string
	}
	var legacy []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(&r.id, &r.userData, &r.mmds); err != nil {
			rows.Close()
			return err
		}
		legacy = append(legacy, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, r := range legacy {
		encUD := r.userData
		if encUD != "" {
			encUD, err = encryptScopedText("k3s_vm_bootstrap", "virtual_machines:cloud_init_user_data:"+r.id, encUD)
			if err != nil {
				return err
			}
		}
		encMMDS := r.mmds
		if encMMDS != "" {
			encMMDS, err = encryptScopedText("k3s_vm_bootstrap", "virtual_machines:mmds_json:"+r.id, encMMDS)
			if err != nil {
				return err
			}
		}
		if _, err := c.pool.Exec(ctx, `UPDATE latticeve.virtual_machines
			SET cloud_init_user_data = $2, mmds_json = $3, cloud_init_encrypted = true
			WHERE id = $1 AND cloud_init_encrypted = false`, r.id, encUD, encMMDS); err != nil {
			return err
		}
	}
	return nil
}
