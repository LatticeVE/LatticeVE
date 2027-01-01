package database

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

const maxVMPCIDevices = 8

var validPCIDeviceTypes = map[string]struct{}{
	"gpu":         {},
	"audio":       {},
	"nic":         {},
	"storage":     {},
	"usb":         {},
	"accelerator": {},
	"other":       {},
}

func isLowerHexString(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidatePCIAddress checks canonical lowercase DDDD:BB:DD.F notation.
func ValidatePCIAddress(addr string) bool {
	if len(addr) != 12 || addr[4] != ':' || addr[7] != ':' || addr[10] != '.' {
		return false
	}
	for i := 0; i < len(addr); i++ {
		if i == 4 || i == 7 || i == 10 {
			continue
		}
		c := addr[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return addr[11] >= '0' && addr[11] <= '7'
}

func validatePCIDeviceReport(r catalog.HostPCIDeviceReport) bool {
	if !ValidatePCIAddress(r.PCIAddress) {
		return false
	}
	if !isLowerHexString(r.VendorID, 4) || !isLowerHexString(r.DeviceID, 4) || !isLowerHexString(r.PCIClass, 6) {
		return false
	}
	if _, ok := validPCIDeviceTypes[r.DeviceType]; !ok {
		return false
	}
	if r.IOMMUGroup < -1 || len(r.VendorName) > 128 || len(r.DeviceName) > 256 || len(r.Driver) > 64 {
		return false
	}
	if strings.ContainsRune(r.VendorName, '\x00') || strings.ContainsRune(r.DeviceName, '\x00') || strings.ContainsRune(r.Driver, '\x00') {
		return false
	}
	return true
}

const pciDeviceColumns = `d.id::text, d.host_id::text, h.name, h.zone_id::text,
	d.pci_address, d.vendor_id, d.device_id, d.pci_class, d.device_type,
	d.vendor_name, d.device_name, d.iommu_group, d.driver, d.vfio_bound,
	d.passthrough_enabled, d.present, (d.attached_vm_id IS NOT NULL),
	coalesce(d.attached_vm_id::text, ''), coalesce(d.attached_project_id::text, ''),
	d.last_seen_at, d.created_at, d.updated_at`

func scanHostPCIDevice(row interface{ Scan(...any) error }) (catalog.HostPCIDevice, error) {
	var d catalog.HostPCIDevice
	err := row.Scan(
		&d.ID, &d.HostID, &d.HostName, &d.ZoneID,
		&d.PCIAddress, &d.VendorID, &d.DeviceID, &d.PCIClass, &d.DeviceType,
		&d.VendorName, &d.DeviceName, &d.IOMMUGroup, &d.Driver, &d.VFIOBound,
		&d.PassthroughEnabled, &d.Present, &d.InUse,
		&d.AttachedVMID, &d.AttachedProjectID,
		&d.LastSeenAt, &d.CreatedAt, &d.UpdatedAt,
	)
	return d, err
}

func releaseVMPCIDevicesTx(ctx context.Context, tx pgx.Tx, vmID string) error {
	_, err := tx.Exec(ctx, `UPDATE latticeve.host_pci_devices
		SET attached_vm_id = NULL, attached_project_id = NULL, updated_at = clock_timestamp()
		WHERE attached_vm_id = $1::uuid`, vmID)
	return err
}

func lockPCIIOMMUGroupTx(ctx context.Context, tx pgx.Tx, hostID string, iommuGroup int) error {
	if iommuGroup < 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text
		FROM latticeve.host_pci_devices
		WHERE host_id = $1::uuid AND iommu_group = $2
		ORDER BY id::text
		FOR UPDATE`, hostID, iommuGroup)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
	}
	return rows.Err()
}

func lockPCIDeviceRowsTx(ctx context.Context, tx pgx.Tx, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text
		FROM latticeve.host_pci_devices
		WHERE id = ANY($1::uuid[])
		ORDER BY id::text
		FOR UPDATE`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
	}
	return rows.Err()
}

func lockPCIDeviceGroupsForIDsTx(ctx context.Context, tx pgx.Tx, ids []string) error {
	type groupKey struct {
		hostID string
		group  int
	}
	rows, err := tx.Query(ctx, `SELECT host_id::text, iommu_group
		FROM latticeve.host_pci_devices
		WHERE id = ANY($1::uuid[])`, ids)
	if err != nil {
		return err
	}
	groups := map[groupKey]struct{}{}
	for rows.Next() {
		var hostID string
		var group int
		if err := rows.Scan(&hostID, &group); err != nil {
			rows.Close()
			return err
		}
		if group >= 0 {
			groups[groupKey{hostID: hostID, group: group}] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	keys := make([]groupKey, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].hostID != keys[j].hostID {
			return keys[i].hostID < keys[j].hostID
		}
		return keys[i].group < keys[j].group
	})
	for _, key := range keys {
		if err := lockPCIIOMMUGroupTx(ctx, tx, key.hostID, key.group); err != nil {
			return err
		}
	}
	return lockPCIDeviceRowsTx(ctx, tx, ids)
}

func (c *Catalog) ListHostPCIDevices(ctx context.Context, zoneID, hostID string) ([]catalog.HostPCIDevice, error) {
	if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(hostID) {
		return nil, catalog.ErrInvalidSpecification
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.hosts WHERE id = $1::uuid AND zone_id = $2::uuid)`, hostID, zoneID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, catalog.ErrNotFound
	}
	rows, err := c.pool.Query(ctx, `SELECT `+pciDeviceColumns+`
		FROM latticeve.host_pci_devices d
		JOIN latticeve.hosts h ON h.id = d.host_id
		WHERE d.host_id = $1::uuid AND h.zone_id = $2::uuid
		ORDER BY d.pci_address ASC`, hostID, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.HostPCIDevice, 0)
	for rows.Next() {
		item, err := scanHostPCIDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) SetHostPCIDevicePassthrough(ctx context.Context, actor catalog.Principal, zoneID, hostID, deviceID string, enabled bool) (catalog.HostPCIDevice, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(hostID) || !catalog.ValidUUID(deviceID) {
		return catalog.HostPCIDevice{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	defer tx.Rollback(context.Background())

	var present bool
	var iommuGroup int
	var attachedVMID, pciAddr string
	err = tx.QueryRow(ctx, `SELECT d.present, d.iommu_group, coalesce(d.attached_vm_id::text, ''), d.pci_address
		FROM latticeve.host_pci_devices d
		JOIN latticeve.hosts h ON h.id = d.host_id
		WHERE d.id = $1::uuid AND d.host_id = $2::uuid AND h.zone_id = $3::uuid
		FOR UPDATE OF d`, deviceID, hostID, zoneID).Scan(&present, &iommuGroup, &attachedVMID, &pciAddr)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device not found on host", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if enabled {
		if !present {
			return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device %s is not currently present on the host", catalog.ErrConflict, pciAddr)
		}
		if iommuGroup < 0 {
			return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device %s has no IOMMU group; enable IOMMU on the host first", catalog.ErrConflict, pciAddr)
		}
	} else if attachedVMID != "" {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: cannot disable passthrough for PCI device %s while attached to VM %s", catalog.ErrConflict, pciAddr, attachedVMID)
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.host_pci_devices
		SET passthrough_enabled = $2, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, deviceID, enabled); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	updated, err := scanHostPCIDevice(tx.QueryRow(ctx, `SELECT `+pciDeviceColumns+`
		FROM latticeve.host_pci_devices d
		JOIN latticeve.hosts h ON h.id = d.host_id
		WHERE d.id = $1::uuid`, deviceID))
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	action := "host.pci_passthrough_disabled"
	if enabled {
		action = "host.pci_passthrough_enabled"
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "host",
		Action:       action,
		ResourceType: "host_pci_device",
		ResourceID:   deviceID,
		Level:        "info",
		Message:      fmt.Sprintf("Set passthrough_enabled=%t for PCI device %s on host %s", enabled, pciAddr, updated.HostName),
	})
	return updated, nil
}

func (c *Catalog) ListProjectPCIDevices(ctx context.Context, projectID, zoneID, hostID, deviceType string, availableOnly bool) ([]catalog.HostPCIDevice, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	if zoneID != "" && !catalog.ValidUUID(zoneID) {
		return nil, fmt.Errorf("%w: zone_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if hostID != "" && !catalog.ValidUUID(hostID) {
		return nil, fmt.Errorf("%w: host_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if deviceType != "" {
		deviceType = strings.ToLower(strings.TrimSpace(deviceType))
		if _, ok := validPCIDeviceTypes[deviceType]; !ok {
			return nil, fmt.Errorf("%w: invalid device_type %q", catalog.ErrInvalidSpecification, deviceType)
		}
	}
	rows, err := c.pool.Query(ctx, `SELECT `+pciDeviceColumns+`
		FROM latticeve.host_pci_devices d
		JOIN latticeve.hosts h ON h.id = d.host_id
		WHERE d.passthrough_enabled = true
			AND d.present = true
			AND h.state = 'enabled'
			AND ($1 = '' OR h.zone_id::text = $1)
			AND ($2 = '' OR d.host_id::text = $2)
			AND ($3 = '' OR d.device_type = $3)
			AND (NOT $4::bool OR d.attached_vm_id IS NULL)
		ORDER BY h.name ASC, d.pci_address ASC`, zoneID, hostID, deviceType, availableOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.HostPCIDevice, 0)
	for rows.Next() {
		item, err := scanHostPCIDevice(rows)
		if err != nil {
			return nil, err
		}
		if item.InUse && !strings.EqualFold(item.AttachedProjectID, projectID) {
			item.AttachedVMID = ""
			item.AttachedProjectID = ""
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) ListVMPCIDevices(ctx context.Context, projectID, vmID string) ([]catalog.HostPCIDevice, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
		return nil, catalog.ErrInvalidSpecification
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE id = $1::uuid AND project_id = $2::uuid AND state <> 'deleted')`, vmID, projectID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: VM not found in project", catalog.ErrNotFound)
	}
	rows, err := c.pool.Query(ctx, `SELECT `+pciDeviceColumns+`
		FROM latticeve.host_pci_devices d
		JOIN latticeve.hosts h ON h.id = d.host_id
		WHERE d.attached_vm_id = $1::uuid AND d.attached_project_id = $2::uuid
		ORDER BY d.pci_address ASC`, vmID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]catalog.HostPCIDevice, 0)
	for rows.Next() {
		item, err := scanHostPCIDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) AttachVMPCIDevice(ctx context.Context, actor catalog.Principal, projectID, vmID, pciDeviceID string) (catalog.HostPCIDevice, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) || !catalog.ValidUUID(pciDeviceID) {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: projectID, vmID, and pci_device_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines
		WHERE id = $1::uuid AND project_id = $2::uuid AND state <> 'deleted' FOR UPDATE`, vmID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: VM not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if vm.Runtime != "libvirt" {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI/GPU passthrough is only supported for KVM (libvirt) VMs, not %q", catalog.ErrInvalidSpecification, vm.Runtime)
	}
	if vm.State != "stopped" {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: stop the VM before attaching PCI/GPU devices (current state: %q)", catalog.ErrInvalidState, vm.State)
	}
	if vm.HostID == "" {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: VM must be placed on a host before attaching PCI/GPU devices", catalog.ErrConflict)
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if active {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	var isK3sNode bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_nodes WHERE vm_id = $1::uuid AND state <> 'deleted')`, vmID).Scan(&isK3sNode); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if isK3sNode {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: cannot modify PCI/GPU devices on a K3s cluster node directly", catalog.ErrConflict)
	}
	var currentCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.host_pci_devices WHERE attached_vm_id = $1::uuid`, vmID).Scan(&currentCount); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if currentCount >= maxVMPCIDevices {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: VM already has the maximum of %d PCI/GPU devices attached", catalog.ErrConflict, maxVMPCIDevices)
	}

	var lookHostID string
	var lookGroup int
	err = tx.QueryRow(ctx, `SELECT host_id::text, iommu_group
		FROM latticeve.host_pci_devices WHERE id = $1::uuid`, pciDeviceID).Scan(&lookHostID, &lookGroup)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if err := lockPCIIOMMUGroupTx(ctx, tx, lookHostID, lookGroup); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	var devHostID, pciAddr, attachedVM string
	var present, passthrough bool
	var iommuGroup int
	err = tx.QueryRow(ctx, `SELECT host_id::text, pci_address, present, passthrough_enabled, iommu_group, coalesce(attached_vm_id::text, '')
		FROM latticeve.host_pci_devices WHERE id = $1::uuid FOR UPDATE`, pciDeviceID).
		Scan(&devHostID, &pciAddr, &present, &passthrough, &iommuGroup, &attachedVM)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device not found", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if !strings.EqualFold(devHostID, vm.HostID) {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device %s belongs to a different host than VM %s", catalog.ErrConflict, pciAddr, vm.Name)
	}
	if !present {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device %s is not currently present on the host", catalog.ErrConflict, pciAddr)
	}
	if !passthrough {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: passthrough is not enabled for PCI device %s", catalog.ErrConflict, pciAddr)
	}
	if iommuGroup < 0 {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device %s has no IOMMU group", catalog.ErrConflict, pciAddr)
	}
	if iommuGroup != lookGroup || !strings.EqualFold(devHostID, lookHostID) {
		if err := lockPCIIOMMUGroupTx(ctx, tx, devHostID, iommuGroup); err != nil {
			return catalog.HostPCIDevice{}, err
		}
	}
	if attachedVM != "" {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: PCI device %s is already attached to another VM", catalog.ErrConflict, pciAddr)
	}

	var groupConflict bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.host_pci_devices
		WHERE host_id = $1::uuid AND iommu_group = $2 AND attached_vm_id IS NOT NULL AND attached_vm_id <> $3::uuid
	)`, devHostID, iommuGroup, vmID).Scan(&groupConflict); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if groupConflict {
		return catalog.HostPCIDevice{}, fmt.Errorf("%w: IOMMU group %d on this host is already in use by another VM", catalog.ErrConflict, iommuGroup)
	}

	if _, err := tx.Exec(ctx, `UPDATE latticeve.host_pci_devices
		SET attached_vm_id = $2::uuid, attached_project_id = $3::uuid, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, pciDeviceID, vmID, projectID); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	updated, err := scanHostPCIDevice(tx.QueryRow(ctx, `SELECT `+pciDeviceColumns+`
		FROM latticeve.host_pci_devices d
		JOIN latticeve.hosts h ON h.id = d.host_id
		WHERE d.id = $1::uuid`, pciDeviceID))
	if err != nil {
		return catalog.HostPCIDevice{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.HostPCIDevice{}, err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "vm",
		Action:       "vm.pci_attach",
		ResourceType: "vm",
		ResourceID:   vmID,
		Level:        "info",
		Message:      fmt.Sprintf("Attached PCI device %s (%s) to VM %s", pciAddr, updated.DeviceName, vm.Name),
	})
	return updated, nil
}

func (c *Catalog) DetachVMPCIDevice(ctx context.Context, actor catalog.Principal, projectID, vmID, pciDeviceID string) error {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) || !catalog.ValidUUID(pciDeviceID) {
		return fmt.Errorf("%w: projectID, vmID, and pci_device_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return err
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines
		WHERE id = $1::uuid AND project_id = $2::uuid AND state <> 'deleted' FOR UPDATE`, vmID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: VM not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return err
	}
	if vm.State != "stopped" {
		return fmt.Errorf("%w: stop the VM before detaching PCI/GPU devices (current state: %q)", catalog.ErrInvalidState, vm.State)
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return err
	}
	if active {
		return fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	var isK3sNode bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_nodes WHERE vm_id = $1::uuid AND state <> 'deleted')`, vmID).Scan(&isK3sNode); err != nil {
		return err
	}
	if isK3sNode {
		return fmt.Errorf("%w: cannot modify PCI/GPU devices on a K3s cluster node directly", catalog.ErrConflict)
	}

	var pciAddr string
	err = tx.QueryRow(ctx, `UPDATE latticeve.host_pci_devices
		SET attached_vm_id = NULL, attached_project_id = NULL, updated_at = clock_timestamp()
		WHERE id = $1::uuid AND attached_vm_id = $2::uuid AND attached_project_id = $3::uuid
		RETURNING pci_address`, pciDeviceID, vmID, projectID).Scan(&pciAddr)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: PCI device is not attached to this VM", catalog.ErrNotFound)
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "vm",
		Action:       "vm.pci_detach",
		ResourceType: "vm",
		ResourceID:   vmID,
		Level:        "info",
		Message:      fmt.Sprintf("Detached PCI device %s from VM %s", pciAddr, vm.Name),
	})
	return nil
}

func normalizePCIDeviceIDs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxVMPCIDevices {
		return nil, fmt.Errorf("%w: at most %d pci_device_ids are allowed per VM", catalog.ErrInvalidSpecification, maxVMPCIDevices)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for i, id := range raw {
		id = strings.ToLower(strings.TrimSpace(id))
		if !catalog.ValidUUID(id) {
			return nil, fmt.Errorf("%w: pci_device_ids[%d] must be a valid UUID", catalog.ErrInvalidSpecification, i)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}
