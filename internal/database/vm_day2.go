package database

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/latticeve/latticeve/internal/catalog"
)

const maxVMNICs = 8

// ResizeVM changes a stopped non-K3s VM's instance type (vCPU and memory),
// leaving root_disk_bytes intact, while enforcing template minimums, project
// quota deltas, and current host capacity.
func (c *Catalog) ResizeVM(ctx context.Context, actor catalog.Principal, projectID, vmID string, spec catalog.VMResizeSpec) (catalog.VM, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) || !catalog.ValidUUID(spec.OfferingID) {
		return catalog.VM{}, fmt.Errorf("%w: projectID, vmID, and offering_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VM{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.VM{}, err
	}
	if err := lockProjectQuotaTx(ctx, tx, projectID); err != nil {
		return catalog.VM{}, err
	}

	vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines
		WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, vmID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, fmt.Errorf("%w: VM not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.VM{}, err
	}
	if vm.State != "stopped" {
		return catalog.VM{}, fmt.Errorf("%w: stop the VM before resizing its instance type (current state: %q)", catalog.ErrInvalidState, vm.State)
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return catalog.VM{}, err
	}
	if active {
		return catalog.VM{}, fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	var isK3sNode bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_nodes WHERE vm_id = $1 AND state <> 'deleted')`, vmID).Scan(&isK3sNode); err != nil {
		return catalog.VM{}, err
	}
	if isK3sNode {
		return catalog.VM{}, fmt.Errorf("%w: cannot resize a K3s cluster node directly; update the cluster instead", catalog.ErrConflict)
	}

	var newCPUs int
	var newMem int64
	var offeringName string
	err = tx.QueryRow(ctx, `SELECT name, cpus, memory_bytes
		FROM latticeve.vm_offerings
		WHERE id = $1 AND state = 'enabled' AND (project_id IS NULL OR project_id = $2)
		FOR SHARE`, spec.OfferingID, projectID).Scan(&offeringName, &newCPUs, &newMem)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VM{}, fmt.Errorf("%w: enabled instance type not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.VM{}, err
	}

	if vm.TemplateID != "" {
		var minCPUs int
		var minMem int64
		err = tx.QueryRow(ctx, `SELECT minimum_cpus, minimum_memory_bytes FROM latticeve.templates WHERE id = $1`, vm.TemplateID).
			Scan(&minCPUs, &minMem)
		if err == nil {
			if newCPUs < minCPUs {
				return catalog.VM{}, fmt.Errorf("%w: instance type provides %d vCPU(s), but template requires at least %d", catalog.ErrOfferingUnavailable, newCPUs, minCPUs)
			}
			if newMem < minMem {
				return catalog.VM{}, fmt.Errorf("%w: instance type provides %s memory, but template requires at least %s", catalog.ErrOfferingUnavailable, formatHumanBytes(newMem), formatHumanBytes(minMem))
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, err
		}
	}

	deltaCPUs := int64(newCPUs - vm.CPUs)
	deltaMem := newMem - vm.MemoryBytes
	if deltaCPUs > 0 || deltaMem > 0 {
		var usedCPUs, usedMem int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(cpus), 0), COALESCE(sum(memory_bytes), 0)
			FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, projectID).Scan(&usedCPUs, &usedMem); err != nil {
			return catalog.VM{}, err
		}
		limits := make(map[string]int64)
		qRows, err := tx.Query(ctx, `SELECT resource, hard_limit FROM latticeve.project_quotas WHERE project_id = $1`, projectID)
		if err != nil {
			return catalog.VM{}, err
		}
		for qRows.Next() {
			var res string
			var lim int64
			if err := qRows.Scan(&res, &lim); err != nil {
				qRows.Close()
				return catalog.VM{}, err
			}
			limits[res] = lim
		}
		qRows.Close()
		if err := qRows.Err(); err != nil {
			return catalog.VM{}, err
		}
		if deltaCPUs > 0 {
			if err := quotaExceededErr(limits, "vcpus", usedCPUs, deltaCPUs); err != nil {
				return catalog.VM{}, err
			}
		}
		if deltaMem > 0 {
			if err := quotaExceededErr(limits, "memory_bytes", usedMem, deltaMem); err != nil {
				return catalog.VM{}, err
			}
		}
	}

	if vm.HostID != "" {
		var hostCPUs int
		var hostMem int64
		err = tx.QueryRow(ctx, `SELECT cpus, memory_bytes FROM latticeve.hosts WHERE id = $1 FOR SHARE`, vm.HostID).Scan(&hostCPUs, &hostMem)
		if err == nil {
			if newCPUs > hostCPUs || newMem > hostMem {
				return catalog.VM{}, fmt.Errorf("%w: target instance type (%d vCPU, %s) exceeds current host capacity (%d vCPU, %s); cold-migrate the VM to a larger host first",
					catalog.ErrOfferingUnavailable, newCPUs, formatHumanBytes(newMem), hostCPUs, formatHumanBytes(hostMem))
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return catalog.VM{}, err
		}
	}

	updated, err := scanVMRow(tx.QueryRow(ctx, `UPDATE latticeve.virtual_machines
		SET offering_id = $3, cpus = $4, memory_bytes = $5, updated_at = now()
		WHERE id = $1 AND project_id = $2
		RETURNING `+vmColumns, vmID, projectID, spec.OfferingID, newCPUs, newMem))
	if err != nil {
		return catalog.VM{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VM{}, err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "vm",
		Action:       "vm.resize",
		ResourceType: "vm",
		ResourceID:   vmID,
		Level:        "info",
		Message:      fmt.Sprintf("Resized VM %s to %s (%d vCPU, %s)", vm.Name, offeringName, newCPUs, formatHumanBytes(newMem)),
	})
	return updated, nil
}

// ListVMNICs returns all non-deleting network ports attached to the given VM,
// ordered so the primary NIC (eth0) is first.
func (c *Catalog) ListVMNICs(ctx context.Context, projectID, vmID string) ([]catalog.Port, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
		return nil, fmt.Errorf("%w: projectID and vmID must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	var exists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.virtual_machines WHERE id = $1 AND project_id = $2 AND state <> 'deleted')`, vmID, projectID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: VM not found in project", catalog.ErrNotFound)
	}
	rows, err := c.pool.Query(ctx, `SELECT p.id::text, p.project_id::text, p.network_id::text, p.owner_type, p.owner_id::text, p.mac_address::text, p.state, p.desired_generation, p.created_at,
			coalesce(array_agg(DISTINCT host(a.address)) FILTER (WHERE a.address IS NOT NULL), '{}'),
			coalesce(max(host(f.address)) FILTER (WHERE f.state <> 'deleting'), '')
		FROM latticeve.network_ports p
		LEFT JOIN latticeve.ip_allocations a ON a.port_id = p.id
		LEFT JOIN latticeve.floating_ips f ON f.port_id = p.id
		WHERE p.project_id = $1 AND p.state <> 'deleting' AND (
			(p.owner_type = 'vm' AND p.owner_id = $2::uuid)
			OR p.id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $2::uuid AND port_id IS NOT NULL)
		)
		GROUP BY p.id
		ORDER BY p.nic_index ASC, p.created_at ASC, p.id ASC`, projectID, vmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.Port, 0)
	for rows.Next() {
		var p catalog.Port
		if err := rows.Scan(&p.ID, &p.ProjectID, &p.NetworkID, &p.OwnerType, &p.OwnerID, &p.MAC, &p.State, &p.Generation, &p.CreatedAt, &p.IPAddresses, &p.FloatingIP); err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, rows.Err()
}

func vmZoneIDInTx(ctx context.Context, tx pgx.Tx, vm catalog.VM) (string, error) {
	var zoneID pgtype.Text
	if vm.HostID != "" {
		if err := tx.QueryRow(ctx, `SELECT zone_id::text FROM latticeve.hosts WHERE id = $1`, vm.HostID).Scan(&zoneID); err == nil && zoneID.Valid && zoneID.String != "" {
			return zoneID.String, nil
		}
	}
	poolID := vm.StoragePoolID
	if poolID == "" {
		poolID = vm.PreferredStoragePoolID
	}
	if poolID != "" {
		if err := tx.QueryRow(ctx, `SELECT zone_id::text FROM latticeve.storage_pools WHERE id = $1`, poolID).Scan(&zoneID); err == nil && zoneID.Valid && zoneID.String != "" {
			return zoneID.String, nil
		}
	}
	if err := tx.QueryRow(ctx, `SELECT n.zone_id::text
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id
		WHERE p.project_id = $1 AND p.owner_type = 'vm' AND p.owner_id = $2::uuid AND p.state <> 'deleting'
		ORDER BY p.nic_index ASC, p.created_at ASC, p.id ASC LIMIT 1`, vm.ProjectID, vm.ID).Scan(&zoneID); err == nil && zoneID.Valid && zoneID.String != "" {
		return zoneID.String, nil
	}
	return "", nil
}

func refreshVMCloudInitNetworkConfigTx(ctx context.Context, tx pgx.Tx, projectID, vmID string) error {
	rows, err := tx.Query(ctx, `SELECT p.id::text, p.mac_address::text,
			coalesce(n.ipv4_cidr::text, ''), coalesce(host(n.ipv4_gateway), ''),
			coalesce(n.ipv6_prefix::text, ''), coalesce(host(n.ipv6_gateway), '')
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id
		WHERE p.project_id = $1 AND p.state <> 'deleting' AND (
			(p.owner_type = 'vm' AND p.owner_id = $2::uuid)
			OR p.id IN (SELECT port_id FROM latticeve.k3s_nodes WHERE vm_id = $2::uuid AND port_id IS NOT NULL)
		)
		ORDER BY p.nic_index ASC, p.created_at ASC, p.id ASC`, projectID, vmID)
	if err != nil {
		return err
	}
	type portRow struct {
		id, mac, cidr4, gw4, cidr6, gw6 string
	}
	var ports []portRow
	for rows.Next() {
		var pr portRow
		if err := rows.Scan(&pr.id, &pr.mac, &pr.cidr4, &pr.gw4, &pr.cidr6, &pr.gw6); err != nil {
			rows.Close()
			return err
		}
		ports = append(ports, pr)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	entries := make([]cloudInitNICEntry, 0, len(ports))
	for _, pr := range ports {
		alloc := portAutoAllocation{IPv4GW: pr.gw4, IPv6GW: pr.gw6}
		if pr.cidr4 != "" {
			if p, err := netip.ParsePrefix(pr.cidr4); err == nil {
				alloc.IPv4Bits = p.Bits()
			}
		}
		if pr.cidr6 != "" {
			if p, err := netip.ParsePrefix(pr.cidr6); err == nil {
				alloc.IPv6Bits = p.Bits()
			}
		}
		aRows, err := tx.Query(ctx, `SELECT host(address), family(address) FROM latticeve.ip_allocations WHERE port_id = $1 ORDER BY address ASC`, pr.id)
		if err != nil {
			return err
		}
		for aRows.Next() {
			var addr string
			var fam int
			if err := aRows.Scan(&addr, &fam); err != nil {
				aRows.Close()
				return err
			}
			if fam == 4 && alloc.IPv4 == "" {
				alloc.IPv4 = addr
			} else if fam == 6 && alloc.IPv6 == "" {
				alloc.IPv6 = addr
			}
		}
		aRows.Close()
		if err := aRows.Err(); err != nil {
			return err
		}
		entries = append(entries, cloudInitNICEntry{MAC: pr.mac, Alloc: alloc})
	}
	netCfg := ""
	if len(entries) > 0 {
		rendered := renderCloudInitMultiNICConfig(entries)
		if rendered != "version: 2\nethernets:\n" {
			netCfg = rendered
		}
	}
	_, err = tx.Exec(ctx, `UPDATE latticeve.virtual_machines SET cloud_init_network_config = $2, updated_at = now() WHERE id = $1`, vmID, netCfg)
	return err
}

// AttachVMNIC attaches a new network interface (port) to a stopped non-K3s VM.
func (c *Catalog) AttachVMNIC(ctx context.Context, actor catalog.Principal, projectID, vmID string, spec catalog.VMNICAttachSpec) (catalog.Port, error) {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) || !catalog.ValidUUID(spec.NetworkID) {
		return catalog.Port{}, fmt.Errorf("%w: projectID, vmID, and network_id must be valid UUIDs", catalog.ErrInvalidSpecification)
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.Port{}, err
	}
	defer tx.Rollback(context.Background())

	if _, err := authorizeVMCreate(ctx, tx, actor, projectID); err != nil {
		return catalog.Port{}, err
	}
	vm, err := scanVMRow(tx.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines
		WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, vmID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Port{}, fmt.Errorf("%w: VM not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.Port{}, err
	}
	if vm.State != "stopped" {
		return catalog.Port{}, fmt.Errorf("%w: stop the VM before attaching a network interface (current state: %q)", catalog.ErrInvalidState, vm.State)
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return catalog.Port{}, err
	}
	if active {
		return catalog.Port{}, fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	var isK3sNode bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_nodes WHERE vm_id = $1 AND state <> 'deleted')`, vmID).Scan(&isK3sNode); err != nil {
		return catalog.Port{}, err
	}
	if isK3sNode {
		return catalog.Port{}, fmt.Errorf("%w: cannot modify network interfaces on a K3s cluster node directly", catalog.ErrConflict)
	}

	var portCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM latticeve.network_ports
		WHERE project_id = $1 AND owner_type = 'vm' AND owner_id = $2::uuid AND state <> 'deleting'`, projectID, vmID).Scan(&portCount); err != nil {
		return catalog.Port{}, err
	}
	if portCount >= maxVMNICs {
		return catalog.Port{}, fmt.Errorf("%w: VM already has the maximum of %d network interfaces", catalog.ErrInvalidSpecification, maxVMNICs)
	}

	var netState, netZoneID, netName string
	err = tx.QueryRow(ctx, `SELECT state, zone_id::text, name FROM latticeve.networks
		WHERE id = $1 AND project_id = $2 FOR SHARE`, spec.NetworkID, projectID).Scan(&netState, &netZoneID, &netName)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Port{}, fmt.Errorf("%w: network not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.Port{}, err
	}
	if netState == "deleting" || netState == "error" {
		return catalog.Port{}, fmt.Errorf("%w: network is in state %q and cannot attach new interfaces", catalog.ErrConflict, netState)
	}

	vmZone, err := vmZoneIDInTx(ctx, tx, vm)
	if err != nil {
		return catalog.Port{}, err
	}
	if vmZone != "" && !strings.EqualFold(vmZone, netZoneID) {
		return catalog.Port{}, fmt.Errorf("%w: network belongs to a different zone than the VM", catalog.ErrConflict)
	}

	portID, err := newUUID()
	if err != nil {
		return catalog.Port{}, err
	}
	var nextNICIndex int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(nic_index), -1) + 1
		FROM latticeve.network_ports
		WHERE project_id = $1 AND owner_type = 'vm' AND owner_id = $2::uuid AND state <> 'deleting'`,
		projectID, vmID).Scan(&nextNICIndex); err != nil {
		return catalog.Port{}, err
	}
	mac := deterministicPortMAC("latticeve-vm-" + vmID + "-port-" + portID)
	var port catalog.Port
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, nic_index)
		VALUES ($1, $2, $3, 'vm', $4, $5::macaddr, $6)
		RETURNING id::text, project_id::text, network_id::text, owner_type, owner_id::text, mac_address::text, state, desired_generation, created_at`,
		portID, projectID, spec.NetworkID, vmID, mac, nextNICIndex).
		Scan(&port.ID, &port.ProjectID, &port.NetworkID, &port.OwnerType, &port.OwnerID, &port.MAC, &port.State, &port.Generation, &port.CreatedAt)
	if err != nil {
		return catalog.Port{}, mapConflict(err)
	}
	if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, projectID, portID); err != nil {
		return catalog.Port{}, err
	}
	alloc, err := allocateAutoPortIPsInTx(ctx, tx, projectID, spec.NetworkID, portID, mac)
	if err != nil {
		return catalog.Port{}, err
	}
	if alloc.IPv4 != "" {
		port.IPAddresses = append(port.IPAddresses, alloc.IPv4)
	}
	if alloc.IPv6 != "" {
		port.IPAddresses = append(port.IPAddresses, alloc.IPv6)
	}
	if err := refreshVMCloudInitNetworkConfigTx(ctx, tx, projectID, vmID); err != nil {
		return catalog.Port{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.Port{}, err
	}
	_ = c.RecordAuditEvent(ctx, catalog.EventSpec{
		ProjectID:    projectID,
		ActorIssuer:  actor.Issuer,
		ActorSubject: actor.Subject,
		Category:     "vm",
		Action:       "vm.nic.attach",
		ResourceType: "vm",
		ResourceID:   vmID,
		Level:        "info",
		Message:      fmt.Sprintf("Attached NIC %s on network %s to VM %s", port.MAC, netName, vm.Name),
	})
	return port, nil
}

// DetachVMNIC removes a network interface (port) from a stopped non-K3s VM.
func (c *Catalog) DetachVMNIC(ctx context.Context, actor catalog.Principal, projectID, vmID, portID string) error {
	if !validIdentity(actor) || !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) || !catalog.ValidUUID(portID) {
		return fmt.Errorf("%w: projectID, vmID, and portID must be valid UUIDs", catalog.ErrInvalidSpecification)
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
		WHERE id = $1 AND project_id = $2 AND state <> 'deleted' FOR UPDATE`, vmID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: VM not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return err
	}
	if vm.State != "stopped" {
		return fmt.Errorf("%w: stop the VM before detaching a network interface (current state: %q)", catalog.ErrInvalidState, vm.State)
	}
	active, err := vmHasActiveJob(ctx, tx, projectID, vmID)
	if err != nil {
		return err
	}
	if active {
		return fmt.Errorf("%w: VM already has an active operation in progress", catalog.ErrConflict)
	}
	var isK3sPort bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.k3s_nodes WHERE port_id = $1 AND state <> 'deleted')`, portID).Scan(&isK3sPort); err != nil {
		return err
	}
	if isK3sPort {
		return fmt.Errorf("%w: cannot detach a K3s cluster node's primary network interface", catalog.ErrConflict)
	}
	var mac string
	err = tx.QueryRow(ctx, `SELECT mac_address::text FROM latticeve.network_ports
		WHERE id = $1 AND project_id = $2 AND owner_type = 'vm' AND owner_id = $3::uuid AND state <> 'deleting' FOR UPDATE`,
		portID, projectID, vmID).Scan(&mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: network interface not found on VM", catalog.ErrNotFound)
	}
	if err != nil {
		return err
	}
	var hasFloatingIP bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.floating_ips WHERE port_id = $1 AND state <> 'deleting')`, portID).Scan(&hasFloatingIP); err != nil {
		return err
	}
	if hasFloatingIP {
		return fmt.Errorf("%w: disassociate floating IPs from this network interface before detaching", catalog.ErrConflict)
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = now()
		WHERE id = $1`, portID); err != nil {
		return err
	}
	if err := refreshVMCloudInitNetworkConfigTx(ctx, tx, projectID, vmID); err != nil {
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
		Action:       "vm.nic.detach",
		ResourceType: "vm",
		ResourceID:   vmID,
		Level:        "info",
		Message:      fmt.Sprintf("Detached NIC %s from VM %s", mac, vm.Name),
	})
	return nil
}
