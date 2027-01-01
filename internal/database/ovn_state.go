package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/networking"
	"github.com/latticeve/latticeve/internal/ovn"
)

func (c *Catalog) SetProviderNetworkState(ctx context.Context, zoneID, providerNetworkID, state string) (catalog.ProviderNetwork, error) {
	if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(providerNetworkID) || (state != "enabled" && state != "disabled") {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	var item catalog.ProviderNetwork
	err := c.pool.QueryRow(ctx, `UPDATE latticeve.provider_networks pn
		SET state = $3, updated_at = clock_timestamp()
		FROM latticeve.zones z
		WHERE pn.id = $1 AND pn.zone_id = $2 AND z.id = pn.zone_id AND z.state = 'enabled'
		RETURNING pn.id::text, pn.zone_id::text, pn.name, pn.physical_network, pn.vlan_id, pn.mtu,
			coalesce(pn.ipv4_cidr::text, ''), coalesce(host(pn.ipv4_gateway), ''),
			coalesce(host(pn.ipv4_allocation_start), ''), coalesce(host(pn.ipv4_allocation_end), ''),
			coalesce(pn.ipv6_prefix::text, ''), coalesce(host(pn.ipv6_gateway), ''),
			pn.state, pn.created_at, pn.updated_at`,
		providerNetworkID, zoneID, state).
		Scan(&item.ID, &item.ZoneID, &item.Name, &item.PhysicalNetwork, &item.VLANID, &item.MTU,
			&item.IPv4CIDR, &item.IPv4Gateway, &item.IPv4AllocationStart, &item.IPv4AllocationEnd,
			&item.IPv6Prefix, &item.IPv6Gateway, &item.State, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ProviderNetwork{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) UpdateProviderNetworkAllocationRange(ctx context.Context, zoneID, providerNetworkID, start, end string) (catalog.ProviderNetwork, error) {
	start, end = strings.TrimSpace(start), strings.TrimSpace(end)
	if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(providerNetworkID) || start == "" || end == "" {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.ProviderNetwork{}, err
	}
	defer tx.Rollback(context.Background())

	var ipv4CIDR, ipv4Gateway string
	err = tx.QueryRow(ctx, `SELECT coalesce(pn.ipv4_cidr::text, ''), coalesce(host(pn.ipv4_gateway), '')
		FROM latticeve.provider_networks pn
		JOIN latticeve.zones z ON z.id = pn.zone_id AND z.state = 'enabled'
		WHERE pn.id = $1 AND pn.zone_id = $2
		FOR UPDATE OF pn`,
		providerNetworkID, zoneID).Scan(&ipv4CIDR, &ipv4Gateway)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.ProviderNetwork{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.ProviderNetwork{}, err
	}
	if ipv4CIDR == "" {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	if _, err := validateProviderIPv4(ipv4CIDR, ipv4Gateway, start, end); err != nil {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	startAddr, err := netip.ParseAddr(start)
	if err != nil || !startAddr.Is4() {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	endAddr, err := netip.ParseAddr(end)
	if err != nil || !endAddr.Is4() {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	startAddr, endAddr = startAddr.Unmap(), endAddr.Unmap()

	used := make(map[netip.Addr]struct{})
	if err := collectProviderNetworkUsedIPv4(ctx, tx, providerNetworkID, used); err != nil {
		return catalog.ProviderNetwork{}, err
	}
	for addr := range used {
		if !addr.Is4() {
			continue
		}
		if addr.Compare(startAddr) < 0 || addr.Compare(endAddr) > 0 {
			return catalog.ProviderNetwork{}, fmt.Errorf("%w: allocated IP %s falls outside %s-%s", catalog.ErrConflict, addr.String(), startAddr.String(), endAddr.String())
		}
	}

	var item catalog.ProviderNetwork
	err = tx.QueryRow(ctx, `UPDATE latticeve.provider_networks
		SET ipv4_allocation_start = $3::inet, ipv4_allocation_end = $4::inet, updated_at = clock_timestamp()
		WHERE id = $1 AND zone_id = $2
		RETURNING id::text, zone_id::text, name, physical_network, vlan_id, mtu,
			coalesce(ipv4_cidr::text, ''), coalesce(host(ipv4_gateway), ''),
			coalesce(host(ipv4_allocation_start), ''), coalesce(host(ipv4_allocation_end), ''),
			coalesce(ipv6_prefix::text, ''), coalesce(host(ipv6_gateway), ''),
			state, created_at, updated_at`,
		providerNetworkID, zoneID, startAddr.String(), endAddr.String()).
		Scan(&item.ID, &item.ZoneID, &item.Name, &item.PhysicalNetwork, &item.VLANID, &item.MTU,
			&item.IPv4CIDR, &item.IPv4Gateway, &item.IPv4AllocationStart, &item.IPv4AllocationEnd,
			&item.IPv6Prefix, &item.IPv6Gateway, &item.State, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return catalog.ProviderNetwork{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.ProviderNetwork{}, err
	}
	return item, nil
}

func (c *Catalog) ListPorts(ctx context.Context, projectID, networkID string) ([]catalog.Port, error) {
	items, err := networking.NewStore(c.pool).ListPorts(ctx, projectID, networkID)
	if err != nil {
		return nil, mapNetworkingErr(err)
	}
	result := make([]catalog.Port, 0, len(items))
	for _, p := range items {
		result = append(result, catalogPort(p))
	}
	return result, nil
}

func (c *Catalog) CreatePort(ctx context.Context, spec catalog.PortSpec) (catalog.Port, error) {
	id, err := newUUID()
	if err != nil {
		return catalog.Port{}, err
	}
	item, err := networking.NewStore(c.pool).CreatePort(ctx, networking.PortSpec{
		ID:        id,
		ProjectID: spec.ProjectID,
		NetworkID: spec.NetworkID,
		OwnerType: spec.OwnerType,
		OwnerID:   spec.OwnerID,
		MAC:       spec.MAC,
	})
	if err != nil {
		return catalog.Port{}, mapNetworkingErr(err)
	}
	return catalogPort(item), nil
}

func (c *Catalog) AllocateIP(ctx context.Context, projectID, portID, address, allocationType string) (catalog.IPAllocation, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(portID) {
		return catalog.IPAllocation{}, catalog.ErrInvalidSpecification
	}
	var owned bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.network_ports WHERE id = $1 AND project_id = $2)`, portID, projectID).Scan(&owned); err != nil {
		return catalog.IPAllocation{}, err
	}
	if !owned {
		return catalog.IPAllocation{}, catalog.ErrNotFound
	}
	store := networking.NewStore(c.pool)
	var item networking.Allocation
	var err error
	if strings.TrimSpace(address) == "" && allocationType == "public" {
		item, err = store.AllocateNextPublicIPv4(ctx, portID)
	} else {
		item, err = store.AllocateAddress(ctx, portID, address, allocationType)
	}
	if err != nil {
		return catalog.IPAllocation{}, mapNetworkingErr(err)
	}
	return catalog.IPAllocation{
		NetworkID: item.NetworkID,
		ProjectID: item.ProjectID,
		PortID:    item.PortID,
		Address:   item.Address,
		Type:      item.Type,
		CreatedAt: item.CreatedAt,
	}, nil
}

func catalogPort(p networking.Port) catalog.Port {
	return catalog.Port{
		ID: p.ID, ProjectID: p.ProjectID, NetworkID: p.NetworkID,
		OwnerType: p.OwnerType, OwnerID: p.OwnerID, MAC: p.MAC,
		IPAddresses: p.IPAddresses, FloatingIP: p.FloatingIP,
		State: p.State, Generation: p.Generation, CreatedAt: p.CreatedAt,
	}
}

func mapNetworkingErr(err error) error {
	switch {
	case errors.Is(err, networking.ErrNotFound):
		return catalog.ErrNotFound
	case errors.Is(err, networking.ErrQuotaExceeded):
		return catalog.ErrQuotaExceeded
	case errors.Is(err, networking.ErrAddressOutsideNetwork):
		return fmt.Errorf("%w: address is outside the network CIDR", catalog.ErrInvalidSpecification)
	case errors.Is(err, networking.ErrAddressReserved):
		return fmt.Errorf("%w: address is reserved (network, gateway, DHCP, or broadcast address)", catalog.ErrInvalidSpecification)
	case errors.Is(err, networking.ErrAddressOutsideAllocationRange):
		return fmt.Errorf("%w: address is outside the provider network allocation range", catalog.ErrInvalidSpecification)
	case errors.Is(err, networking.ErrInvalidSpecification):
		detail := strings.TrimPrefix(err.Error(), networking.ErrInvalidSpecification.Error()+": ")
		if detail == "" || detail == networking.ErrInvalidSpecification.Error() {
			return catalog.ErrInvalidSpecification
		}
		return fmt.Errorf("%w: %s", catalog.ErrInvalidSpecification, detail)
	case errors.Is(err, networking.ErrProviderAllocationUnsupported):
		return fmt.Errorf("%w: provider network does not support this allocation type", catalog.ErrOfferingUnavailable)
	case errors.Is(err, networking.ErrProviderUnavailable):
		return fmt.Errorf("%w: provider network is disabled or unavailable in this zone", catalog.ErrOfferingUnavailable)
	case errors.Is(err, networking.ErrOfferingUnavailable):
		return fmt.Errorf("%w: network offering is disabled or incompatible with this network", catalog.ErrOfferingUnavailable)
	case errors.Is(err, networking.ErrCIDROverlap):
		return fmt.Errorf("%w: network CIDR overlaps an existing network or provider network", catalog.ErrConflict)
	case errors.Is(err, networking.ErrAddressInUse):
		return fmt.Errorf("%w: IP address is already allocated", catalog.ErrConflict)
	case errors.Is(err, networking.ErrPortDeleting):
		return fmt.Errorf("%w: network port is currently deleting", catalog.ErrConflict)
	case errors.Is(err, networking.ErrConflict):
		detail := strings.TrimPrefix(err.Error(), networking.ErrConflict.Error()+": ")
		if detail == "" || detail == networking.ErrConflict.Error() {
			return catalog.ErrConflict
		}
		return fmt.Errorf("%w: %s", catalog.ErrConflict, detail)
	default:
		return err
	}
}

func (c *Catalog) ListNetworksToReconcile(ctx context.Context) ([]ovn.NetworkDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT n.id::text, n.zone_id::text, coalesce(n.vpc_id::text, ''), n.topology,
			coalesce(n.ipv4_cidr::text, ''), coalesce(host(n.ipv4_gateway), ''),
			coalesce(n.ipv6_prefix::text, ''), coalesce(host(n.ipv6_gateway), ''),
			n.dhcp4_enabled, n.dhcp6_enabled, n.ra_enabled,
			coalesce(pn.physical_network, ''), coalesce(pn.vlan_id, 0), coalesce(pn.mtu, 0),
			coalesce(n.external_provider_network_id::text, ''), coalesce(epn.physical_network, ''),
			coalesce(epn.vlan_id, 0), coalesce(epn.ipv4_cidr::text, ''), coalesce(host(epn.ipv4_gateway), ''),
			coalesce(host(n.snat_ip), ''), n.state, n.desired_generation
		FROM latticeve.networks n
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		LEFT JOIN latticeve.provider_networks pn ON pn.id = b.provider_network_id
		LEFT JOIN latticeve.provider_networks epn ON epn.id = n.external_provider_network_id
		WHERE $1 OR n.observed_generation < n.desired_generation OR n.state = 'deleting'
		ORDER BY n.created_at, n.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.NetworkDesiredState, 0)
	zoneHosts := make(map[string][]string)
	for rows.Next() {
		var item ovn.NetworkDesiredState
		if err := rows.Scan(&item.ID, &item.ZoneID, &item.VPCID, &item.Topology, &item.IPv4CIDR, &item.IPv4Gateway,
			&item.IPv6Prefix, &item.IPv6Gateway, &item.DHCP4Enabled, &item.DHCP6Enabled, &item.RAEnabled,
			&item.PhysicalNetwork, &item.VLANID, &item.MTU,
			&item.ExternalProviderNetworkID, &item.ExternalPhysicalNetwork, &item.ExternalVLANID,
			&item.ExternalIPv4CIDR, &item.ExternalIPv4Gateway, &item.SNATIP,
			&item.State, &item.Generation); err != nil {
			return nil, err
		}
		items = append(items, item)
		if item.ExternalProviderNetworkID != "" {
			zoneHosts[item.ZoneID] = nil
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for zoneID := range zoneHosts {
		hRows, err := c.pool.Query(ctx, `SELECT name FROM latticeve.hosts WHERE zone_id = $1::uuid AND state = 'enabled' ORDER BY name, id`, zoneID)
		if err != nil {
			return nil, err
		}
		var names []string
		for hRows.Next() {
			var name string
			if err := hRows.Scan(&name); err != nil {
				hRows.Close()
				return nil, err
			}
			names = append(names, name)
		}
		if err := hRows.Err(); err != nil {
			hRows.Close()
			return nil, err
		}
		hRows.Close()
		zoneHosts[zoneID] = names
	}
	for i := range items {
		if items[i].ExternalProviderNetworkID != "" {
			items[i].GatewayChassis = zoneHosts[items[i].ZoneID]
		}
	}
	return items, nil
}

func (c *Catalog) MarkNetworkReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		tx, err := c.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(context.Background())
		var deleting bool
		err = tx.QueryRow(ctx, `SELECT state = 'deleting' AND desired_generation = $2
			FROM latticeve.networks WHERE id = $1 FOR UPDATE`, id, generation).Scan(&deleting)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !deleting {
			return nil
		}
		// Soft-deleted k3s clusters retain a RESTRICT foreign key to their
		// network, which otherwise prevents deleting the network after the
		// cluster has fully torn down.
		if _, err := tx.Exec(ctx, `DELETE FROM latticeve.k3s_nodes
			WHERE cluster_id IN (
				SELECT id FROM latticeve.k3s_clusters WHERE network_id = $1 AND state = 'deleted'
			)`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM latticeve.k3s_node_pools
			WHERE cluster_id IN (
				SELECT id FROM latticeve.k3s_clusters WHERE network_id = $1 AND state = 'deleted'
			)`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM latticeve.k3s_clusters WHERE network_id = $1 AND state = 'deleted'`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM latticeve.networks WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.networks
		SET state = 'ready', observed_generation = $2, ovn_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) MarkNetworkError(ctx context.Context, id string, generation int64, message string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.networks
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'error' END, ovn_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2`, id, generation, sanitizeOVNError(message))
	return err
}

func (c *Catalog) ListPortsToReconcile(ctx context.Context) ([]ovn.PortDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT p.id::text, p.network_id::text, p.mac_address::text, p.state, p.desired_generation,
			coalesce(array_agg(DISTINCT host(a.address)) FILTER (WHERE a.address IS NOT NULL), '{}'),
			coalesce(array_agg(DISTINCT psg.security_group_id::text) FILTER (WHERE psg.security_group_id IS NOT NULL), '{}'),
			(n.dhcp4_enabled AND n.ipv4_cidr IS NOT NULL),
			(n.dhcp6_enabled AND n.ipv6_prefix IS NOT NULL),
			(n.ra_enabled AND n.ipv6_prefix IS NOT NULL),
			coalesce(n.ipv6_prefix::text, '')
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id
		LEFT JOIN latticeve.ip_allocations a ON a.port_id = p.id
		LEFT JOIN latticeve.port_security_groups psg ON psg.port_id = p.id
		WHERE $1 OR p.observed_generation < p.desired_generation OR p.state = 'deleting'
		GROUP BY p.id, n.id
		ORDER BY p.created_at, p.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.PortDesiredState, 0)
	for rows.Next() {
		var item ovn.PortDesiredState
		if err := rows.Scan(&item.ID, &item.NetworkID, &item.MAC, &item.State, &item.Generation,
			&item.Addresses, &item.SecurityGroupIDs,
			&item.DHCP4Enabled, &item.DHCP6Enabled, &item.RAEnabled, &item.IPv6Prefix); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) MarkPortReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		tx, err := c.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(context.Background())
		if _, err := tx.Exec(ctx, `UPDATE latticeve.k3s_nodes SET port_id = NULL, updated_at = clock_timestamp()
			WHERE port_id = $1 AND state IN ('deleting', 'deleted')`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `WITH disassociated AS (
			UPDATE latticeve.floating_ips
			SET port_id = NULL, fixed_ip = NULL,
				state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'pending' END,
				desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE port_id = $1
			RETURNING id
		)
		UPDATE latticeve.port_forwarding_rules
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'pending' END,
			desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE floating_ip_id IN (SELECT id FROM disassociated)
			AND state <> 'deleting'`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM latticeve.network_ports WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.network_ports
		SET state = 'ready', observed_generation = $2, ovn_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) MarkPortError(ctx context.Context, id string, generation int64, message string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.network_ports
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'error' END, ovn_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2`, id, generation, sanitizeOVNError(message))
	return err
}

func (c *Catalog) ListSecurityGroupsToReconcile(ctx context.Context) ([]ovn.SecurityGroupDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT sg.id::text, sg.state, sg.desired_generation,
			coalesce(array_agg(DISTINCT psg.port_id::text) FILTER (WHERE psg.port_id IS NOT NULL), '{}')
		FROM latticeve.security_groups sg
		LEFT JOIN latticeve.port_security_groups psg ON psg.security_group_id = sg.id
		WHERE $1 OR sg.observed_generation < sg.desired_generation OR sg.state = 'deleting'
		GROUP BY sg.id
		ORDER BY sg.created_at, sg.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.SecurityGroupDesiredState, 0)
	for rows.Next() {
		var item ovn.SecurityGroupDesiredState
		if err := rows.Scan(&item.ID, &item.State, &item.Generation, &item.PortIDs); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].State == "deleting" {
			continue
		}
		ruleRows, err := c.pool.Query(ctx, `SELECT direction, priority, action, protocol, remote_cidr::text, port_start, port_end
			FROM latticeve.security_group_rules WHERE security_group_id = $1 ORDER BY direction, priority, id`, items[i].ID)
		if err != nil {
			return nil, err
		}
		for ruleRows.Next() {
			var r ovn.SecurityGroupRule
			var ps, pe pgtype.Int4
			if err := ruleRows.Scan(&r.Direction, &r.Priority, &r.Action, &r.Protocol, &r.RemoteCIDR, &ps, &pe); err != nil {
				ruleRows.Close()
				return nil, err
			}
			if ps.Valid {
				v := int(ps.Int32)
				r.PortStart = &v
			}
			if pe.Valid {
				v := int(pe.Int32)
				r.PortEnd = &v
			}
			items[i].Rules = append(items[i].Rules, r)
		}
		if err := ruleRows.Err(); err != nil {
			ruleRows.Close()
			return nil, err
		}
		ruleRows.Close()
	}
	return items, nil
}

func (c *Catalog) MarkSecurityGroupReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.security_groups WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.security_groups
		SET observed_generation = $2, updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) ListFloatingIPsToReconcile(ctx context.Context) ([]ovn.FloatingIPDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT f.id::text, coalesce(f.network_id::text, ''), coalesce(n.vpc_id::text, ''), host(f.address), coalesce(host(f.fixed_ip), ''), f.state, f.desired_generation
		FROM latticeve.floating_ips f
		LEFT JOIN latticeve.networks n ON n.id = f.network_id
		WHERE $1 OR f.observed_generation < f.desired_generation OR f.state = 'deleting'
		ORDER BY f.created_at, f.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.FloatingIPDesiredState, 0)
	for rows.Next() {
		var item ovn.FloatingIPDesiredState
		if err := rows.Scan(&item.ID, &item.NetworkID, &item.VPCID, &item.Address, &item.FixedIP, &item.State, &item.Generation); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) MarkFloatingIPReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.floating_ips WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.floating_ips
		SET state = 'ready', observed_generation = $2, ovn_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) MarkFloatingIPError(ctx context.Context, id string, generation int64, message string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.floating_ips
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'error' END, ovn_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2`, id, generation, sanitizeOVNError(message))
	return err
}

func (c *Catalog) ListVPCsToReconcile(ctx context.Context) ([]ovn.VPCDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT v.id::text, v.zone_id::text, v.cidr::text,
			coalesce(v.external_provider_network_id::text, ''), coalesce(epn.physical_network, ''),
			coalesce(epn.vlan_id, 0), coalesce(epn.ipv4_cidr::text, ''), coalesce(host(epn.ipv4_gateway), ''),
			coalesce(host(v.snat_ip), ''), v.state, v.desired_generation
		FROM latticeve.vpcs v
		LEFT JOIN latticeve.provider_networks epn ON epn.id = v.external_provider_network_id
		WHERE $1 OR v.observed_generation < v.desired_generation OR v.state = 'deleting'
		ORDER BY v.created_at, v.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.VPCDesiredState, 0)
	zoneHosts := make(map[string][]string)
	for rows.Next() {
		var item ovn.VPCDesiredState
		if err := rows.Scan(&item.ID, &item.ZoneID, &item.CIDR,
			&item.ExternalProviderNetworkID, &item.ExternalPhysicalNetwork, &item.ExternalVLANID,
			&item.ExternalIPv4CIDR, &item.ExternalIPv4Gateway, &item.SNATIP,
			&item.State, &item.Generation); err != nil {
			return nil, err
		}
		items = append(items, item)
		if item.ExternalProviderNetworkID != "" {
			zoneHosts[item.ZoneID] = nil
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for zoneID := range zoneHosts {
		hRows, err := c.pool.Query(ctx, `SELECT name FROM latticeve.hosts WHERE zone_id = $1::uuid AND state = 'enabled' ORDER BY name, id`, zoneID)
		if err != nil {
			return nil, err
		}
		var names []string
		for hRows.Next() {
			var name string
			if err := hRows.Scan(&name); err != nil {
				hRows.Close()
				return nil, err
			}
			names = append(names, name)
		}
		if err := hRows.Err(); err != nil {
			hRows.Close()
			return nil, err
		}
		hRows.Close()
		zoneHosts[zoneID] = names
	}
	for i := range items {
		if items[i].ExternalProviderNetworkID != "" {
			items[i].GatewayChassis = zoneHosts[items[i].ZoneID]
		}
		if items[i].State == "deleting" {
			continue
		}
		rRows, err := c.pool.Query(ctx, `SELECT destination_cidr::text, host(next_hop)
			FROM latticeve.vpc_routes WHERE vpc_id = $1 ORDER BY destination_cidr`, items[i].ID)
		if err != nil {
			return nil, err
		}
		for rRows.Next() {
			var r ovn.VPCRouteDesiredState
			if err := rRows.Scan(&r.DestinationCIDR, &r.NextHop); err != nil {
				rRows.Close()
				return nil, err
			}
			items[i].Routes = append(items[i].Routes, r)
		}
		rRows.Close()
	}
	return items, nil
}

func (c *Catalog) MarkVPCReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.vpcs WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.vpcs
		SET state = 'ready', observed_generation = $2, ovn_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) MarkVPCError(ctx context.Context, id string, generation int64, message string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.vpcs
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'error' END, ovn_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2`, id, generation, sanitizeOVNError(message))
	return err
}

func (c *Catalog) ListVPCPeeringsToReconcile(ctx context.Context) ([]ovn.VPCPeeringDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT p.id::text, p.vpc_a_id::text, p.vpc_b_id::text, va.cidr::text, vb.cidr::text,
			p.transit_cidr::text, p.state, p.desired_generation
		FROM latticeve.vpc_peerings p
		JOIN latticeve.vpcs va ON va.id = p.vpc_a_id
		JOIN latticeve.vpcs vb ON vb.id = p.vpc_b_id
		WHERE $1 OR p.observed_generation < p.desired_generation OR p.state = 'deleting'
		ORDER BY p.created_at, p.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.VPCPeeringDesiredState, 0)
	for rows.Next() {
		var item ovn.VPCPeeringDesiredState
		if err := rows.Scan(&item.ID, &item.VPCAID, &item.VPCBID, &item.VPCACIDR, &item.VPCBCIDR,
			&item.TransitCIDR, &item.State, &item.Generation); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) MarkVPCPeeringReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.vpc_peerings WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.vpc_peerings
		SET state = 'ready', observed_generation = $2, ovn_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) MarkVPCPeeringError(ctx context.Context, id string, generation int64, message string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.vpc_peerings
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'error' END, ovn_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2`, id, generation, sanitizeOVNError(message))
	return err
}

func (c *Catalog) ListLoadBalancersToReconcile(ctx context.Context) ([]ovn.LoadBalancerDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT lb.id::text, coalesce(lb.vpc_id::text, ''), coalesce(lb.network_id::text, ''), lb.zone_id::text,
			host(lb.vip), lb.protocol, lb.vip_port, lb.backends, lb.state, lb.desired_generation,
			coalesce(sn.topology, ''), coalesce(sn.external_provider_network_id::text, ''), coalesce(host(sn.snat_ip), ''),
			CASE WHEN lb.vpc_id IS NOT NULL
				THEN coalesce(array_agg(DISTINCT n.id::text) FILTER (WHERE n.id IS NOT NULL AND n.state <> 'deleting'), '{}')
				WHEN lb.network_id IS NOT NULL AND sn.id IS NOT NULL AND sn.state <> 'deleting'
				THEN ARRAY[lb.network_id::text]
				ELSE '{}'
			END
		FROM latticeve.load_balancers lb
		LEFT JOIN latticeve.networks n ON lb.vpc_id IS NOT NULL AND n.vpc_id = lb.vpc_id
		LEFT JOIN latticeve.networks sn ON lb.network_id IS NOT NULL AND sn.id = lb.network_id
		WHERE $1 OR lb.observed_generation < lb.desired_generation OR lb.state = 'deleting'
		GROUP BY lb.id, sn.id, sn.topology, sn.external_provider_network_id, sn.snat_ip, sn.state
		ORDER BY lb.created_at, lb.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.LoadBalancerDesiredState, 0)
	for rows.Next() {
		var item ovn.LoadBalancerDesiredState
		var networkID, zoneID, netTopology, extProviderID, snatIP string
		var backendsRaw []byte
		if err := rows.Scan(&item.ID, &item.VPCID, &networkID, &zoneID, &item.VIP, &item.Protocol, &item.VIPPort,
			&backendsRaw, &item.State, &item.Generation, &netTopology, &extProviderID, &snatIP, &item.SubnetIDs); err != nil {
			return nil, err
		}
		if item.VPCID == "" && networkID != "" && netTopology == "routed" {
			item.RouterName = ovn.TenantRouterName(networkID)
		}
		if len(backendsRaw) > 0 {
			_ = json.Unmarshal(backendsRaw, &item.Backends)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) MarkLoadBalancerReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.load_balancers WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.load_balancers
		SET state = 'ready', observed_generation = $2, ovn_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) MarkLoadBalancerError(ctx context.Context, id string, generation int64, message string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.load_balancers
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'error' END, ovn_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2`, id, generation, sanitizeOVNError(message))
	return err
}

func (c *Catalog) ListPortForwardingRulesToReconcile(ctx context.Context) ([]ovn.PortForwardingRuleDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT pf.id::text, coalesce(f.network_id::text, ''), coalesce(n.vpc_id::text, ''),
			host(f.address), pf.protocol, pf.public_port, host(pf.target_ip), pf.private_port,
			pf.state, pf.desired_generation
		FROM latticeve.port_forwarding_rules pf
		JOIN latticeve.floating_ips f ON f.id = pf.floating_ip_id
		LEFT JOIN latticeve.networks n ON n.id = f.network_id
		WHERE $1 OR pf.observed_generation < pf.desired_generation OR pf.state = 'deleting'
		ORDER BY pf.created_at, pf.id`, ovn.IsFullReconcile(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.PortForwardingRuleDesiredState, 0)
	for rows.Next() {
		var item ovn.PortForwardingRuleDesiredState
		if err := rows.Scan(&item.ID, &item.NetworkID, &item.VPCID, &item.PublicIP,
			&item.Protocol, &item.PublicPort, &item.TargetIP, &item.PrivatePort,
			&item.State, &item.Generation); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) MarkPortForwardingRuleReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.port_forwarding_rules WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.port_forwarding_rules
		SET state = 'ready', observed_generation = $2, ovn_error = '', updated_at = clock_timestamp()
		WHERE id = $1 AND state <> 'deleting' AND desired_generation = $2 AND observed_generation < $2`, id, generation)
	return err
}

func (c *Catalog) MarkPortForwardingRuleError(ctx context.Context, id string, generation int64, message string) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.port_forwarding_rules
		SET state = CASE WHEN state = 'deleting' THEN 'deleting' ELSE 'error' END, ovn_error = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2`, id, generation, sanitizeOVNError(message))
	return err
}

func sanitizeOVNError(msg string) string {
	clean := strings.ReplaceAll(strings.ToValidUTF8(msg, "?"), "\x00", "?")
	if len(clean) > 1024 {
		clean = clean[:1024]
		for !utf8.ValidString(clean) {
			clean = clean[:len(clean)-1]
		}
	}
	return clean
}
