package database

import (
	"context"
	"errors"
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
		State: p.State, Generation: p.Generation, CreatedAt: p.CreatedAt,
	}
}

func mapNetworkingErr(err error) error {
	switch {
	case errors.Is(err, networking.ErrNotFound):
		return catalog.ErrNotFound
	case errors.Is(err, networking.ErrQuotaExceeded):
		return catalog.ErrQuotaExceeded
	case errors.Is(err, networking.ErrInvalidSpecification),
		errors.Is(err, networking.ErrAddressOutsideNetwork),
		errors.Is(err, networking.ErrAddressReserved),
		errors.Is(err, networking.ErrAddressOutsideAllocationRange):
		return catalog.ErrInvalidSpecification
	case errors.Is(err, networking.ErrOfferingUnavailable),
		errors.Is(err, networking.ErrProviderUnavailable),
		errors.Is(err, networking.ErrProviderAllocationUnsupported):
		return catalog.ErrOfferingUnavailable
	case errors.Is(err, networking.ErrConflict),
		errors.Is(err, networking.ErrCIDROverlap),
		errors.Is(err, networking.ErrAddressInUse),
		errors.Is(err, networking.ErrPortDeleting):
		return catalog.ErrConflict
	default:
		return err
	}
}

func (c *Catalog) ListNetworksToReconcile(ctx context.Context) ([]ovn.NetworkDesiredState, error) {
	rows, err := c.pool.Query(ctx, `SELECT n.id::text, n.zone_id::text, o.topology,
			coalesce(n.ipv4_cidr::text, ''), coalesce(host(n.ipv4_gateway), ''),
			coalesce(n.ipv6_prefix::text, ''), coalesce(host(n.ipv6_gateway), ''),
			coalesce(pn.physical_network, ''), coalesce(pn.vlan_id, 0), coalesce(pn.mtu, 0),
			n.state, n.desired_generation
		FROM latticeve.networks n
		JOIN latticeve.network_offerings o ON o.id = n.offering_id
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		LEFT JOIN latticeve.provider_networks pn ON pn.id = b.provider_network_id
		WHERE n.observed_generation < n.desired_generation OR n.state = 'deleting'
		ORDER BY n.created_at, n.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.NetworkDesiredState, 0)
	for rows.Next() {
		var item ovn.NetworkDesiredState
		if err := rows.Scan(&item.ID, &item.ZoneID, &item.Topology, &item.IPv4CIDR, &item.IPv4Gateway,
			&item.IPv6Prefix, &item.IPv6Gateway, &item.PhysicalNetwork, &item.VLANID, &item.MTU,
			&item.State, &item.Generation); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) MarkNetworkReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.networks WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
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
			coalesce(array_agg(DISTINCT psg.security_group_id::text) FILTER (WHERE psg.security_group_id IS NOT NULL), '{}')
		FROM latticeve.network_ports p
		LEFT JOIN latticeve.ip_allocations a ON a.port_id = p.id
		LEFT JOIN latticeve.port_security_groups psg ON psg.port_id = p.id
		WHERE p.observed_generation < p.desired_generation OR p.state = 'deleting'
		GROUP BY p.id
		ORDER BY p.created_at, p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.PortDesiredState, 0)
	for rows.Next() {
		var item ovn.PortDesiredState
		if err := rows.Scan(&item.ID, &item.NetworkID, &item.MAC, &item.State, &item.Generation, &item.Addresses, &item.SecurityGroupIDs); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) MarkPortReconciled(ctx context.Context, id string, generation int64, deleted bool) error {
	if deleted {
		_, err := c.pool.Exec(ctx, `DELETE FROM latticeve.network_ports WHERE id = $1 AND state = 'deleting' AND desired_generation = $2`, id, generation)
		return err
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
	rows, err := c.pool.Query(ctx, `SELECT sg.id::text, sg.desired_generation,
			coalesce(array_agg(DISTINCT psg.port_id::text) FILTER (WHERE psg.port_id IS NOT NULL), '{}')
		FROM latticeve.security_groups sg
		LEFT JOIN latticeve.port_security_groups psg ON psg.security_group_id = sg.id
		WHERE sg.observed_generation < sg.desired_generation
		GROUP BY sg.id
		ORDER BY sg.created_at, sg.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ovn.SecurityGroupDesiredState, 0)
	for rows.Next() {
		var item ovn.SecurityGroupDesiredState
		if err := rows.Scan(&item.ID, &item.Generation, &item.PortIDs); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range items {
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

func (c *Catalog) MarkSecurityGroupReconciled(ctx context.Context, id string, generation int64) error {
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.security_groups
		SET observed_generation = $2, updated_at = clock_timestamp()
		WHERE id = $1 AND desired_generation = $2 AND observed_generation < $2`, id, generation)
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
