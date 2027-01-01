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
	"github.com/latticeve/latticeve/internal/ovn"
)

const vpcColumns = `id::text, project_id::text, zone_id::text, name, cidr::text,
	coalesce(external_provider_network_id::text, ''), coalesce(host(snat_ip), ''),
	state, desired_generation, observed_generation, created_at, updated_at`

func scanVPC(row interface{ Scan(...any) error }) (catalog.VPC, error) {
	var item catalog.VPC
	err := row.Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.Name, &item.CIDR,
		&item.ExternalProviderNetworkID, &item.SNATIP,
		&item.State, &item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt)
	return item, err
}

func (c *Catalog) ListVPCs(ctx context.Context, projectID string) ([]catalog.VPC, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+vpcColumns+` FROM latticeve.vpcs
		WHERE project_id = $1 AND ($2::bool OR state <> 'deleting') ORDER BY name, id`, projectID, catalog.IncludeDeleting(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.VPC, 0)
	for rows.Next() {
		item, err := scanVPC(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) GetVPC(ctx context.Context, projectID, vpcID string) (catalog.VPCDetail, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vpcID) {
		return catalog.VPCDetail{}, catalog.ErrInvalidSpecification
	}
	vpc, err := scanVPC(c.pool.QueryRow(ctx, `SELECT `+vpcColumns+` FROM latticeve.vpcs
		WHERE id = $1 AND project_id = $2 AND ($3::bool OR state <> 'deleting')`, vpcID, projectID, catalog.IncludeDeleting(ctx)))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPCDetail{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VPCDetail{}, err
	}

	allNets, err := c.ListNetworks(ctx, projectID)
	if err != nil {
		return catalog.VPCDetail{}, err
	}
	subnets := make([]catalog.Network, 0)
	for _, n := range allNets {
		if strings.EqualFold(n.VPCID, vpcID) {
			subnets = append(subnets, n)
		}
	}

	rRows, err := c.pool.Query(ctx, `SELECT id::text, vpc_id::text, project_id::text, destination_cidr::text, host(next_hop), created_at
		FROM latticeve.vpc_routes WHERE vpc_id = $1 AND project_id = $2 ORDER BY destination_cidr`, vpcID, projectID)
	if err != nil {
		return catalog.VPCDetail{}, err
	}
	defer rRows.Close()
	routes := make([]catalog.VPCRoute, 0)
	for rRows.Next() {
		var r catalog.VPCRoute
		if err := rRows.Scan(&r.ID, &r.VPCID, &r.ProjectID, &r.DestinationCIDR, &r.NextHop, &r.CreatedAt); err != nil {
			return catalog.VPCDetail{}, err
		}
		routes = append(routes, r)
	}
	if err := rRows.Err(); err != nil {
		return catalog.VPCDetail{}, err
	}

	allPeerings, err := c.ListVPCPeerings(ctx, projectID)
	if err != nil {
		return catalog.VPCDetail{}, err
	}
	peerings := make([]catalog.VPCPeering, 0)
	for _, p := range allPeerings {
		if strings.EqualFold(p.VPCAID, vpcID) || strings.EqualFold(p.VPCBID, vpcID) {
			peerings = append(peerings, p)
		}
	}

	allLBs, err := c.ListLoadBalancers(ctx, projectID)
	if err != nil {
		return catalog.VPCDetail{}, err
	}
	lbs := make([]catalog.LoadBalancer, 0)
	for _, lb := range allLBs {
		if strings.EqualFold(lb.VPCID, vpcID) {
			lbs = append(lbs, lb)
		}
	}

	dnsRecords, err := c.listVPCCustomDNSRecords(ctx, projectID, vpcID)
	if err != nil {
		return catalog.VPCDetail{}, err
	}

	return catalog.VPCDetail{
		VPC: vpc, Subnets: subnets, Routes: routes, Peerings: peerings, LoadBalancers: lbs, DNSRecords: dnsRecords,
	}, nil
}

func (c *Catalog) CreateVPC(ctx context.Context, spec catalog.VPCSpec) (catalog.VPC, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	prefix, err := netip.ParsePrefix(strings.TrimSpace(spec.CIDR))
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.ZoneID) || spec.Name == "" ||
		err != nil || prefix != prefix.Masked() || !prefix.Addr().Is4() || prefix.Bits() < 16 || prefix.Bits() > 28 ||
		(spec.ExternalProviderNetworkID != "" && !catalog.ValidUUID(spec.ExternalProviderNetworkID)) {
		return catalog.VPC{}, catalog.ErrInvalidSpecification
	}
	for _, reserved := range []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"} {
		rp := netip.MustParsePrefix(reserved)
		if prefix.Overlaps(rp) {
			return catalog.VPC{}, fmt.Errorf("%w: VPC CIDR %s overlaps reserved IPv4 range %s", catalog.ErrInvalidSpecification, prefix.String(), reserved)
		}
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VPC{}, err
	}
	defer tx.Rollback(context.Background())

	var zoneOK, projOK bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.zones WHERE id = $1 AND state = 'enabled')`, spec.ZoneID).Scan(&zoneOK); err != nil {
		return catalog.VPC{}, err
	}
	var projState, acctState string
	err = tx.QueryRow(ctx, `SELECT p.state, a.state FROM latticeve.projects p JOIN latticeve.accounts a ON a.id = p.account_id
		WHERE p.id = $1 FOR UPDATE OF p`, spec.ProjectID).Scan(&projState, &acctState)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPC{}, err
	}
	projOK = err == nil && projState == "enabled" && acctState == "enabled"
	if !zoneOK || !projOK {
		return catalog.VPC{}, catalog.ErrNotFound
	}
	var overlapsProvider bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.provider_networks
		WHERE zone_id = $1 AND state = 'enabled' AND ipv4_cidr IS NOT NULL AND ipv4_cidr && $2::cidr
	)`, spec.ZoneID, prefix.String()).Scan(&overlapsProvider); err != nil {
		return catalog.VPC{}, err
	}
	if overlapsProvider {
		return catalog.VPC{}, fmt.Errorf("%w: VPC CIDR overlaps a provider network in this zone", catalog.ErrConflict)
	}

	var snatIPText any
	if spec.ExternalProviderNetworkID != "" {
		snatAddr, err := allocateVPCSNATIP(ctx, tx, spec.ProjectID, spec.ZoneID, spec.ExternalProviderNetworkID)
		if err != nil {
			return catalog.VPC{}, err
		}
		snatIPText = snatAddr.String()
	}

	id, err := newUUID()
	if err != nil {
		return catalog.VPC{}, err
	}
	item, err := scanVPC(tx.QueryRow(ctx, `INSERT INTO latticeve.vpcs
		(id, project_id, zone_id, name, cidr, external_provider_network_id, snat_ip)
		VALUES ($1, $2, $3, $4, $5::inet, $6::uuid, $7::inet)
		RETURNING `+vpcColumns,
		id, spec.ProjectID, spec.ZoneID, spec.Name, prefix.String(), nullableText(spec.ExternalProviderNetworkID), snatIPText))
	if err != nil {
		return catalog.VPC{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VPC{}, err
	}
	return item, nil
}

func allocateVPCSNATIP(ctx context.Context, tx pgx.Tx, projectID, zoneID, providerID string) (netip.Addr, error) {
	var state string
	var gwText, startText, endText pgtype.Text
	err := tx.QueryRow(ctx, `SELECT state, host(ipv4_gateway), host(ipv4_allocation_start), host(ipv4_allocation_end)
		FROM latticeve.provider_networks WHERE id = $1 AND zone_id = $2 FOR UPDATE`, providerID, zoneID).
		Scan(&state, &gwText, &startText, &endText)
	if errors.Is(err, pgx.ErrNoRows) {
		return netip.Addr{}, fmt.Errorf("%w: external provider network not found in zone", catalog.ErrNotFound)
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if state != "enabled" {
		return netip.Addr{}, fmt.Errorf("%w: external provider network is in state %q and must be enabled", catalog.ErrOfferingUnavailable, state)
	}
	if !gwText.Valid || !startText.Valid || !endText.Valid {
		return netip.Addr{}, fmt.Errorf("%w: external provider network must configure ipv4_gateway, ipv4_allocation_start, and ipv4_allocation_end", catalog.ErrOfferingUnavailable)
	}
	startAddr, err := netip.ParseAddr(startText.String)
	if err != nil || !startAddr.Is4() {
		return netip.Addr{}, fmt.Errorf("%w: external provider network has an invalid IPv4 allocation start", catalog.ErrOfferingUnavailable)
	}
	endAddr, err := netip.ParseAddr(endText.String)
	if err != nil || !endAddr.Is4() || startAddr.Compare(endAddr) > 0 {
		return netip.Addr{}, fmt.Errorf("%w: external provider network has an invalid IPv4 allocation range", catalog.ErrOfferingUnavailable)
	}
	if err := checkProjectPublicIPv4QuotaInTx(ctx, tx, projectID); err != nil {
		return netip.Addr{}, err
	}
	used := make(map[netip.Addr]struct{})
	if err := collectProviderNetworkUsedIPv4(ctx, tx, providerID, used); err != nil {
		return netip.Addr{}, err
	}
	for cur := startAddr; cur.IsValid() && cur.Compare(endAddr) <= 0; cur = cur.Next() {
		if _, busy := used[cur]; !busy {
			return cur, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: external provider network has no free IPv4 addresses left in %s-%s", catalog.ErrConflict, startAddr.String(), endAddr.String())
}

func (c *Catalog) UpdateVPC(ctx context.Context, projectID, vpcID, name string) (catalog.VPC, error) {
	name = strings.TrimSpace(name)
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vpcID) || !utf8.ValidString(name) || len([]rune(name)) < 1 || len([]rune(name)) > 128 || strings.ContainsRune(name, '\x00') {
		return catalog.VPC{}, catalog.ErrInvalidSpecification
	}
	item, err := scanVPC(c.pool.QueryRow(ctx, `UPDATE latticeve.vpcs
		SET name = $3, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+vpcColumns, vpcID, projectID, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPC{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VPC{}, mapConflict(err)
	}
	return item, nil
}

func (c *Catalog) DeleteVPC(ctx context.Context, projectID, vpcID string) (catalog.VPC, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vpcID) {
		return catalog.VPC{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VPC{}, err
	}
	defer tx.Rollback(context.Background())

	var lockedID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.vpcs WHERE id = $1 AND project_id = $2 AND state <> 'deleting' FOR UPDATE`, vpcID, projectID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPC{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VPC{}, err
	}

	var inUse bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.networks WHERE vpc_id = $1 AND state <> 'deleting'
		UNION ALL
		SELECT 1 FROM latticeve.vpc_peerings WHERE (vpc_a_id = $1 OR vpc_b_id = $1) AND state <> 'deleting'
		UNION ALL
		SELECT 1 FROM latticeve.load_balancers WHERE vpc_id = $1 AND state <> 'deleting'
		UNION ALL
		SELECT 1 FROM latticeve.vpn_tunnels WHERE vpc_id = $1 AND state <> 'deleting'
		UNION ALL
		SELECT 1 FROM latticeve.bgp_peers WHERE vpc_id = $1 AND state <> 'deleting'
	)`, vpcID).Scan(&inUse); err != nil {
		return catalog.VPC{}, err
	}
	if inUse {
		return catalog.VPC{}, catalog.ErrConflict
	}

	item, err := scanVPC(tx.QueryRow(ctx, `UPDATE latticeve.vpcs
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+vpcColumns, vpcID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPC{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VPC{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VPC{}, err
	}
	return item, nil
}

func (c *Catalog) AddVPCRoute(ctx context.Context, spec catalog.VPCRouteSpec) (catalog.VPCRoute, error) {
	dest, err := netip.ParsePrefix(strings.TrimSpace(spec.DestinationCIDR))
	nh, nhErr := netip.ParseAddr(strings.TrimSpace(spec.NextHop))
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VPCID) ||
		err != nil || dest != dest.Masked() || !dest.Addr().Is4() || nhErr != nil || !nh.Is4() {
		return catalog.VPCRoute{}, catalog.ErrInvalidSpecification
	}
	nh = nh.Unmap()
	if nh.IsUnspecified() || nh.IsLoopback() || nh.IsMulticast() || nh.IsLinkLocalUnicast() || nh.IsLinkLocalMulticast() ||
		nh == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return catalog.VPCRoute{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VPCRoute{}, err
	}
	defer tx.Rollback(context.Background())

	var vpcZoneID, vpcState, vpcCIDR, extGW string
	if err := tx.QueryRow(ctx, `SELECT v.zone_id::text, v.state, v.cidr::text, coalesce(host(epn.ipv4_gateway), '')
		FROM latticeve.vpcs v
		LEFT JOIN latticeve.provider_networks epn ON epn.id = v.external_provider_network_id
		WHERE v.id = $1 AND v.project_id = $2
		FOR UPDATE OF v`, spec.VPCID, spec.ProjectID).Scan(&vpcZoneID, &vpcState, &vpcCIDR, &extGW); errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPCRoute{}, catalog.ErrNotFound
	} else if err != nil {
		return catalog.VPCRoute{}, err
	}
	if vpcState == "deleting" {
		return catalog.VPCRoute{}, fmt.Errorf("%w: cannot add routes to a VPC that is deleting", catalog.ErrConflict)
	}
	vpcPrefix, err := netip.ParsePrefix(vpcCIDR)
	isExtGW := extGW != "" && nh.String() == extGW
	if err != nil || (!usableLoadBalancerVIP(nh, vpcPrefix) && !isExtGW) {
		return catalog.VPCRoute{}, fmt.Errorf("%w: next_hop %s must be a usable address inside VPC CIDR %s or its external gateway", catalog.ErrInvalidSpecification, nh.String(), vpcCIDR)
	}
	if !isExtGW {
		var inProvider bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.provider_networks
			WHERE zone_id = $1 AND state = 'enabled' AND ipv4_cidr IS NOT NULL AND $2::inet << ipv4_cidr
		)`, vpcZoneID, nh.String()).Scan(&inProvider); err != nil {
			return catalog.VPCRoute{}, err
		}
		if inProvider {
			return catalog.VPCRoute{}, fmt.Errorf("%w: next_hop %s falls inside a provider network CIDR", catalog.ErrInvalidSpecification, nh.String())
		}
	}

	id, err := newUUID()
	if err != nil {
		return catalog.VPCRoute{}, err
	}
	var item catalog.VPCRoute
	err = tx.QueryRow(ctx, `INSERT INTO latticeve.vpc_routes (id, vpc_id, project_id, destination_cidr, next_hop)
		VALUES ($1, $2, $3, $4::inet, $5::inet)
		RETURNING id::text, vpc_id::text, project_id::text, destination_cidr::text, host(next_hop), created_at`,
		id, spec.VPCID, spec.ProjectID, dest.String(), nh.String()).
		Scan(&item.ID, &item.VPCID, &item.ProjectID, &item.DestinationCIDR, &item.NextHop, &item.CreatedAt)
	if err != nil {
		return catalog.VPCRoute{}, mapConflict(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.vpcs SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, spec.VPCID); err != nil {
		return catalog.VPCRoute{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.vpc_peerings SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE (vpc_a_id = $1 OR vpc_b_id = $1) AND state <> 'deleting'`, spec.VPCID); err != nil {
		return catalog.VPCRoute{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VPCRoute{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteVPCRoute(ctx context.Context, projectID, vpcID, routeID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vpcID) || !catalog.ValidUUID(routeID) {
		return catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	tag, err := tx.Exec(ctx, `DELETE FROM latticeve.vpc_routes WHERE id = $1 AND vpc_id = $2 AND project_id = $3`, routeID, vpcID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.vpcs SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, vpcID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.vpc_peerings SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE (vpc_a_id = $1 OR vpc_b_id = $1) AND state <> 'deleting'`, vpcID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const peeringColumns = `id::text, project_id::text, zone_id::text, name, vpc_a_id::text, vpc_b_id::text,
	transit_cidr::text, state, desired_generation, observed_generation, created_at, updated_at`

func scanVPCPeering(row interface{ Scan(...any) error }) (catalog.VPCPeering, error) {
	var item catalog.VPCPeering
	err := row.Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.Name, &item.VPCAID, &item.VPCBID,
		&item.TransitCIDR, &item.State, &item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt)
	return item, err
}

func (c *Catalog) ListVPCPeerings(ctx context.Context, projectID string) ([]catalog.VPCPeering, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+peeringColumns+` FROM latticeve.vpc_peerings
		WHERE project_id = $1 AND ($2::bool OR state <> 'deleting') ORDER BY name, id`, projectID, catalog.IncludeDeleting(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.VPCPeering, 0)
	for rows.Next() {
		item, err := scanVPCPeering(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) CreateVPCPeering(ctx context.Context, spec catalog.VPCPeeringSpec) (catalog.VPCPeering, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if strings.EqualFold(spec.VPCAID, spec.VPCBID) {
		return catalog.VPCPeering{}, fmt.Errorf("%w: a VPC cannot be peered with itself", catalog.ErrInvalidSpecification)
	}
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.ZoneID) ||
		!catalog.ValidUUID(spec.VPCAID) || !catalog.ValidUUID(spec.VPCBID) || spec.Name == "" {
		return catalog.VPCPeering{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VPCPeering{}, err
	}
	defer tx.Rollback(context.Background())

	var cidrA, cidrB, stateA, stateB string
	if err := tx.QueryRow(ctx, `SELECT cidr::text, state FROM latticeve.vpcs WHERE id = $1 AND project_id = $2 AND zone_id = $3 FOR SHARE`, spec.VPCAID, spec.ProjectID, spec.ZoneID).Scan(&cidrA, &stateA); errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPCPeering{}, catalog.ErrNotFound
	} else if err != nil {
		return catalog.VPCPeering{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT cidr::text, state FROM latticeve.vpcs WHERE id = $1 AND project_id = $2 AND zone_id = $3 FOR SHARE`, spec.VPCBID, spec.ProjectID, spec.ZoneID).Scan(&cidrB, &stateB); errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPCPeering{}, catalog.ErrNotFound
	} else if err != nil {
		return catalog.VPCPeering{}, err
	}
	if stateA == "deleting" || stateB == "deleting" {
		return catalog.VPCPeering{}, fmt.Errorf("%w: cannot peer a VPC that is currently deleting", catalog.ErrConflict)
	}
	pA, _ := netip.ParsePrefix(cidrA)
	pB, _ := netip.ParsePrefix(cidrB)
	if pA.Overlaps(pB) {
		return catalog.VPCPeering{}, fmt.Errorf("%w: VPC CIDRs %s and %s overlap and cannot be peered", catalog.ErrConflict, cidrA, cidrB)
	}

	used := make(map[string]struct{})
	rows, err := tx.Query(ctx, `SELECT transit_cidr::text FROM latticeve.vpc_peerings WHERE zone_id = $1 AND state <> 'deleting'`, spec.ZoneID)
	if err != nil {
		return catalog.VPCPeering{}, err
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return catalog.VPCPeering{}, err
		}
		used[s] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return catalog.VPCPeering{}, err
	}
	rows.Close()

	var transit string
	for third := 1; third <= 254 && transit == ""; third++ {
		for fourth := 0; fourth < 256; fourth += 4 {
			cand := fmt.Sprintf("169.254.%d.%d/30", third, fourth)
			if _, ok := used[cand]; !ok {
				transit = cand
				break
			}
		}
	}
	if transit == "" {
		return catalog.VPCPeering{}, catalog.ErrConflict
	}

	id, err := newUUID()
	if err != nil {
		return catalog.VPCPeering{}, err
	}
	item, err := scanVPCPeering(tx.QueryRow(ctx, `INSERT INTO latticeve.vpc_peerings
		(id, project_id, zone_id, name, vpc_a_id, vpc_b_id, transit_cidr)
		VALUES ($1, $2, $3, $4, $5, $6, $7::inet)
		RETURNING `+peeringColumns,
		id, spec.ProjectID, spec.ZoneID, spec.Name, spec.VPCAID, spec.VPCBID, transit))
	if err != nil {
		return catalog.VPCPeering{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VPCPeering{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteVPCPeering(ctx context.Context, projectID, peeringID string) (catalog.VPCPeering, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(peeringID) {
		return catalog.VPCPeering{}, catalog.ErrInvalidSpecification
	}
	item, err := scanVPCPeering(c.pool.QueryRow(ctx, `UPDATE latticeve.vpc_peerings
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+peeringColumns, peeringID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPCPeering{}, catalog.ErrNotFound
	}
	return item, err
}

const lbColumns = `id::text, project_id::text, zone_id::text, coalesce(vpc_id::text, ''), coalesce(network_id::text, ''),
	coalesce(k3s_cluster_id::text, ''), k3s_service_namespace, k3s_service_name, k3s_port_name,
	name, host(vip), protocol, vip_port, backends, state, ovn_error, desired_generation, observed_generation, created_at, updated_at`

func scanLoadBalancer(row interface{ Scan(...any) error }) (catalog.LoadBalancer, error) {
	var item catalog.LoadBalancer
	var backendsRaw []byte
	err := row.Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.VPCID, &item.NetworkID,
		&item.K3sClusterID, &item.K3sServiceNamespace, &item.K3sServiceName, &item.K3sPortName,
		&item.Name, &item.VIP, &item.Protocol, &item.VIPPort, &backendsRaw, &item.State, &item.OVNError,
		&item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return item, err
	}
	if len(backendsRaw) > 0 {
		_ = json.Unmarshal(backendsRaw, &item.Backends)
	}
	if item.Backends == nil {
		item.Backends = []catalog.LoadBalancerBackend{}
	}
	return item, nil
}

func validateLBBackends(backends []catalog.LoadBalancerBackend) ([]byte, error) {
	clean := make([]catalog.LoadBalancerBackend, 0, len(backends))
	for idx, b := range backends {
		ip, err := netip.ParseAddr(strings.TrimSpace(b.IP))
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("%w: backends[%d].ip %q must be a valid IPv4 address", catalog.ErrInvalidSpecification, idx, b.IP)
		}
		if b.Port < 1 || b.Port > 65535 {
			return nil, fmt.Errorf("%w: backends[%d].port must be between 1 and 65535", catalog.ErrInvalidSpecification, idx)
		}
		clean = append(clean, catalog.LoadBalancerBackend{IP: ip.String(), Port: b.Port})
	}
	return json.Marshal(clean)
}

func (c *Catalog) ListLoadBalancers(ctx context.Context, projectID string) ([]catalog.LoadBalancer, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+lbColumns+` FROM latticeve.load_balancers
		WHERE project_id = $1 AND ($2::bool OR state <> 'deleting') ORDER BY name, id`, projectID, catalog.IncludeDeleting(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.LoadBalancer, 0)
	for rows.Next() {
		item, err := scanLoadBalancer(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func usableLoadBalancerVIP(vip netip.Addr, prefix netip.Prefix) bool {
	if !vip.IsValid() || !vip.Is4() || !prefix.IsValid() || !prefix.Addr().Is4() || !prefix.Contains(vip) {
		return false
	}
	if vip.IsUnspecified() || vip.IsLoopback() || vip.IsMulticast() || vip.IsLinkLocalUnicast() || vip.IsLinkLocalMulticast() ||
		vip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if prefix.Bits() < 31 {
		first := prefix.Masked().Addr()
		lastBytes := first.As4()
		hostBits := 32 - prefix.Bits()
		for i := 0; i < hostBits; i++ {
			lastBytes[3-i/8] |= 1 << (i % 8)
		}
		if vip == first || vip == netip.AddrFrom4(lastBytes) {
			return false
		}
	}
	return true
}

func (c *Catalog) CreateLoadBalancer(ctx context.Context, spec catalog.LoadBalancerSpec) (catalog.LoadBalancer, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	vip, err := netip.ParseAddr(strings.TrimSpace(spec.VIP))
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VPCID) || spec.Name == "" {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: project_id, vpc_id, and name are required", catalog.ErrInvalidSpecification)
	}
	if err != nil || !vip.Is4() {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: vip %q must be a valid IPv4 address", catalog.ErrInvalidSpecification, spec.VIP)
	}
	if spec.Protocol != "tcp" && spec.Protocol != "udp" {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: protocol must be tcp or udp", catalog.ErrInvalidSpecification)
	}
	if spec.VIPPort < 1 || spec.VIPPort > 65535 {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: vip_port must be between 1 and 65535", catalog.ErrInvalidSpecification)
	}
	backendsJSON, err := validateLBBackends(spec.Backends)
	if err != nil {
		return catalog.LoadBalancer{}, err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.LoadBalancer{}, err
	}
	defer tx.Rollback(context.Background())

	var zoneID, vpcState, vpcCIDR string
	if err := tx.QueryRow(ctx, `SELECT zone_id::text, state, cidr::text FROM latticeve.vpcs WHERE id = $1 AND project_id = $2 FOR UPDATE`, spec.VPCID, spec.ProjectID).
		Scan(&zoneID, &vpcState, &vpcCIDR); errors.Is(err, pgx.ErrNoRows) {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: VPC not found in project", catalog.ErrNotFound)
	} else if err != nil {
		return catalog.LoadBalancer{}, err
	}
	if vpcState == "deleting" {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: cannot create a load balancer in a deleting VPC", catalog.ErrConflict)
	}
	prefix, err := netip.ParsePrefix(vpcCIDR)
	if err != nil || !usableLoadBalancerVIP(vip, prefix) {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: vip %s must be a usable host address inside VPC CIDR %s", catalog.ErrInvalidSpecification, vip.String(), vpcCIDR)
	}
	subRows, err := tx.Query(ctx, `SELECT n.ipv4_cidr::text, coalesce(host(n.ipv4_gateway), ''), n.dhcp4_enabled
		FROM latticeve.networks n
		WHERE n.vpc_id = $1 AND n.state <> 'deleting' AND n.ipv4_cidr IS NOT NULL
		ORDER BY n.id
		FOR UPDATE OF n`, spec.VPCID)
	if err != nil {
		return catalog.LoadBalancer{}, err
	}
	for subRows.Next() {
		var subCIDR, subGW string
		var subDHCP4 bool
		if err := subRows.Scan(&subCIDR, &subGW, &subDHCP4); err != nil {
			subRows.Close()
			return catalog.LoadBalancer{}, err
		}
		if subGW != "" && vip.String() == subGW {
			subRows.Close()
			return catalog.LoadBalancer{}, fmt.Errorf("%w: vip %s conflicts with subnet gateway %s", catalog.ErrInvalidSpecification, vip.String(), subGW)
		}
		if subPrefix, pErr := netip.ParsePrefix(subCIDR); pErr == nil && subPrefix.Contains(vip) {
			if !usableLoadBalancerVIP(vip, subPrefix) {
				subRows.Close()
				return catalog.LoadBalancer{}, fmt.Errorf("%w: vip %s is a reserved network or broadcast address in subnet %s", catalog.ErrInvalidSpecification, vip.String(), subCIDR)
			}
			if dhcpIP, ok := ovn.DHCPv4ReservedServerIP(subPrefix, subGW, subDHCP4); ok && vip == dhcpIP {
				subRows.Close()
				return catalog.LoadBalancer{}, fmt.Errorf("%w: vip %s is reserved for the DHCP server in subnet %s", catalog.ErrInvalidSpecification, vip.String(), subCIDR)
			}
		}
	}
	if err := subRows.Err(); err != nil {
		subRows.Close()
		return catalog.LoadBalancer{}, err
	}
	subRows.Close()
	var addrAllocated bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.ip_allocations a
		JOIN latticeve.networks n ON n.id = a.network_id
		WHERE n.vpc_id = $1 AND a.address = $2::inet
	)`, spec.VPCID, vip.String()).Scan(&addrAllocated); err != nil {
		return catalog.LoadBalancer{}, err
	}
	if addrAllocated {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: vip %s is already allocated to a port in this VPC", catalog.ErrConflict, vip.String())
	}
	var conflict bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.load_balancers
		WHERE vpc_id = $1 AND vip = $2::inet AND protocol = $3 AND vip_port = $4 AND state <> 'deleting')`,
		spec.VPCID, vip.String(), spec.Protocol, spec.VIPPort).Scan(&conflict); err != nil {
		return catalog.LoadBalancer{}, err
	}
	if conflict {
		return catalog.LoadBalancer{}, fmt.Errorf("%w: a load balancer already exists for %s:%d (%s) in this VPC", catalog.ErrConflict, vip.String(), spec.VIPPort, spec.Protocol)
	}

	id, err := newUUID()
	if err != nil {
		return catalog.LoadBalancer{}, err
	}
	item, err := scanLoadBalancer(tx.QueryRow(ctx, `INSERT INTO latticeve.load_balancers
		(id, project_id, zone_id, vpc_id, name, vip, protocol, vip_port, backends)
		VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9::jsonb)
		RETURNING `+lbColumns,
		id, spec.ProjectID, zoneID, spec.VPCID, spec.Name, vip.String(), spec.Protocol, spec.VIPPort, backendsJSON))
	if err != nil {
		return catalog.LoadBalancer{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.LoadBalancer{}, err
	}
	return item, nil
}

func (c *Catalog) UpdateLoadBalancerBackends(ctx context.Context, projectID, lbID string, backends []catalog.LoadBalancerBackend) (catalog.LoadBalancer, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(lbID) {
		return catalog.LoadBalancer{}, catalog.ErrInvalidSpecification
	}
	backendsJSON, err := validateLBBackends(backends)
	if err != nil {
		return catalog.LoadBalancer{}, err
	}
	item, err := scanLoadBalancer(c.pool.QueryRow(ctx, `UPDATE latticeve.load_balancers
		SET backends = $3::jsonb, desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+lbColumns, lbID, projectID, backendsJSON))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.LoadBalancer{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) DeleteLoadBalancer(ctx context.Context, projectID, lbID string) (catalog.LoadBalancer, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(lbID) {
		return catalog.LoadBalancer{}, catalog.ErrInvalidSpecification
	}
	item, err := scanLoadBalancer(c.pool.QueryRow(ctx, `UPDATE latticeve.load_balancers
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+lbColumns, lbID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.LoadBalancer{}, catalog.ErrNotFound
	}
	return item, err
}
