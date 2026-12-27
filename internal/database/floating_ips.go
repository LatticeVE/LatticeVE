package database

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/latticeve/latticeve/internal/catalog"
)

const floatingIPColumns = `id::text, project_id::text, zone_id::text, provider_network_id::text,
	coalesce(network_id::text, ''), host(address), coalesce(port_id::text, ''), coalesce(host(fixed_ip), ''),
	state, desired_generation, observed_generation, created_at, updated_at`

func scanFloatingIP(row interface{ Scan(...any) error }) (catalog.FloatingIP, error) {
	var item catalog.FloatingIP
	err := row.Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.ProviderNetworkID,
		&item.NetworkID, &item.Address, &item.PortID, &item.FixedIP,
		&item.State, &item.DesiredGeneration, &item.ObservedGeneration, &item.CreatedAt, &item.UpdatedAt)
	return item, err
}

func (c *Catalog) ListFloatingIPs(ctx context.Context, projectID string) ([]catalog.FloatingIP, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+floatingIPColumns+` FROM latticeve.floating_ips
		WHERE project_id = $1 AND state <> 'deleting' ORDER BY created_at, id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]catalog.FloatingIP, 0)
	for rows.Next() {
		item, err := scanFloatingIP(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (c *Catalog) CreateFloatingIP(ctx context.Context, spec catalog.FloatingIPCreateSpec) (catalog.FloatingIP, error) {
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.ZoneID) || !catalog.ValidUUID(spec.ProviderNetworkID) ||
		(spec.PortID != "" && !catalog.ValidUUID(spec.PortID)) {
		return catalog.FloatingIP{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	defer tx.Rollback(context.Background())

	var projExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.projects p JOIN latticeve.accounts a ON a.id = p.account_id
		WHERE p.id = $1 AND p.state = 'enabled' AND a.state = 'enabled')`, spec.ProjectID).Scan(&projExists); err != nil {
		return catalog.FloatingIP{}, err
	}
	if !projExists {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}

	var pnState string
	var startText, endText pgtype.Text
	err = tx.QueryRow(ctx, `SELECT state, host(ipv4_allocation_start), host(ipv4_allocation_end)
		FROM latticeve.provider_networks WHERE id = $1 AND zone_id = $2 FOR UPDATE`,
		spec.ProviderNetworkID, spec.ZoneID).Scan(&pnState, &startText, &endText)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	if pnState != "enabled" || !startText.Valid || !endText.Valid {
		return catalog.FloatingIP{}, catalog.ErrOfferingUnavailable
	}
	startAddr, err := netip.ParseAddr(startText.String)
	if err != nil || !startAddr.Is4() {
		return catalog.FloatingIP{}, catalog.ErrOfferingUnavailable
	}
	endAddr, err := netip.ParseAddr(endText.String)
	if err != nil || !endAddr.Is4() || startAddr.Compare(endAddr) > 0 {
		return catalog.FloatingIP{}, catalog.ErrOfferingUnavailable
	}

	var quota int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(hard_limit, 0) FROM latticeve.project_quotas
		WHERE project_id = $1 AND resource = 'public_ipv4'`, spec.ProjectID).Scan(&quota); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, err
	}
	var usedPublic int64
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM latticeve.ip_allocations WHERE project_id = $1 AND allocation_type = 'public') +
		(SELECT count(*) FROM latticeve.floating_ips WHERE project_id = $1 AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.networks WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.vpcs WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting')`,
		spec.ProjectID).Scan(&usedPublic); err != nil {
		return catalog.FloatingIP{}, err
	}
	if quota > 0 && usedPublic >= quota {
		return catalog.FloatingIP{}, catalog.ErrQuotaExceeded
	}

	used := make(map[netip.Addr]struct{})
	for _, q := range []string{
		`SELECT host(a.address) FROM latticeve.ip_allocations a JOIN latticeve.network_provider_bindings b ON b.network_id = a.network_id WHERE b.provider_network_id = $1 AND a.allocation_type = 'public'`,
		`SELECT host(address) FROM latticeve.floating_ips WHERE provider_network_id = $1`,
		`SELECT host(snat_ip) FROM latticeve.networks WHERE external_provider_network_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting'`,
		`SELECT host(snat_ip) FROM latticeve.vpcs WHERE external_provider_network_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting'`,
	} {
		rows, err := tx.Query(ctx, q, spec.ProviderNetworkID)
		if err != nil {
			return catalog.FloatingIP{}, err
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				return catalog.FloatingIP{}, err
			}
			if addr, err := netip.ParseAddr(s); err == nil {
				used[addr.Unmap()] = struct{}{}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return catalog.FloatingIP{}, err
		}
		rows.Close()
	}

	var chosen netip.Addr
	if reqAddr := strings.TrimSpace(spec.Address); reqAddr != "" {
		parsed, err := netip.ParseAddr(reqAddr)
		if err != nil || !parsed.Is4() || parsed.Compare(startAddr) < 0 || parsed.Compare(endAddr) > 0 {
			return catalog.FloatingIP{}, catalog.ErrInvalidSpecification
		}
		if _, busy := used[parsed]; busy {
			return catalog.FloatingIP{}, catalog.ErrConflict
		}
		chosen = parsed
	} else {
		for cur := startAddr; cur.IsValid() && cur.Compare(endAddr) <= 0; cur = cur.Next() {
			if _, busy := used[cur]; !busy {
				chosen = cur
				break
			}
		}
		if !chosen.IsValid() {
			return catalog.FloatingIP{}, catalog.ErrConflict
		}
	}

	var netIDArg, portIDArg, fixedIPArg any
	if spec.PortID != "" {
		netID, fixedIP, err := resolveRoutedPortTarget(ctx, tx, spec.ProjectID, spec.ZoneID, spec.ProviderNetworkID, spec.PortID)
		if err != nil {
			return catalog.FloatingIP{}, err
		}
		netIDArg, portIDArg, fixedIPArg = netID, spec.PortID, fixedIP
	}

	id, err := newUUID()
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	item, err := scanFloatingIP(tx.QueryRow(ctx, `INSERT INTO latticeve.floating_ips
		(id, project_id, zone_id, provider_network_id, network_id, address, port_id, fixed_ip)
		VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8::inet)
		RETURNING `+floatingIPColumns,
		id, spec.ProjectID, spec.ZoneID, spec.ProviderNetworkID, netIDArg, chosen.String(), portIDArg, fixedIPArg))
	if err != nil {
		return catalog.FloatingIP{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.FloatingIP{}, err
	}
	return item, nil
}

func resolveRoutedPortTarget(ctx context.Context, tx pgx.Tx, projectID, zoneID, providerNetworkID, portID string) (string, string, error) {
	var netID, netZoneID, topology, portState string
	var extProv pgtype.Text
	err := tx.QueryRow(ctx, `SELECT n.id::text, n.zone_id::text, o.topology,
			coalesce(n.external_provider_network_id::text, v.external_provider_network_id::text, ''), p.state
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id AND n.project_id = p.project_id
		JOIN latticeve.network_offerings o ON o.id = n.offering_id
		LEFT JOIN latticeve.vpcs v ON v.id = n.vpc_id
		WHERE p.id = $1 AND p.project_id = $2 FOR SHARE OF p`, portID, projectID).
		Scan(&netID, &netZoneID, &topology, &extProv, &portState)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", catalog.ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if portState == "deleting" {
		return "", "", catalog.ErrConflict
	}
	if topology != "routed" || netZoneID != zoneID || !extProv.Valid || !strings.EqualFold(extProv.String, providerNetworkID) {
		return "", "", catalog.ErrOfferingUnavailable
	}
	var fixedIP string
	err = tx.QueryRow(ctx, `SELECT host(address) FROM latticeve.ip_allocations
		WHERE port_id = $1 AND allocation_type = 'private' AND family(address) = 4
		ORDER BY created_at, address LIMIT 1`, portID).Scan(&fixedIP)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", catalog.ErrConflict
	}
	if err != nil {
		return "", "", err
	}
	return netID, fixedIP, nil
}

func (c *Catalog) AssociateFloatingIP(ctx context.Context, projectID, fipID, portID string) (catalog.FloatingIP, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(fipID) || !catalog.ValidUUID(portID) {
		return catalog.FloatingIP{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	defer tx.Rollback(context.Background())

	var zoneID, providerNetworkID, state string
	if err := tx.QueryRow(ctx, `SELECT zone_id::text, provider_network_id::text, state
		FROM latticeve.floating_ips WHERE id = $1 AND project_id = $2 FOR UPDATE`, fipID, projectID).
		Scan(&zoneID, &providerNetworkID, &state); errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	} else if err != nil {
		return catalog.FloatingIP{}, err
	}
	if state == "deleting" {
		return catalog.FloatingIP{}, catalog.ErrConflict
	}
	netID, fixedIP, err := resolveRoutedPortTarget(ctx, tx, projectID, zoneID, providerNetworkID, portID)
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	item, err := scanFloatingIP(tx.QueryRow(ctx, `UPDATE latticeve.floating_ips
		SET network_id = $3, port_id = $4, fixed_ip = $5::inet, state = 'pending',
			desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2
		RETURNING `+floatingIPColumns, fipID, projectID, netID, portID, fixedIP))
	if err != nil {
		return catalog.FloatingIP{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.FloatingIP{}, err
	}
	return item, nil
}

func (c *Catalog) DisassociateFloatingIP(ctx context.Context, projectID, fipID string) (catalog.FloatingIP, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(fipID) {
		return catalog.FloatingIP{}, catalog.ErrInvalidSpecification
	}
	item, err := scanFloatingIP(c.pool.QueryRow(ctx, `UPDATE latticeve.floating_ips
		SET port_id = NULL, fixed_ip = NULL, state = 'pending',
			desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+floatingIPColumns, fipID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	return item, err
}

func (c *Catalog) DeleteFloatingIP(ctx context.Context, projectID, fipID string) (catalog.FloatingIP, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(fipID) {
		return catalog.FloatingIP{}, catalog.ErrInvalidSpecification
	}
	item, err := scanFloatingIP(c.pool.QueryRow(ctx, `UPDATE latticeve.floating_ips
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+floatingIPColumns, fipID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	return item, err
}
