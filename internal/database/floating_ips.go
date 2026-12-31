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
		WHERE project_id = $1 AND ($2::bool OR state <> 'deleting') ORDER BY created_at, id`, projectID, catalog.IncludeDeleting(ctx))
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

	var projState, acctState string
	err = tx.QueryRow(ctx, `SELECT p.state, a.state FROM latticeve.projects p JOIN latticeve.accounts a ON a.id = p.account_id
		WHERE p.id = $1 FOR UPDATE OF p`, spec.ProjectID).Scan(&projState, &acctState)
	if errors.Is(err, pgx.ErrNoRows) || projState != "enabled" || acctState != "enabled" {
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return catalog.FloatingIP{}, err
		}
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}

	var pnState string
	var startText, endText pgtype.Text
	err = tx.QueryRow(ctx, `SELECT state, host(ipv4_allocation_start), host(ipv4_allocation_end)
		FROM latticeve.provider_networks WHERE id = $1 AND zone_id = $2 FOR UPDATE`,
		spec.ProviderNetworkID, spec.ZoneID).Scan(&pnState, &startText, &endText)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, fmt.Errorf("%w: provider network not found in zone", catalog.ErrNotFound)
	}
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	if pnState != "enabled" {
		return catalog.FloatingIP{}, fmt.Errorf("%w: provider network is in state %q and must be enabled", catalog.ErrOfferingUnavailable, pnState)
	}
	if !startText.Valid || !endText.Valid {
		return catalog.FloatingIP{}, fmt.Errorf("%w: provider network does not have an IPv4 allocation range configured", catalog.ErrOfferingUnavailable)
	}
	startAddr, err := netip.ParseAddr(startText.String)
	if err != nil || !startAddr.Is4() {
		return catalog.FloatingIP{}, fmt.Errorf("%w: provider network has an invalid IPv4 allocation start", catalog.ErrOfferingUnavailable)
	}
	endAddr, err := netip.ParseAddr(endText.String)
	if err != nil || !endAddr.Is4() || startAddr.Compare(endAddr) > 0 {
		return catalog.FloatingIP{}, fmt.Errorf("%w: provider network has an invalid IPv4 allocation range", catalog.ErrOfferingUnavailable)
	}

	if err := checkProjectPublicIPv4QuotaInTx(ctx, tx, spec.ProjectID); err != nil {
		return catalog.FloatingIP{}, err
	}

	used := make(map[netip.Addr]struct{})
	if err := collectProviderNetworkUsedIPv4(ctx, tx, spec.ProviderNetworkID, used); err != nil {
		return catalog.FloatingIP{}, err
	}

	var chosen netip.Addr
	if reqAddr := strings.TrimSpace(spec.Address); reqAddr != "" {
		parsed, err := netip.ParseAddr(reqAddr)
		if err != nil || !parsed.Is4() {
			return catalog.FloatingIP{}, fmt.Errorf("%w: address %q must be a valid IPv4 address", catalog.ErrInvalidSpecification, reqAddr)
		}
		if parsed.Compare(startAddr) < 0 || parsed.Compare(endAddr) > 0 {
			return catalog.FloatingIP{}, fmt.Errorf("%w: address %s is outside provider network allocation range %s-%s", catalog.ErrInvalidSpecification, parsed.String(), startAddr.String(), endAddr.String())
		}
		if _, busy := used[parsed]; busy {
			return catalog.FloatingIP{}, fmt.Errorf("%w: IPv4 address %s is already allocated", catalog.ErrConflict, parsed.String())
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
			return catalog.FloatingIP{}, fmt.Errorf("%w: no free IPv4 addresses remain in provider network range %s-%s", catalog.ErrConflict, startAddr.String(), endAddr.String())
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
	err := tx.QueryRow(ctx, `SELECT n.id::text, n.zone_id::text, n.topology,
			coalesce(n.external_provider_network_id::text, v.external_provider_network_id::text, ''), p.state
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id AND n.project_id = p.project_id
		LEFT JOIN latticeve.vpcs v ON v.id = n.vpc_id
		WHERE p.id = $1 AND p.project_id = $2 FOR SHARE OF p`, portID, projectID).
		Scan(&netID, &netZoneID, &topology, &extProv, &portState)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", fmt.Errorf("%w: target network port not found in project", catalog.ErrNotFound)
	}
	if err != nil {
		return "", "", err
	}
	if portState == "deleting" {
		return "", "", fmt.Errorf("%w: target network port is currently deleting", catalog.ErrConflict)
	}
	if topology != "routed" {
		return "", "", fmt.Errorf("%w: floating IPs can only associate with ports on routed networks (port network topology is %q)", catalog.ErrOfferingUnavailable, topology)
	}
	if netZoneID != zoneID {
		return "", "", fmt.Errorf("%w: target port belongs to a different zone than the floating IP", catalog.ErrOfferingUnavailable)
	}
	if !extProv.Valid || !strings.EqualFold(extProv.String, providerNetworkID) {
		return "", "", fmt.Errorf("%w: target port's VPC/network does not use the same external provider network as this floating IP", catalog.ErrOfferingUnavailable)
	}
	var fixedIP string
	err = tx.QueryRow(ctx, `SELECT host(address) FROM latticeve.ip_allocations
		WHERE port_id = $1 AND allocation_type = 'private' AND family(address) = 4
		ORDER BY created_at, address LIMIT 1`, portID).Scan(&fixedIP)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", fmt.Errorf("%w: target port has no private IPv4 address allocated", catalog.ErrConflict)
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
	if _, err := tx.Exec(ctx, `UPDATE latticeve.port_forwarding_rules
		SET state = 'pending', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE floating_ip_id = $1 AND state <> 'deleting'`, fipID); err != nil {
		return catalog.FloatingIP{}, err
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
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	defer tx.Rollback(context.Background())
	item, err := scanFloatingIP(tx.QueryRow(ctx, `UPDATE latticeve.floating_ips
		SET port_id = NULL, fixed_ip = NULL, state = 'pending',
			desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+floatingIPColumns, fipID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.port_forwarding_rules
		SET state = 'pending', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE floating_ip_id = $1 AND state <> 'deleting'`, fipID); err != nil {
		return catalog.FloatingIP{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.FloatingIP{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteFloatingIP(ctx context.Context, projectID, fipID string) (catalog.FloatingIP, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(fipID) {
		return catalog.FloatingIP{}, catalog.ErrInvalidSpecification
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	defer tx.Rollback(context.Background())
	item, err := scanFloatingIP(tx.QueryRow(ctx, `UPDATE latticeve.floating_ips
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING `+floatingIPColumns, fipID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.FloatingIP{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.port_forwarding_rules
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE floating_ip_id = $1 AND state <> 'deleting'`, fipID); err != nil {
		return catalog.FloatingIP{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.FloatingIP{}, err
	}
	return item, nil
}
