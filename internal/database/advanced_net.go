package database

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *Catalog) ListPortForwardingRules(ctx context.Context, projectID string) ([]catalog.PortForwardingRule, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id, project_id, floating_ip_id, name, protocol, public_port, host(target_ip), private_port, state, created_at
		FROM latticeve.port_forwarding_rules WHERE project_id = $1 AND ($2::bool OR state <> 'deleting') ORDER BY created_at DESC`, projectID, catalog.IncludeDeleting(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.PortForwardingRule, 0)
	for rows.Next() {
		var item catalog.PortForwardingRule
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.FloatingIPID, &item.Name, &item.Protocol,
			&item.PublicPort, &item.TargetIP, &item.PrivatePort, &item.State, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreatePortForwardingRule(ctx context.Context, spec catalog.PortForwardingRuleSpec) (catalog.PortForwardingRule, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.FloatingIPID) {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: floating_ip_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if name == "" || len(name) > 128 {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: name must be 1-128 characters", catalog.ErrInvalidSpecification)
	}
	if spec.Protocol != "tcp" && spec.Protocol != "udp" {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: protocol must be tcp or udp", catalog.ErrInvalidSpecification)
	}
	if spec.PublicPort < 1 || spec.PublicPort > 65535 {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: public_port must be between 1 and 65535", catalog.ErrInvalidSpecification)
	}
	if spec.PrivatePort < 1 || spec.PrivatePort > 65535 {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: private_port must be between 1 and 65535", catalog.ErrInvalidSpecification)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(spec.TargetIP))
	if err != nil || !addr.Is4() {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: target_ip %q must be a valid IPv4 address", catalog.ErrInvalidSpecification, spec.TargetIP)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: target_ip %s must be a unicast private IPv4 address", catalog.ErrInvalidSpecification, addr.String())
	}

	var fipNetID, fipVPCID string
	err = c.pool.QueryRow(ctx, `SELECT coalesce(f.network_id::text, ''), coalesce(n.vpc_id::text, '')
		FROM latticeve.floating_ips f
		LEFT JOIN latticeve.networks n ON n.id = f.network_id
		WHERE f.id = $1 AND f.project_id = $2 AND f.state <> 'deleting'`,
		spec.FloatingIPID, spec.ProjectID).Scan(&fipNetID, &fipVPCID)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.PortForwardingRule{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.PortForwardingRule{}, err
	}

	// Ensure target_ip falls inside an active network owned by the project
	// (scoped to the FIP's VPC or network when the FIP is associated).
	netRows, err := c.pool.Query(ctx, `SELECT ipv4_cidr::text, coalesce(host(ipv4_gateway), '')
		FROM latticeve.networks
		WHERE project_id = $1 AND state <> 'deleting' AND ipv4_cidr IS NOT NULL
			AND (
				($2 <> '' AND vpc_id = $2::uuid)
				OR ($2 = '' AND $3 <> '' AND id = $3::uuid)
				OR ($2 = '' AND $3 = '')
			)`,
		spec.ProjectID, fipVPCID, fipNetID)
	if err != nil {
		return catalog.PortForwardingRule{}, err
	}
	targetOwned := false
	for netRows.Next() {
		var cidrText, gwText string
		if err := netRows.Scan(&cidrText, &gwText); err != nil {
			netRows.Close()
			return catalog.PortForwardingRule{}, err
		}
		prefix, pErr := netip.ParsePrefix(cidrText)
		if pErr != nil || !usableLoadBalancerVIP(addr, prefix) {
			continue
		}
		if gwText != "" && addr.String() == gwText {
			continue
		}
		targetOwned = true
		break
	}
	if err := netRows.Err(); err != nil {
		netRows.Close()
		return catalog.PortForwardingRule{}, err
	}
	netRows.Close()
	if !targetOwned {
		return catalog.PortForwardingRule{}, fmt.Errorf("%w: target_ip %s does not belong to an active subnet in this project/VPC", catalog.ErrInvalidSpecification, addr.String())
	}

	id, err := newUUID()
	if err != nil {
		return catalog.PortForwardingRule{}, err
	}
	var item catalog.PortForwardingRule
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.port_forwarding_rules
		(id, project_id, floating_ip_id, name, protocol, public_port, target_ip, private_port, state, desired_generation, observed_generation)
		VALUES ($1, $2, $3, $4, $5, $6, $7::inet, $8, 'pending', 1, 0)
		RETURNING id, project_id, floating_ip_id, name, protocol, public_port, host(target_ip), private_port, state, created_at`,
		id, spec.ProjectID, spec.FloatingIPID, name, spec.Protocol, spec.PublicPort, addr.String(), spec.PrivatePort).
		Scan(&item.ID, &item.ProjectID, &item.FloatingIPID, &item.Name, &item.Protocol,
			&item.PublicPort, &item.TargetIP, &item.PrivatePort, &item.State, &item.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.PortForwardingRule{}, catalog.ErrConflict
		}
		return catalog.PortForwardingRule{}, err
	}
	return item, nil
}

func (c *Catalog) DeletePortForwardingRule(ctx context.Context, projectID, ruleID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(ruleID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `UPDATE latticeve.port_forwarding_rules
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'`, ruleID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListVPNTunnels(ctx context.Context, projectID string) ([]catalog.VPNTunnel, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id, project_id, vpc_id, name, protocol, host(peer_gateway_ip), peer_cidr::text, ike_policy, esp_policy, (psk_hash IS NOT NULL), state, created_at, updated_at
		FROM latticeve.vpn_tunnels WHERE project_id = $1 AND state <> 'deleting' ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.VPNTunnel, 0)
	for rows.Next() {
		var item catalog.VPNTunnel
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.VPCID, &item.Name, &item.Protocol,
			&item.PeerGatewayIP, &item.PeerCIDR, &item.IKEPolicy, &item.ESPPolicy, &item.HasPSK,
			&item.State, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateVPNTunnel(ctx context.Context, spec catalog.VPNTunnelSpec) (catalog.VPNTunnel, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VPCID) {
		return catalog.VPNTunnel{}, fmt.Errorf("%w: vpc_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if name == "" || len(name) > 128 {
		return catalog.VPNTunnel{}, fmt.Errorf("%w: name must be 1-128 characters", catalog.ErrInvalidSpecification)
	}
	proto := strings.TrimSpace(spec.Protocol)
	if proto == "" {
		proto = "ipsec"
	}
	if proto != "ipsec" && proto != "wireguard" {
		return catalog.VPNTunnel{}, fmt.Errorf("%w: protocol must be ipsec or wireguard", catalog.ErrInvalidSpecification)
	}
	gw, err := netip.ParseAddr(strings.TrimSpace(spec.PeerGatewayIP))
	if err != nil || !gw.Is4() {
		return catalog.VPNTunnel{}, fmt.Errorf("%w: peer_gateway_ip %q must be a valid IPv4 address", catalog.ErrInvalidSpecification, spec.PeerGatewayIP)
	}
	cidr, err := netip.ParsePrefix(strings.TrimSpace(spec.PeerCIDR))
	if err != nil || !cidr.Addr().Is4() {
		return catalog.VPNTunnel{}, fmt.Errorf("%w: peer_cidr %q must be a valid IPv4 CIDR", catalog.ErrInvalidSpecification, spec.PeerCIDR)
	}
	ike := strings.TrimSpace(spec.IKEPolicy)
	if ike == "" {
		ike = "aes256-sha256-modp2048"
	}
	esp := strings.TrimSpace(spec.ESPPolicy)
	if esp == "" {
		esp = "aes256-sha256"
	}
	var pskHash []byte
	if psk := strings.TrimSpace(spec.PreSharedKey); psk != "" {
		sum := sha256.Sum256([]byte(psk))
		pskHash = sum[:]
	}

	var vpcExists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.vpcs WHERE id = $1 AND project_id = $2 AND state <> 'deleting')`, spec.VPCID, spec.ProjectID).Scan(&vpcExists); err != nil {
		return catalog.VPNTunnel{}, err
	}
	if !vpcExists {
		return catalog.VPNTunnel{}, catalog.ErrNotFound
	}

	id, err := newUUID()
	if err != nil {
		return catalog.VPNTunnel{}, err
	}
	var item catalog.VPNTunnel
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.vpn_tunnels
		(id, project_id, vpc_id, name, protocol, peer_gateway_ip, peer_cidr, ike_policy, esp_policy, psk_hash, state)
		VALUES ($1, $2, $3, $4, $5, $6::inet, $7::cidr, $8, $9, $10, 'pending')
		RETURNING id, project_id, vpc_id, name, protocol, host(peer_gateway_ip), peer_cidr::text, ike_policy, esp_policy, (psk_hash IS NOT NULL), state, created_at, updated_at`,
		id, spec.ProjectID, spec.VPCID, name, proto, gw.String(), cidr.Masked().String(), ike, esp, pskHash).
		Scan(&item.ID, &item.ProjectID, &item.VPCID, &item.Name, &item.Protocol,
			&item.PeerGatewayIP, &item.PeerCIDR, &item.IKEPolicy, &item.ESPPolicy, &item.HasPSK,
			&item.State, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.VPNTunnel{}, catalog.ErrConflict
		}
		return catalog.VPNTunnel{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteVPNTunnel(ctx context.Context, projectID, tunnelID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(tunnelID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.vpn_tunnels WHERE id = $1 AND project_id = $2`, tunnelID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) ListBGPPeers(ctx context.Context, projectID string) ([]catalog.BGPPeer, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id, project_id, vpc_id, name, local_asn, peer_asn, host(peer_ip), hold_time_seconds, advertise_subnets, state, created_at, updated_at
		FROM latticeve.bgp_peers WHERE project_id = $1 AND state <> 'deleting' ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.BGPPeer, 0)
	for rows.Next() {
		var item catalog.BGPPeer
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.VPCID, &item.Name, &item.LocalASN, &item.PeerASN,
			&item.PeerIP, &item.HoldTimeSeconds, &item.AdvertiseSubnets, &item.State, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (c *Catalog) CreateBGPPeer(ctx context.Context, spec catalog.BGPPeerSpec) (catalog.BGPPeer, error) {
	name := strings.TrimSpace(spec.Name)
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VPCID) {
		return catalog.BGPPeer{}, fmt.Errorf("%w: vpc_id must be a valid UUID", catalog.ErrInvalidSpecification)
	}
	if name == "" || len(name) > 128 {
		return catalog.BGPPeer{}, fmt.Errorf("%w: name must be 1-128 characters", catalog.ErrInvalidSpecification)
	}
	if spec.LocalASN < 1 || spec.LocalASN > 4294967295 {
		return catalog.BGPPeer{}, fmt.Errorf("%w: local_asn must be between 1 and 4294967295", catalog.ErrInvalidSpecification)
	}
	if spec.PeerASN < 1 || spec.PeerASN > 4294967295 {
		return catalog.BGPPeer{}, fmt.Errorf("%w: peer_asn must be between 1 and 4294967295", catalog.ErrInvalidSpecification)
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(spec.PeerIP))
	if err != nil || !ip.Is4() {
		return catalog.BGPPeer{}, fmt.Errorf("%w: peer_ip %q must be a valid IPv4 address", catalog.ErrInvalidSpecification, spec.PeerIP)
	}
	hold := spec.HoldTimeSeconds
	if hold == 0 {
		hold = 90
	}
	if hold < 3 || hold > 65535 {
		return catalog.BGPPeer{}, fmt.Errorf("%w: hold_time_seconds must be between 3 and 65535", catalog.ErrInvalidSpecification)
	}
	adv := true
	if spec.AdvertiseSubnets != nil {
		adv = *spec.AdvertiseSubnets
	}

	var vpcExists bool
	if err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.vpcs WHERE id = $1 AND project_id = $2 AND state <> 'deleting')`, spec.VPCID, spec.ProjectID).Scan(&vpcExists); err != nil {
		return catalog.BGPPeer{}, err
	}
	if !vpcExists {
		return catalog.BGPPeer{}, catalog.ErrNotFound
	}

	id, err := newUUID()
	if err != nil {
		return catalog.BGPPeer{}, err
	}
	var item catalog.BGPPeer
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.bgp_peers
		(id, project_id, vpc_id, name, local_asn, peer_asn, peer_ip, hold_time_seconds, advertise_subnets, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7::inet, $8, $9, 'disabled')
		RETURNING id, project_id, vpc_id, name, local_asn, peer_asn, host(peer_ip), hold_time_seconds, advertise_subnets, state, created_at, updated_at`,
		id, spec.ProjectID, spec.VPCID, name, spec.LocalASN, spec.PeerASN, ip.String(), hold, adv).
		Scan(&item.ID, &item.ProjectID, &item.VPCID, &item.Name, &item.LocalASN, &item.PeerASN,
			&item.PeerIP, &item.HoldTimeSeconds, &item.AdvertiseSubnets, &item.State, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return catalog.BGPPeer{}, catalog.ErrConflict
		}
		return catalog.BGPPeer{}, err
	}
	return item, nil
}

func (c *Catalog) DeleteBGPPeer(ctx context.Context, projectID, peerID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(peerID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.bgp_peers WHERE id = $1 AND project_id = $2`, peerID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

func (c *Catalog) computeProjectUsage(ctx context.Context, projectID string) ([]catalog.UsageRecord, error) {
	now := time.Now().UTC()
	start := now.Add(-time.Hour)
	var vms, cpus, memBytes, vmDiskBytes int64
	if err := c.pool.QueryRow(ctx, `SELECT count(*), COALESCE(sum(cpus),0), COALESCE(sum(memory_bytes),0), COALESCE(sum(root_disk_bytes),0)
		FROM latticeve.virtual_machines WHERE project_id = $1 AND state <> 'deleted'`, projectID).
		Scan(&vms, &cpus, &memBytes, &vmDiskBytes); err != nil {
		return nil, err
	}
	var volCount, volBytes, fipCount, vpcCount, lbCount, vpnCount, bgpCount int64
	if err := c.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM latticeve.volumes WHERE project_id = $1 AND state <> 'deleted'),
		(SELECT COALESCE(sum(GREATEST(size_bytes, pending_size_bytes)),0) FROM latticeve.volumes WHERE project_id = $1 AND state <> 'deleted'),
		(SELECT count(*) FROM latticeve.floating_ips WHERE project_id = $1 AND state <> 'deleting'),
		(SELECT count(*) FROM latticeve.vpcs WHERE project_id = $1 AND state <> 'deleting'),
		(SELECT count(*) FROM latticeve.load_balancers WHERE project_id = $1 AND state <> 'deleting'),
		(SELECT count(*) FROM latticeve.vpn_tunnels WHERE project_id = $1 AND state = 'ready'),
		(SELECT count(*) FROM latticeve.bgp_peers WHERE project_id = $1 AND state = 'active')`, projectID).
		Scan(&volCount, &volBytes, &fipCount, &vpcCount, &lbCount, &vpnCount, &bgpCount); err != nil {
		return nil, err
	}

	const gib = int64(1024 * 1024 * 1024)
	specs := []struct {
		res, metric, unit string
		qty               int64
	}{
		{"compute.instance", "active_instances", "instances", vms},
		{"compute.cpu", "allocated_vcpus", "vCPUs", cpus},
		{"compute.memory", "allocated_memory", "GiB", (memBytes + gib - 1) / gib},
		{"storage.volume", "data_volumes", "volumes", volCount},
		{"storage.capacity", "allocated_storage", "GiB", (vmDiskBytes + volBytes + gib - 1) / gib},
		{"network.floating_ip", "allocated_floating_ips", "IPs", fipCount},
		{"network.vpc", "active_vpcs", "VPCs", vpcCount},
		{"network.load_balancer", "active_load_balancers", "LBs", lbCount},
		{"network.vpn", "active_vpn_tunnels", "tunnels", vpnCount},
		{"network.bgp", "active_bgp_peers", "peers", bgpCount},
	}
	out := make([]catalog.UsageRecord, 0, len(specs))
	for _, s := range specs {
		id, err := newUUID()
		if err != nil {
			return nil, err
		}
		out = append(out, catalog.UsageRecord{
			ID:           id,
			ProjectID:    projectID,
			ResourceType: s.res,
			Metric:       s.metric,
			Quantity:     s.qty,
			Unit:         s.unit,
			PeriodStart:  start,
			PeriodEnd:    now,
			CreatedAt:    now,
		})
	}
	return out, nil
}

func (c *Catalog) ListUsageRecords(ctx context.Context, projectID string) ([]catalog.UsageRecord, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT id, project_id, resource_type, metric, quantity, unit, period_start, period_end, created_at
		FROM latticeve.usage_records WHERE project_id = $1 ORDER BY created_at DESC LIMIT 200`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]catalog.UsageRecord, 0)
	for rows.Next() {
		var item catalog.UsageRecord
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.ResourceType, &item.Metric,
			&item.Quantity, &item.Unit, &item.PeriodStart, &item.PeriodEnd, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return c.computeProjectUsage(ctx, projectID)
	}
	return out, nil
}

func (c *Catalog) CaptureUsageSnapshot(ctx context.Context, projectID string) ([]catalog.UsageRecord, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, catalog.ErrInvalidSpecification
	}
	records, err := c.computeProjectUsage(ctx, projectID)
	if err != nil {
		return nil, err
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	for _, rec := range records {
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.usage_records
			(id, project_id, resource_type, metric, quantity, unit, period_start, period_end, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			rec.ID, rec.ProjectID, rec.ResourceType, rec.Metric, rec.Quantity, rec.Unit, rec.PeriodStart, rec.PeriodEnd, rec.CreatedAt); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return records, nil
}
