package database

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/ovn"
)

// SanitizeDNSLabel converts an arbitrary resource name into a lowercase
// RFC 1123 DNS label (max 63 chars), or returns "" if nothing valid remains.
func SanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(s))
	lastDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// ValidateDNSHostname normalizes and validates a DNS hostname (1..253 chars,
// dot-separated RFC 1123 labels).
func ValidateDNSHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > 253 {
		return "", fmt.Errorf("%w: hostname must be between 1 and 253 characters", catalog.ErrInvalidSpecification)
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("%w: hostname label %q must be between 1 and 63 characters", catalog.ErrInvalidSpecification, label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: hostname label %q cannot start or end with '-'", catalog.ErrInvalidSpecification, label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("%w: hostname label %q contains invalid character %q", catalog.ErrInvalidSpecification, label, c)
			}
		}
	}
	return h, nil
}

// ValidateDNSIPAddresses validates, normalizes, and deduplicates DNS IP records.
func ValidateDNSIPAddresses(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: at least one IP address is required", catalog.ErrInvalidSpecification)
	}
	if len(raw) > 16 {
		return nil, fmt.Errorf("%w: at most 16 IP addresses are allowed per DNS record", catalog.ErrInvalidSpecification)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		addr, err := netip.ParseAddr(strings.TrimSpace(entry))
		if err != nil || !addr.IsValid() {
			return nil, fmt.Errorf("%w: invalid IP address %q", catalog.ErrInvalidSpecification, entry)
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return nil, fmt.Errorf("%w: IP address %q cannot be unspecified or multicast", catalog.ErrInvalidSpecification, entry)
		}
		norm := addr.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one valid IP address is required", catalog.ErrInvalidSpecification)
	}
	return out, nil
}

const vpcDNSRecordColumns = `id::text, vpc_id::text, project_id::text, hostname, ip_addresses, created_at, updated_at`

func scanVPCDNSRecord(row interface{ Scan(...any) error }) (catalog.VPCDNSRecord, error) {
	var rec catalog.VPCDNSRecord
	err := row.Scan(&rec.ID, &rec.VPCID, &rec.ProjectID, &rec.Hostname, &rec.IPAddresses, &rec.CreatedAt, &rec.UpdatedAt)
	if rec.IPAddresses == nil {
		rec.IPAddresses = []string{}
	}
	return rec, err
}

func appendUniqueIP(m map[string][]string, host, ip string) {
	if host == "" || ip == "" {
		return
	}
	for _, existing := range m[host] {
		if existing == ip {
			return
		}
	}
	m[host] = append(m[host], ip)
}

func (c *Catalog) listVPCCustomDNSRecords(ctx context.Context, projectID, vpcID string) ([]catalog.VPCDNSRecord, error) {
	rows, err := c.pool.Query(ctx, `SELECT `+vpcDNSRecordColumns+`
		FROM latticeve.vpc_dns_records
		WHERE vpc_id = $1 AND project_id = $2
		ORDER BY hostname`, vpcID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]catalog.VPCDNSRecord, 0)
	for rows.Next() {
		rec, err := scanVPCDNSRecord(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, rows.Err()
}

type autoDNSEntry struct {
	ips        []string
	sourceType string
	sourceID   string
	sourceName string
}

func addAutoDNSEntry(entries map[string]*autoDNSEntry, host, ip, sourceType, sourceID, sourceName string) {
	if host == "" || ip == "" {
		return
	}
	e, ok := entries[host]
	if !ok {
		e = &autoDNSEntry{
			sourceType: sourceType,
			sourceID:   sourceID,
			sourceName: sourceName,
		}
		entries[host] = e
	}
	for _, existing := range e.ips {
		if existing == ip {
			return
		}
	}
	e.ips = append(e.ips, ip)
}

func (c *Catalog) computeVPCAutoDNSRecords(ctx context.Context, vpcID, vpcName string, overridden map[string]struct{}) ([]catalog.AutoDNSRecord, error) {
	vpcLabel := SanitizeDNSLabel(vpcName)
	entries := make(map[string]*autoDNSEntry)

	vmRows, err := c.pool.Query(ctx, `SELECT vm.id::text, vm.name, n.name, host(a.address)
		FROM latticeve.ip_allocations a
		JOIN latticeve.network_ports p ON p.id = a.port_id
		JOIN latticeve.networks n ON n.id = a.network_id
		LEFT JOIN latticeve.k3s_nodes kn ON p.owner_type = 'k3s_node' AND kn.id = p.owner_id
		JOIN latticeve.virtual_machines vm ON vm.id = CASE WHEN p.owner_type = 'k3s_node' THEN kn.vm_id ELSE p.owner_id END
			AND vm.project_id = p.project_id
		WHERE n.vpc_id = $1
			AND n.state <> 'deleting'
			AND p.state <> 'deleting'
			AND p.owner_type IN ('vm', 'k3s_node')
			AND vm.state NOT IN ('deleting', 'deleted')
		ORDER BY vm.name, n.name, a.address`, vpcID)
	if err != nil {
		return nil, err
	}
	for vmRows.Next() {
		var vmID, vmName, netName, ip string
		if err := vmRows.Scan(&vmID, &vmName, &netName, &ip); err != nil {
			vmRows.Close()
			return nil, err
		}
		vmLabel := SanitizeDNSLabel(vmName)
		netLabel := SanitizeDNSLabel(netName)
		if vmLabel == "" {
			continue
		}
		if netLabel != "" {
			addAutoDNSEntry(entries, vmLabel+"."+netLabel+".internal", ip, "vm", vmID, vmName)
		}
		if vpcLabel != "" {
			addAutoDNSEntry(entries, vmLabel+"."+vpcLabel+".internal", ip, "vm", vmID, vmName)
		}
	}
	if err := vmRows.Err(); err != nil {
		vmRows.Close()
		return nil, err
	}
	vmRows.Close()

	lbRows, err := c.pool.Query(ctx, `SELECT id::text, name, host(vip)
		FROM latticeve.load_balancers
		WHERE vpc_id = $1 AND state <> 'deleting'
		ORDER BY name, vip`, vpcID)
	if err != nil {
		return nil, err
	}
	for lbRows.Next() {
		var lbID, lbName, vip string
		if err := lbRows.Scan(&lbID, &lbName, &vip); err != nil {
			lbRows.Close()
			return nil, err
		}
		lbLabel := SanitizeDNSLabel(lbName)
		if lbLabel != "" && vpcLabel != "" {
			addAutoDNSEntry(entries, lbLabel+"."+vpcLabel+".internal", vip, "load_balancer", lbID, lbName)
			addAutoDNSEntry(entries, lbLabel+".lb."+vpcLabel+".internal", vip, "load_balancer", lbID, lbName)
		}
	}
	if err := lbRows.Err(); err != nil {
		lbRows.Close()
		return nil, err
	}
	lbRows.Close()

	hosts := make([]string, 0, len(entries))
	for h := range entries {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	auto := make([]catalog.AutoDNSRecord, 0, len(hosts))
	for _, h := range hosts {
		e := entries[h]
		sort.Strings(e.ips)
		_, isOverridden := overridden[h]
		auto = append(auto, catalog.AutoDNSRecord{
			Hostname:    h,
			IPAddresses: e.ips,
			SourceType:  e.sourceType,
			SourceID:    e.sourceID,
			SourceName:  e.sourceName,
			Overridden:  isOverridden,
		})
	}
	return auto, nil
}

func (c *Catalog) ListVPCDNSRecords(ctx context.Context, projectID, vpcID string) ([]catalog.VPCDNSRecord, []catalog.AutoDNSRecord, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vpcID) {
		return nil, nil, catalog.ErrInvalidSpecification
	}
	var vpcName string
	err := c.pool.QueryRow(ctx, `SELECT name FROM latticeve.vpcs
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'`, vpcID, projectID).Scan(&vpcName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, catalog.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}

	custom, err := c.listVPCCustomDNSRecords(ctx, projectID, vpcID)
	if err != nil {
		return nil, nil, err
	}
	overridden := make(map[string]struct{}, len(custom))
	for _, r := range custom {
		overridden[strings.ToLower(r.Hostname)] = struct{}{}
	}
	auto, err := c.computeVPCAutoDNSRecords(ctx, vpcID, vpcName, overridden)
	if err != nil {
		return nil, nil, err
	}
	return custom, auto, nil
}

func (c *Catalog) CreateVPCDNSRecord(ctx context.Context, spec catalog.VPCDNSRecordSpec) (catalog.VPCDNSRecord, error) {
	if !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.VPCID) {
		return catalog.VPCDNSRecord{}, catalog.ErrInvalidSpecification
	}
	hostname, err := ValidateDNSHostname(spec.Hostname)
	if err != nil {
		return catalog.VPCDNSRecord{}, err
	}
	ips, err := ValidateDNSIPAddresses(spec.IPAddresses)
	if err != nil {
		return catalog.VPCDNSRecord{}, err
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.VPCDNSRecord{}, err
	}
	defer tx.Rollback(context.Background())

	var vpcState string
	err = tx.QueryRow(ctx, `SELECT state FROM latticeve.vpcs WHERE id = $1 AND project_id = $2 FOR SHARE`, spec.VPCID, spec.ProjectID).Scan(&vpcState)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VPCDNSRecord{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VPCDNSRecord{}, err
	}
	if vpcState == "deleting" {
		return catalog.VPCDNSRecord{}, fmt.Errorf("%w: cannot add DNS records to a deleting VPC", catalog.ErrConflict)
	}

	id, err := newUUID()
	if err != nil {
		return catalog.VPCDNSRecord{}, err
	}
	rec, err := scanVPCDNSRecord(tx.QueryRow(ctx, `INSERT INTO latticeve.vpc_dns_records
		(id, vpc_id, project_id, hostname, ip_addresses)
		VALUES ($1, $2, $3, $4, $5::text[])
		RETURNING `+vpcDNSRecordColumns,
		id, spec.VPCID, spec.ProjectID, hostname, ips))
	if err != nil {
		return catalog.VPCDNSRecord{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.VPCDNSRecord{}, err
	}
	return rec, nil
}

func (c *Catalog) DeleteVPCDNSRecord(ctx context.Context, projectID, vpcID, recordID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vpcID) || !catalog.ValidUUID(recordID) {
		return catalog.ErrInvalidSpecification
	}
	tag, err := c.pool.Exec(ctx, `DELETE FROM latticeve.vpc_dns_records
		WHERE id = $1 AND vpc_id = $2 AND project_id = $3`, recordID, vpcID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return catalog.ErrNotFound
	}
	return nil
}

// ListDNSZonesToReconcile computes desired OVN native DNS table rows for every
// active VPC and every active standalone network. Custom VPC DNS records take
// precedence over auto-generated hostnames.
func (c *Catalog) ListDNSZonesToReconcile(ctx context.Context) ([]ovn.DNSZoneDesiredState, error) {
	zones := make([]ovn.DNSZoneDesiredState, 0)

	// 1. VPCs
	vpcRows, err := c.pool.Query(ctx, `SELECT v.id::text, v.name,
			coalesce(array_agg(DISTINCT n.id::text) FILTER (WHERE n.id IS NOT NULL AND n.state <> 'deleting'), '{}')
		FROM latticeve.vpcs v
		LEFT JOIN latticeve.networks n ON n.vpc_id = v.id
		WHERE v.state <> 'deleting'
		GROUP BY v.id, v.name
		ORDER BY v.id`)
	if err != nil {
		return nil, err
	}
	type vpcInfo struct {
		id        string
		name      string
		subnetIDs []string
	}
	var vpcs []vpcInfo
	for vpcRows.Next() {
		var v vpcInfo
		if err := vpcRows.Scan(&v.id, &v.name, &v.subnetIDs); err != nil {
			vpcRows.Close()
			return nil, err
		}
		sort.Strings(v.subnetIDs)
		vpcs = append(vpcs, v)
	}
	if err := vpcRows.Err(); err != nil {
		vpcRows.Close()
		return nil, err
	}
	vpcRows.Close()

	for _, v := range vpcs {
		records := make(map[string][]string)
		auto, err := c.computeVPCAutoDNSRecords(ctx, v.id, v.name, nil)
		if err != nil {
			return nil, err
		}
		for _, a := range auto {
			records[a.Hostname] = append([]string(nil), a.IPAddresses...)
		}
		customRows, err := c.pool.Query(ctx, `SELECT hostname, ip_addresses FROM latticeve.vpc_dns_records WHERE vpc_id = $1`, v.id)
		if err != nil {
			return nil, err
		}
		for customRows.Next() {
			var host string
			var ips []string
			if err := customRows.Scan(&host, &ips); err != nil {
				customRows.Close()
				return nil, err
			}
			// Custom record overrides any auto-generated entry for the same hostname.
			records[strings.ToLower(host)] = ips
		}
		if err := customRows.Err(); err != nil {
			customRows.Close()
			return nil, err
		}
		customRows.Close()

		zones = append(zones, ovn.DNSZoneDesiredState{
			Scope:     "vpc:" + v.id,
			SubnetIDs: v.subnetIDs,
			Records:   records,
		})
	}

	// 2. Standalone networks (not attached to a VPC)
	netRows, err := c.pool.Query(ctx, `SELECT id::text, name FROM latticeve.networks
		WHERE vpc_id IS NULL AND state <> 'deleting'
		ORDER BY id`)
	if err != nil {
		return nil, err
	}
	type netInfo struct {
		id   string
		name string
	}
	var nets []netInfo
	for netRows.Next() {
		var n netInfo
		if err := netRows.Scan(&n.id, &n.name); err != nil {
			netRows.Close()
			return nil, err
		}
		nets = append(nets, n)
	}
	if err := netRows.Err(); err != nil {
		netRows.Close()
		return nil, err
	}
	netRows.Close()

	for _, n := range nets {
		records := make(map[string][]string)
		netLabel := SanitizeDNSLabel(n.name)
		if netLabel != "" {
			vmRows, err := c.pool.Query(ctx, `SELECT vm.name, host(a.address)
				FROM latticeve.ip_allocations a
				JOIN latticeve.network_ports p ON p.id = a.port_id
				LEFT JOIN latticeve.k3s_nodes kn ON p.owner_type = 'k3s_node' AND kn.id = p.owner_id
				JOIN latticeve.virtual_machines vm ON vm.id = CASE WHEN p.owner_type = 'k3s_node' THEN kn.vm_id ELSE p.owner_id END
					AND vm.project_id = p.project_id
				WHERE a.network_id = $1
					AND p.state <> 'deleting'
					AND p.owner_type IN ('vm', 'k3s_node')
					AND vm.state NOT IN ('deleting', 'deleted')
				ORDER BY vm.name, a.address`, n.id)
			if err != nil {
				return nil, err
			}
			for vmRows.Next() {
				var vmName, ip string
				if err := vmRows.Scan(&vmName, &ip); err != nil {
					vmRows.Close()
					return nil, err
				}
				if vmLabel := SanitizeDNSLabel(vmName); vmLabel != "" {
					appendUniqueIP(records, vmLabel+"."+netLabel+".internal", ip)
				}
			}
			if err := vmRows.Err(); err != nil {
				vmRows.Close()
				return nil, err
			}
			vmRows.Close()

			lbRows, err := c.pool.Query(ctx, `SELECT name, host(vip)
				FROM latticeve.load_balancers
				WHERE network_id = $1 AND vpc_id IS NULL AND state <> 'deleting'
				ORDER BY name, vip`, n.id)
			if err != nil {
				return nil, err
			}
			for lbRows.Next() {
				var lbName, vip string
				if err := lbRows.Scan(&lbName, &vip); err != nil {
					lbRows.Close()
					return nil, err
				}
				if lbLabel := SanitizeDNSLabel(lbName); lbLabel != "" {
					appendUniqueIP(records, lbLabel+"."+netLabel+".internal", vip)
				}
			}
			if err := lbRows.Err(); err != nil {
				lbRows.Close()
				return nil, err
			}
			lbRows.Close()
		}
		for h := range records {
			sort.Strings(records[h])
		}
		zones = append(zones, ovn.DNSZoneDesiredState{
			Scope:     "network:" + n.id,
			SubnetIDs: []string{n.id},
			Records:   records,
		})
	}

	return zones, nil
}
