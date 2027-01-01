package database

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/ovn"
)

type portAutoAllocation struct {
	IPv4     string
	IPv4Bits int
	IPv4GW   string
	IPv6     string
	IPv6Bits int
	IPv6GW   string
}

func allocateAutoPortIPsInTx(ctx context.Context, tx pgx.Tx, projectID, networkID, portID, portMAC string) (portAutoAllocation, error) {
	var providerNetworkID string
	if err := tx.QueryRow(ctx, `SELECT coalesce(b.provider_network_id::text, '')
		FROM latticeve.networks n
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		WHERE n.id = $1`, networkID).Scan(&providerNetworkID); err != nil {
		return portAutoAllocation{}, err
	}
	if providerNetworkID != "" {
		var lockedState string
		var lockedStart, lockedEnd pgtype.Text
		if err := tx.QueryRow(ctx, `SELECT state, host(ipv4_allocation_start), host(ipv4_allocation_end)
			FROM latticeve.provider_networks WHERE id = $1 FOR UPDATE`, providerNetworkID).
			Scan(&lockedState, &lockedStart, &lockedEnd); errors.Is(err, pgx.ErrNoRows) {
			return portAutoAllocation{}, catalog.ErrOfferingUnavailable
		} else if err != nil {
			return portAutoAllocation{}, err
		}
	}
	var ipv4Text, gw4Text, ipv6Text, gw6Text, pnState, pnStartText, pnEndText, vpcIDText pgtype.Text
	var providerBound, dhcp4Enabled, dhcp6Enabled, raEnabled bool
	if err := tx.QueryRow(ctx, `SELECT n.ipv4_cidr::text, host(n.ipv4_gateway),
			n.ipv6_prefix::text, host(n.ipv6_gateway),
			n.dhcp4_enabled, n.dhcp6_enabled, n.ra_enabled,
			b.provider_network_id IS NOT NULL, coalesce(b.provider_network_id::text, ''), pn.state,
			host(pn.ipv4_allocation_start), host(pn.ipv4_allocation_end),
			n.vpc_id::text
		FROM latticeve.networks n
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		LEFT JOIN latticeve.provider_networks pn ON pn.id = b.provider_network_id
		WHERE n.id = $1 FOR UPDATE OF n`, networkID).
		Scan(&ipv4Text, &gw4Text, &ipv6Text, &gw6Text, &dhcp4Enabled, &dhcp6Enabled, &raEnabled,
			&providerBound, &providerNetworkID, &pnState, &pnStartText, &pnEndText, &vpcIDText); err != nil {
		return portAutoAllocation{}, err
	}

	var alloc portAutoAllocation
	allocType := "private"
	if providerBound {
		allocType = "public"
	}

	if ipv4Text.Valid {
		prefix, err := netip.ParsePrefix(ipv4Text.String)
		if err != nil {
			return portAutoAllocation{}, err
		}
		used := make(map[netip.Addr]struct{})
		if gw4Text.Valid {
			if gw, err := netip.ParseAddr(gw4Text.String); err == nil {
				used[gw] = struct{}{}
				alloc.IPv4GW = gw.String()
			}
		}
		rows, err := tx.Query(ctx, `SELECT host(address) FROM latticeve.ip_allocations WHERE network_id = $1 AND family(address) = 4
			UNION
			SELECT host(vip) FROM latticeve.load_balancers
				WHERE vip IS NOT NULL AND family(vip) = 4 AND (network_id = $1 OR ($2 <> '' AND vpc_id = $2::uuid))`,
			networkID, vpcIDText.String)
		if err != nil {
			return portAutoAllocation{}, err
		}
		for rows.Next() {
			var addrText string
			if err := rows.Scan(&addrText); err != nil {
				rows.Close()
				return portAutoAllocation{}, err
			}
			if addr, err := netip.ParseAddr(addrText); err == nil {
				used[addr] = struct{}{}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return portAutoAllocation{}, err
		}
		rows.Close()

		var start, end netip.Addr
		if providerBound {
			if providerNetworkID == "" {
				return portAutoAllocation{}, catalog.ErrOfferingUnavailable
			}
			if !pnState.Valid || pnState.String != "enabled" || !pnStartText.Valid || !pnEndText.Valid {
				return portAutoAllocation{}, catalog.ErrOfferingUnavailable
			}
			var err1, err2 error
			start, err1 = netip.ParseAddr(pnStartText.String)
			end, err2 = netip.ParseAddr(pnEndText.String)
			if err1 != nil || err2 != nil || !start.Is4() || !end.Is4() || start.Compare(end) > 0 {
				return portAutoAllocation{}, catalog.ErrOfferingUnavailable
			}
			used = make(map[netip.Addr]struct{})
			if gw4Text.Valid {
				if gw, err := netip.ParseAddr(gw4Text.String); err == nil {
					used[gw] = struct{}{}
				}
			}
			if err := collectProviderNetworkUsedIPv4(ctx, tx, providerNetworkID, used); err != nil {
				return portAutoAllocation{}, err
			}
			if err := checkProjectPublicIPv4QuotaInTx(ctx, tx, projectID); err != nil {
				return portAutoAllocation{}, err
			}
		} else {
			start = prefix.Addr()
			if prefix.Bits() < 31 {
				start = start.Next()
			}
		}

		gw4Str := ""
		if gw4Text.Valid {
			gw4Str = gw4Text.String
		}
		if dhcpIP, ok := ovn.DHCPv4ReservedServerIP(prefix, gw4Str, dhcp4Enabled); ok {
			used[dhcpIP] = struct{}{}
		}

		var chosen netip.Addr
		for cur := start; cur.IsValid() && prefix.Contains(cur); cur = cur.Next() {
			if providerBound && cur.Compare(end) > 0 {
				break
			}
			if prefix.Bits() < 31 && (cur == prefix.Addr() || !prefix.Contains(cur.Next())) {
				continue
			}
			if _, taken := used[cur]; !taken {
				chosen = cur
				break
			}
		}
		if !chosen.IsValid() {
			return portAutoAllocation{}, catalog.ErrConflict
		}

		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.ip_allocations (network_id, project_id, port_id, address, allocation_type)
			VALUES ($1, $2, $3, $4::inet, $5)`, networkID, projectID, portID, chosen.String(), allocType); err != nil {
			return portAutoAllocation{}, err
		}
		alloc.IPv4 = chosen.String()
		alloc.IPv4Bits = prefix.Bits()
	}

	if ipv6Text.Valid {
		v6Prefix, err := netip.ParsePrefix(ipv6Text.String)
		if err != nil {
			return portAutoAllocation{}, err
		}
		used6 := make(map[netip.Addr]struct{})
		// Reserve subnet-router anycast address (::0).
		used6[v6Prefix.Masked().Addr()] = struct{}{}
		if gw6Text.Valid {
			if gw6, err := netip.ParseAddr(gw6Text.String); err == nil {
				used6[gw6] = struct{}{}
				alloc.IPv6GW = gw6.String()
			}
		}
		rows6, err := tx.Query(ctx, `SELECT host(address) FROM latticeve.ip_allocations WHERE network_id = $1 AND family(address) = 6`, networkID)
		if err != nil {
			return portAutoAllocation{}, err
		}
		for rows6.Next() {
			var addrText string
			if err := rows6.Scan(&addrText); err != nil {
				rows6.Close()
				return portAutoAllocation{}, err
			}
			if addr, err := netip.ParseAddr(addrText); err == nil {
				used6[addr] = struct{}{}
			}
		}
		if err := rows6.Err(); err != nil {
			rows6.Close()
			return portAutoAllocation{}, err
		}
		rows6.Close()

		var chosen6 netip.Addr
		if raEnabled && !dhcp6Enabled && portMAC != "" {
			if eui, err := ovn.EUI64IPv6(ipv6Text.String, portMAC); err == nil {
				if addr, err := netip.ParseAddr(eui); err == nil {
					if _, taken := used6[addr]; !taken {
						chosen6 = addr
					}
				}
			}
		}
		if !chosen6.IsValid() {
			cur := v6Prefix.Masked().Addr().Next()
			for steps := 0; steps < 65536 && cur.IsValid() && v6Prefix.Contains(cur); steps, cur = steps+1, cur.Next() {
				if _, taken := used6[cur]; !taken {
					chosen6 = cur
					break
				}
			}
		}
		if !chosen6.IsValid() {
			return portAutoAllocation{}, catalog.ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO latticeve.ip_allocations (network_id, project_id, port_id, address, allocation_type)
			VALUES ($1, $2, $3, $4::inet, $5)`, networkID, projectID, portID, chosen6.String(), allocType); err != nil {
			return portAutoAllocation{}, err
		}
		alloc.IPv6 = chosen6.String()
		alloc.IPv6Bits = v6Prefix.Bits()
	}

	if alloc.IPv4 != "" || alloc.IPv6 != "" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET desired_generation = desired_generation + 1, updated_at = now() WHERE id = $1`, portID); err != nil {
			return portAutoAllocation{}, err
		}
	}
	return alloc, nil
}

func checkProjectPublicIPv4QuotaInTx(ctx context.Context, tx pgx.Tx, projectID string) error {
	var locked string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&locked); err != nil {
		return err
	}
	var hardLimit int64
	err := tx.QueryRow(ctx, `SELECT hard_limit FROM latticeve.project_quotas WHERE project_id = $1 AND resource = 'public_ipv4'`, projectID).Scan(&hardLimit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var used int64
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM latticeve.ip_allocations WHERE project_id = $1 AND allocation_type = 'public' AND family(address) = 4) +
		(SELECT count(*) FROM latticeve.floating_ips WHERE project_id = $1 AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.networks WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.vpcs WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting')`, projectID).Scan(&used); err != nil {
		return err
	}
	if used >= hardLimit {
		return catalog.ErrQuotaExceeded
	}
	return nil
}

func collectProviderNetworkUsedIPv4(ctx context.Context, tx pgx.Tx, providerNetworkID string, used map[netip.Addr]struct{}) error {
	// Include deleting rows for floating IPs, SNAT IPs, and load balancers so
	// no address is reused before OVN confirms teardown.
	for _, q := range []string{
		`SELECT host(a.address) FROM latticeve.ip_allocations a
			JOIN latticeve.network_provider_bindings b ON b.network_id = a.network_id
			WHERE b.provider_network_id = $1 AND a.allocation_type = 'public' AND family(a.address) = 4`,
		`SELECT host(address) FROM latticeve.floating_ips WHERE provider_network_id = $1`,
		`SELECT host(snat_ip) FROM latticeve.networks WHERE external_provider_network_id = $1 AND snat_ip IS NOT NULL`,
		`SELECT host(snat_ip) FROM latticeve.vpcs WHERE external_provider_network_id = $1 AND snat_ip IS NOT NULL`,
		`SELECT host(lb.vip) FROM latticeve.load_balancers lb
			JOIN latticeve.network_provider_bindings b ON b.network_id = lb.network_id
			WHERE b.provider_network_id = $1 AND lb.vip IS NOT NULL AND family(lb.vip) = 4`,
	} {
		rows, err := tx.Query(ctx, q, providerNetworkID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var text string
			if err := rows.Scan(&text); err != nil {
				rows.Close()
				return err
			}
			if addr, err := netip.ParseAddr(text); err == nil {
				used[addr.Unmap()] = struct{}{}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}
	return nil
}

type cloudInitNICEntry struct {
	MAC   string
	Alloc portAutoAllocation
}

func renderCloudInitNetworkConfig(mac string, alloc portAutoAllocation) string {
	return renderCloudInitMultiNICConfig([]cloudInitNICEntry{{MAC: mac, Alloc: alloc}})
}

func renderCloudInitMultiNICConfig(entries []cloudInitNICEntry) string {
	var b strings.Builder
	b.WriteString("version: 2\nethernets:\n")
	for idx, entry := range entries {
		if entry.Alloc.IPv4 == "" && entry.Alloc.IPv6 == "" {
			continue
		}
		ifName := fmt.Sprintf("eth%d", idx)
		b.WriteString("  ")
		b.WriteString(ifName)
		b.WriteString(":\n    match:\n      macaddress: \"")
		b.WriteString(strings.ToLower(entry.MAC))
		b.WriteString("\"\n    set-name: ")
		b.WriteString(ifName)
		b.WriteString("\n    addresses:\n")
		if entry.Alloc.IPv4 != "" {
			fmt.Fprintf(&b, "      - %s/%d\n", entry.Alloc.IPv4, entry.Alloc.IPv4Bits)
		}
		if entry.Alloc.IPv6 != "" {
			fmt.Fprintf(&b, "      - %s/%d\n", entry.Alloc.IPv6, entry.Alloc.IPv6Bits)
		}
		if idx == 0 {
			if entry.Alloc.IPv4GW != "" || entry.Alloc.IPv6GW != "" {
				b.WriteString("    routes:\n")
				if entry.Alloc.IPv4GW != "" {
					b.WriteString("      - to: 0.0.0.0/0\n        via: ")
					b.WriteString(entry.Alloc.IPv4GW)
					b.WriteByte('\n')
				}
				if entry.Alloc.IPv6GW != "" {
					b.WriteString("      - to: ::/0\n        via: ")
					b.WriteString(entry.Alloc.IPv6GW)
					b.WriteByte('\n')
				}
			}
			if entry.Alloc.IPv4 != "" || entry.Alloc.IPv6 != "" {
				b.WriteString("    nameservers:\n      addresses:\n")
				if entry.Alloc.IPv4 != "" {
					b.WriteString("        - 1.1.1.1\n        - 8.8.8.8\n")
				}
				if entry.Alloc.IPv6 != "" {
					b.WriteString("        - 2606:4700:4700::1111\n        - 2001:4860:4860::8888\n")
				}
			}
		}
	}
	return b.String()
}

func deterministicPortMAC(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	b0 := (sum[0] & 0xfe) | 0x02
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b0, sum[1], sum[2], sum[3], sum[4], sum[5])
}

func sanitizeCloudInitHostname(name, fallbackID string) string {
	var b strings.Builder
	lastHyphen := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastHyphen = false
		case r == '-' || r == '_' || r == ' ' || r == '.':
			if b.Len() > 0 && !lastHyphen {
				b.WriteByte('-')
				lastHyphen = true
			}
		}
		if b.Len() >= 63 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		prefix := strings.ToLower(fallbackID)
		if len(prefix) > 8 {
			prefix = prefix[:8]
		}
		return "vm-" + prefix
	}
	return out
}
