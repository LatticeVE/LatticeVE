package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/ovn"
)

func (c *Catalog) ListK3sLoadBalancers(ctx context.Context, projectID, clusterID string) ([]catalog.LoadBalancer, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
		return nil, catalog.ErrInvalidSpecification
	}
	rows, err := c.pool.Query(ctx, `SELECT `+lbColumns+`
		FROM latticeve.load_balancers
		WHERE project_id = $1 AND k3s_cluster_id = $2 AND state <> 'deleting'
		ORDER BY k3s_service_namespace, k3s_service_name, protocol, vip_port`,
		projectID, clusterID)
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

func (c *Catalog) ListK3sClustersForLoadBalancerSync(ctx context.Context) ([]k3s.LoadBalancerCluster, error) {
	rows, err := c.pool.Query(ctx, `SELECT id::text, project_id::text, network_id::text, name, kubeconfig_yaml
		FROM latticeve.k3s_clusters
		WHERE state IN ('ready', 'reconciling') AND kubeconfig_yaml <> ''
		ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	clusters := make([]k3s.LoadBalancerCluster, 0)
	byID := make(map[string]int)
	for rows.Next() {
		var item k3s.LoadBalancerCluster
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.NetworkID, &item.Name, &item.KubeconfigYAML); err != nil {
			return nil, err
		}
		if item.KubeconfigYAML != "" {
			decrypted, err := c.decryptK3sText(ctx, item.KubeconfigYAML)
			if err != nil {
				return nil, err
			}
			item.KubeconfigYAML = decrypted
		}
		byID[item.ID] = len(clusters)
		clusters = append(clusters, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(clusters) == 0 {
		return clusters, nil
	}

	nodeRows, err := c.pool.Query(ctx, `SELECT n.id::text, n.cluster_id::text, n.role, n.ordinal, coalesce(host(n.node_ip), ''), n.state, coalesce(vm.state, '')
		FROM latticeve.k3s_nodes n
		LEFT JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id
		WHERE n.state <> 'deleted' AND n.node_ip IS NOT NULL
		ORDER BY n.cluster_id, n.role DESC, n.ordinal ASC`)
	if err != nil {
		return nil, err
	}
	defer nodeRows.Close()
	for nodeRows.Next() {
		var n k3s.NodeState
		if err := nodeRows.Scan(&n.ID, &n.ClusterID, &n.Role, &n.Ordinal, &n.NodeIP, &n.State, &n.VMState); err != nil {
			return nil, err
		}
		if idx, ok := byID[n.ClusterID]; ok {
			clusters[idx].Nodes = append(clusters[idx].Nodes, n)
		}
	}
	return clusters, nodeRows.Err()
}

func k3sLoadBalancerName(clusterID, ns, svc, protocol string, vipPort int) string {
	clean := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				b.WriteRune(r)
			} else {
				b.WriteByte('-')
			}
		}
		return strings.Trim(b.String(), "-")
	}
	shortCluster := clusterID
	if len(shortCluster) > 8 {
		shortCluster = shortCluster[:8]
	}
	name := fmt.Sprintf("k3s-%s-%s-%s-%s-%d", shortCluster, clean(ns), clean(svc), clean(protocol), vipPort)
	if len(name) > 128 {
		name = name[:128]
	}
	return name
}

func nextFreeLoadBalancerVIP(prefix netip.Prefix, gateway string, used map[string]struct{}) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return netip.Addr{}, catalog.ErrInvalidSpecification
	}
	if gw, err := netip.ParseAddr(strings.TrimSpace(gateway)); err == nil && gw.Is4() {
		used[gw.String()] = struct{}{}
	}
	addr := prefix.Masked().Addr().Next()
	for prefix.Contains(addr) {
		if usableLoadBalancerVIP(addr, prefix) {
			if _, taken := used[addr.String()]; !taken {
				return addr, nil
			}
		}
		addr = addr.Next()
	}
	return netip.Addr{}, catalog.ErrConflict
}

func (c *Catalog) SyncK3sClusterLoadBalancerPort(ctx context.Context, clusterID, serviceNamespace, serviceName, portName, protocol string, vipPort int, backends []catalog.LoadBalancerBackend) (catalog.LoadBalancer, error) {
	serviceNamespace = strings.TrimSpace(serviceNamespace)
	serviceName = strings.TrimSpace(serviceName)
	portName = strings.TrimSpace(portName)
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if !catalog.ValidUUID(clusterID) || serviceNamespace == "" || serviceName == "" ||
		(protocol != "tcp" && protocol != "udp") || vipPort < 1 || vipPort > 65535 {
		return catalog.LoadBalancer{}, catalog.ErrInvalidSpecification
	}
	backendsJSON, err := validateLBBackends(backends)
	if err != nil {
		return catalog.LoadBalancer{}, err
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return catalog.LoadBalancer{}, err
	}
	defer tx.Rollback(context.Background())

	var projectID, networkID, clusterState string
	if err := tx.QueryRow(ctx, `SELECT project_id::text, network_id::text, state
		FROM latticeve.k3s_clusters WHERE id = $1 FOR UPDATE`, clusterID).
		Scan(&projectID, &networkID, &clusterState); errors.Is(err, pgx.ErrNoRows) {
		return catalog.LoadBalancer{}, catalog.ErrNotFound
	} else if err != nil {
		return catalog.LoadBalancer{}, err
	}
	if clusterState == "deleting" || clusterState == "deleted" {
		return catalog.LoadBalancer{}, catalog.ErrConflict
	}

	existing, err := scanLoadBalancer(tx.QueryRow(ctx, `SELECT `+lbColumns+`
		FROM latticeve.load_balancers
		WHERE k3s_cluster_id = $1 AND k3s_service_namespace = $2 AND k3s_service_name = $3
			AND protocol = $4 AND vip_port = $5 AND state <> 'deleting'
		FOR UPDATE`, clusterID, serviceNamespace, serviceName, protocol, vipPort))
	if err == nil {
		existingJSON, _ := json.Marshal(existing.Backends)
		if string(existingJSON) == string(backendsJSON) && existing.K3sPortName == portName {
			if err := tx.Commit(ctx); err != nil {
				return catalog.LoadBalancer{}, err
			}
			return existing, nil
		}
		updated, err := scanLoadBalancer(tx.QueryRow(ctx, `UPDATE latticeve.load_balancers
			SET backends = $2::jsonb, k3s_port_name = $3,
				desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE id = $1
			RETURNING `+lbColumns, existing.ID, backendsJSON, portName))
		if err != nil {
			return catalog.LoadBalancer{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return catalog.LoadBalancer{}, err
		}
		return updated, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return catalog.LoadBalancer{}, err
	}

	var providerNetworkID string
	if err := tx.QueryRow(ctx, `SELECT coalesce(b.provider_network_id::text, '')
		FROM latticeve.networks n
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		WHERE n.id = $1`, networkID).Scan(&providerNetworkID); err != nil {
		return catalog.LoadBalancer{}, err
	}
	var pnStart, pnEnd netip.Addr
	var hasPNRange bool
	if providerNetworkID != "" {
		var pnState string
		var startText, endText pgtype.Text
		if err := tx.QueryRow(ctx, `SELECT state, host(ipv4_allocation_start), host(ipv4_allocation_end)
			FROM latticeve.provider_networks WHERE id = $1 FOR UPDATE`, providerNetworkID).
			Scan(&pnState, &startText, &endText); err != nil {
			return catalog.LoadBalancer{}, err
		}
		if pnState != "enabled" {
			return catalog.LoadBalancer{}, catalog.ErrOfferingUnavailable
		}
		if startText.Valid && endText.Valid {
			s, err1 := netip.ParseAddr(startText.String)
			e, err2 := netip.ParseAddr(endText.String)
			if err1 == nil && err2 == nil && s.Is4() && e.Is4() && s.Compare(e) <= 0 {
				pnStart, pnEnd, hasPNRange = s.Unmap(), e.Unmap(), true
			}
		}
	}

	var zoneID, vpcID, netCIDR, netGateway string
	var dhcp4Enabled bool
	if err := tx.QueryRow(ctx, `SELECT n.zone_id::text, coalesce(n.vpc_id::text, ''), coalesce(n.ipv4_cidr::text, ''), coalesce(host(n.ipv4_gateway), ''), o.dhcp4_enabled
		FROM latticeve.networks n
		JOIN latticeve.network_offerings o ON o.id = n.offering_id
		WHERE n.id = $1 FOR UPDATE OF n`, networkID).
		Scan(&zoneID, &vpcID, &netCIDR, &netGateway, &dhcp4Enabled); err != nil {
		return catalog.LoadBalancer{}, err
	}

	var vipStr string
	err = tx.QueryRow(ctx, `SELECT host(vip) FROM latticeve.load_balancers
		WHERE k3s_cluster_id = $1 AND k3s_service_namespace = $2 AND k3s_service_name = $3 AND state <> 'deleting'
		ORDER BY created_at, id LIMIT 1`, clusterID, serviceNamespace, serviceName).Scan(&vipStr)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return catalog.LoadBalancer{}, err
	}

	if vipStr == "" {
		prefix, pErr := netip.ParsePrefix(netCIDR)
		if pErr != nil || !prefix.Addr().Is4() {
			return catalog.LoadBalancer{}, catalog.ErrInvalidSpecification
		}
		used := make(map[string]struct{})
		if dhcpIP, ok := ovn.DHCPv4ReservedServerIP(prefix, netGateway, dhcp4Enabled); ok {
			used[dhcpIP.String()] = struct{}{}
		}
		if providerNetworkID != "" {
			provUsed := make(map[netip.Addr]struct{})
			if err := collectProviderNetworkUsedIPv4(ctx, tx, providerNetworkID, provUsed); err != nil {
				return catalog.LoadBalancer{}, err
			}
			for addr := range provUsed {
				used[addr.String()] = struct{}{}
			}
		}
		ipRows, err := tx.Query(ctx, `SELECT host(address)
			FROM latticeve.ip_allocations
			WHERE network_id = $1 AND family(address) = 4`, networkID)
		if err != nil {
			return catalog.LoadBalancer{}, err
		}
		for ipRows.Next() {
			var s string
			if err := ipRows.Scan(&s); err != nil {
				ipRows.Close()
				return catalog.LoadBalancer{}, err
			}
			used[s] = struct{}{}
		}
		if err := ipRows.Err(); err != nil {
			ipRows.Close()
			return catalog.LoadBalancer{}, err
		}
		ipRows.Close()

		lbRows, err := tx.Query(ctx, `SELECT host(vip) FROM latticeve.load_balancers
			WHERE network_id = $1 OR ($2 <> '' AND vpc_id = $2::uuid)`,
			networkID, vpcID)
		if err != nil {
			return catalog.LoadBalancer{}, err
		}
		for lbRows.Next() {
			var s string
			if err := lbRows.Scan(&s); err != nil {
				lbRows.Close()
				return catalog.LoadBalancer{}, err
			}
			used[s] = struct{}{}
		}
		if err := lbRows.Err(); err != nil {
			lbRows.Close()
			return catalog.LoadBalancer{}, err
		}
		lbRows.Close()

		var vipAddr netip.Addr
		if hasPNRange {
			if gw, gwErr := netip.ParseAddr(strings.TrimSpace(netGateway)); gwErr == nil && gw.Is4() {
				used[gw.String()] = struct{}{}
			}
			for cur := pnStart; cur.IsValid() && cur.Compare(pnEnd) <= 0; cur = cur.Next() {
				if prefix.Contains(cur) && usableLoadBalancerVIP(cur, prefix) {
					if _, taken := used[cur.String()]; !taken {
						vipAddr = cur
						break
					}
				}
			}
			if !vipAddr.IsValid() {
				return catalog.LoadBalancer{}, catalog.ErrConflict
			}
		} else {
			vipAddr, err = nextFreeLoadBalancerVIP(prefix, netGateway, used)
			if err != nil {
				return catalog.LoadBalancer{}, err
			}
		}
		vipStr = vipAddr.String()
	}

	id, err := newUUID()
	if err != nil {
		return catalog.LoadBalancer{}, err
	}
	var vpcArg any
	if vpcID != "" {
		vpcArg = vpcID
	}
	name := k3sLoadBalancerName(clusterID, serviceNamespace, serviceName, protocol, vipPort)
	created, err := scanLoadBalancer(tx.QueryRow(ctx, `INSERT INTO latticeve.load_balancers
		(id, project_id, zone_id, vpc_id, network_id, k3s_cluster_id, k3s_service_namespace, k3s_service_name, k3s_port_name,
			name, vip, protocol, vip_port, backends)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::inet, $12, $13, $14::jsonb)
		RETURNING `+lbColumns,
		id, projectID, zoneID, vpcArg, networkID, clusterID, serviceNamespace, serviceName, portName,
		name, vipStr, protocol, vipPort, backendsJSON))
	if err != nil {
		return catalog.LoadBalancer{}, mapConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return catalog.LoadBalancer{}, err
	}
	return created, nil
}

func (c *Catalog) PruneK3sClusterLoadBalancers(ctx context.Context, clusterID string, keepIDs []string) error {
	if !catalog.ValidUUID(clusterID) {
		return catalog.ErrInvalidSpecification
	}
	if len(keepIDs) == 0 {
		_, err := c.pool.Exec(ctx, `UPDATE latticeve.load_balancers
			SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE k3s_cluster_id = $1 AND state <> 'deleting'`, clusterID)
		return err
	}
	_, err := c.pool.Exec(ctx, `UPDATE latticeve.load_balancers
		SET state = 'deleting', desired_generation = desired_generation + 1, updated_at = clock_timestamp()
		WHERE k3s_cluster_id = $1 AND state <> 'deleting' AND NOT (id = ANY($2::uuid[]))`, clusterID, keepIDs)
	return err
}
