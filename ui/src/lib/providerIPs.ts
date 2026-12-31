import ipaddr from 'ipaddr.js';
import type { Data, Row } from './model';

export type PoolIPUsage = {
  id: string;
  address: string;
  usage: string;
  resourceName: string;
  resourceKind: 'vpcs' | 'networks' | 'load-balancers' | 'vms' | 'clusters';
  resourceID: string;
  providerNetworkID: string;
  providerNetworkName: string;
  zoneID: string;
  state: string;
  detail?: string;
};

export function ipv4Int(addr: string): number {
  const octets = ipaddr.IPv4.parse(addr).octets;
  return (((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
}

export function ipv4PoolSize(pn: Row): number {
  if (pn.ipv4_allocation_start && pn.ipv4_allocation_end &&
    ipaddr.IPv4.isValidFourPartDecimal(pn.ipv4_allocation_start) &&
    ipaddr.IPv4.isValidFourPartDecimal(pn.ipv4_allocation_end)) {
    const start = ipv4Int(pn.ipv4_allocation_start);
    const end = ipv4Int(pn.ipv4_allocation_end);
    return end >= start ? end - start + 1 : 0;
  }
  if (pn.ipv4_cidr && ipaddr.IPv4.isValidCIDRFourPartDecimal(pn.ipv4_cidr)) {
    const [, prefix] = ipaddr.IPv4.parseCIDR(pn.ipv4_cidr);
    return prefix <= 30 ? Math.max(0, 2 ** (32 - prefix) - 2) : 0;
  }
  return 0;
}

function ipMatchesRange(ip: string, cidr?: string, start?: string, end?: string): boolean {
  if (!ipaddr.IPv4.isValidFourPartDecimal(ip)) return false;
  if (start && end && ipaddr.IPv4.isValidFourPartDecimal(start) && ipaddr.IPv4.isValidFourPartDecimal(end)) {
    const n = ipv4Int(ip);
    if (n >= ipv4Int(start) && n <= ipv4Int(end)) return true;
  }
  if (cidr && ipaddr.IPv4.isValidCIDRFourPartDecimal(cidr)) {
    try {
      const parsed = ipaddr.IPv4.parse(ip);
      const parsedCIDR = ipaddr.IPv4.parseCIDR(cidr);
      if (parsed.match(parsedCIDR)) return true;
    } catch { /* ignore invalid cidr */ }
  }
  return false;
}

export function otherPoolIPUsages(data: Data, zoneID = ''): PoolIPUsage[] {
  const providerNetworks = data['provider-networks'] ?? [];
  const pnByID = new Map(providerNetworks.map(pn => [pn.id as string, pn]));
  const networksByID = new Map((data.networks ?? []).map(n => [n.id as string, n]));
  const providerBoundNetworks = (data.networks ?? []).filter(n => !!n.provider_network_id && n.state !== 'deleting');

  const matchProvider = (ip: string, preferredPNID?: string, preferredZoneID?: string): Row | undefined => {
    if (preferredPNID && pnByID.has(preferredPNID)) return pnByID.get(preferredPNID);
    return providerNetworks.find(pn =>
      (!preferredZoneID || pn.zone_id === preferredZoneID) &&
      ipMatchesRange(ip, pn.ipv4_cidr, pn.ipv4_allocation_start, pn.ipv4_allocation_end)
    );
  };

  const fipAddresses = new Set(
    (data['floating-ips'] ?? [])
      .filter(f => f.state !== 'deleting' && f.address)
      .map(f => String(f.address))
  );

  const items: PoolIPUsage[] = [];
  const seenKeys = new Set<string>();

  // 1. VPC SNAT IPs
  for (const vpc of data.vpcs ?? []) {
    if (!vpc.snat_ip || vpc.state === 'deleting') continue;
    if (zoneID && vpc.zone_id && vpc.zone_id !== zoneID) continue;
    const pn = matchProvider(vpc.snat_ip, vpc.external_provider_network_id, vpc.zone_id);
    const key = `vpc:${vpc.id}:${vpc.snat_ip}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    items.push({
      id: key,
      address: vpc.snat_ip,
      usage: 'VPC SNAT',
      resourceName: vpc.name,
      resourceKind: 'vpcs',
      resourceID: vpc.id,
      providerNetworkID: pn?.id ?? vpc.external_provider_network_id ?? '',
      providerNetworkName: pn?.name ?? '',
      zoneID: vpc.zone_id ?? pn?.zone_id ?? '',
      state: vpc.state,
      detail: vpc.cidr || undefined
    });
  }

  // 2. Non-VPC routed network SNAT IPs
  for (const net of data.networks ?? []) {
    if (!net.snat_ip || net.state === 'deleting') continue;
    if (zoneID && net.zone_id && net.zone_id !== zoneID) continue;
    const pn = matchProvider(net.snat_ip, net.external_provider_network_id, net.zone_id);
    const key = `net:${net.id}:${net.snat_ip}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    items.push({
      id: key,
      address: net.snat_ip,
      usage: 'Network SNAT',
      resourceName: net.name,
      resourceKind: 'networks',
      resourceID: net.id,
      providerNetworkID: pn?.id ?? net.external_provider_network_id ?? '',
      providerNetworkName: pn?.name ?? '',
      zoneID: net.zone_id ?? pn?.zone_id ?? '',
      state: net.state,
      detail: net.ipv4_cidr || undefined
    });
  }

  // 3. Load balancer VIPs on provider networks (grouped by VIP so multi-port K3s services appear once)
  const lbByVIP = new Map<string, {
    lb: Row;
    ports: string[];
    pn?: Row;
    net?: Row;
  }>();
  for (const lb of data['load-balancers'] ?? []) {
    if (!lb.vip || lb.state === 'deleting') continue;
    if (zoneID && lb.zone_id && lb.zone_id !== zoneID) continue;
    const net = lb.network_id ? networksByID.get(lb.network_id) : undefined;
    const pn = matchProvider(lb.vip, net?.provider_network_id, lb.zone_id);
    const onProviderNet = !!net?.provider_network_id || !!pn;
    if (!onProviderNet) continue;

    const existing = lbByVIP.get(lb.vip);
    const portSpec = `${lb.protocol}/${lb.vip_port}`;
    if (existing) {
      if (!existing.ports.includes(portSpec)) existing.ports.push(portSpec);
    } else {
      lbByVIP.set(lb.vip, { lb, ports: [portSpec], pn, net });
    }
  }
  for (const [vip, entry] of lbByVIP) {
    const { lb, ports, pn, net } = entry;
    const isK3s = !!lb.k3s_cluster_id;
    const svcName = lb.k3s_service_name
      ? `${lb.k3s_service_namespace ? `${lb.k3s_service_namespace}/` : ''}${lb.k3s_service_name}`
      : lb.name;
    items.push({
      id: `lb:${vip}:${lb.id}`,
      address: vip,
      usage: isK3s ? 'K3s LoadBalancer' : 'Load balancer VIP',
      resourceName: svcName,
      resourceKind: isK3s ? 'clusters' : 'load-balancers',
      resourceID: isK3s ? lb.k3s_cluster_id : lb.id,
      providerNetworkID: pn?.id ?? net?.provider_network_id ?? '',
      providerNetworkName: pn?.name ?? net?.name ?? '',
      zoneID: lb.zone_id ?? pn?.zone_id ?? '',
      state: lb.state,
      detail: ports.join(', ')
    });
  }

  // 4. Provider-L2 VM / K3s node IPs (excluding addresses already tracked as Floating IPs)
  for (const vm of data.vms ?? []) {
    if (vm.state === 'deleted' || vm.state === 'deleting') continue;
    for (const rawIP of (vm.ip_addresses ?? []) as string[]) {
      const ip = rawIP.split('/')[0];
      if (!ip || fipAddresses.has(ip) || !ipaddr.IPv4.isValidFourPartDecimal(ip)) continue;
      const pn = matchProvider(ip, undefined, zoneID || undefined);
      const net = !pn
        ? providerBoundNetworks.find(n => (!zoneID || n.zone_id === zoneID) && ipMatchesRange(ip, n.ipv4_cidr))
        : undefined;
      if (!pn && !net) continue;
      if (zoneID && (pn?.zone_id ?? net?.zone_id) && (pn?.zone_id ?? net?.zone_id) !== zoneID) continue;
      const key = `vm:${vm.id}:${ip}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      items.push({
        id: key,
        address: ip,
        usage: vm.k3s_cluster_id ? 'K3s node' : 'VM (provider L2)',
        resourceName: vm.name,
        resourceKind: 'vms',
        resourceID: vm.id,
        providerNetworkID: pn?.id ?? net?.provider_network_id ?? '',
        providerNetworkName: pn?.name ?? net?.name ?? '',
        zoneID: pn?.zone_id ?? net?.zone_id ?? '',
        state: vm.state,
        detail: vm.k3s_cluster_name || undefined
      });
    }
  }

  items.sort((a, b) => {
    const aValid = ipaddr.IPv4.isValidFourPartDecimal(a.address);
    const bValid = ipaddr.IPv4.isValidFourPartDecimal(b.address);
    if (aValid && bValid) return ipv4Int(a.address) - ipv4Int(b.address);
    return a.address.localeCompare(b.address);
  });

  return items;
}

export function countUsedProviderIPs(data: Data, zoneID = ''): number {
  const unique = new Set<string>();
  for (const fip of data['floating-ips'] ?? []) {
    if (fip.state === 'deleting' || !fip.address) continue;
    if (zoneID && fip.zone_id && fip.zone_id !== zoneID) continue;
    unique.add(String(fip.address));
  }
  for (const item of otherPoolIPUsages(data, zoneID)) {
    unique.add(item.address);
  }
  return unique.size;
}
