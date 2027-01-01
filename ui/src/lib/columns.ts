import type { components } from './schema';
import { bytes, keyOf, nameOf, time, title, type Data, type Kind, type Row } from './model';

type Schemas = components['schemas'];
type Resources = {
  vms: 'VM'; clusters: 'K3sCluster'; 'instance-groups': 'InstanceGroup'; 'affinity-groups': 'AffinityGroup'; 'autoscale-groups': 'AutoScaleGroup'; 'ssh-keys': 'SSHKey';
  volumes: 'Volume'; 'volume-snapshots': 'VolumeSnapshot'; 'vm-snapshots': 'VMSnapshot'; backups: 'Backup';
  hosts: 'Host'; templates: 'Template'; isos: 'ISO'; 'instance-types': 'InstanceType';
  networks: 'Network'; ports: 'Port'; vpcs: 'VPC'; 'vpc-peerings': 'VPCPeering'; 'load-balancers': 'LoadBalancer';
  'security-groups': 'SecurityGroup'; 'floating-ips': 'FloatingIP';
  'port-forwarding': 'PortForwardingRule'; 'vpn-tunnels': 'VPNTunnel'; 'bgp-peers': 'BGPPeer'; usage: 'UsageRecord';
  'provider-networks': 'ProviderNetwork';
  'network-profiles': 'NetworkProfile'; 'storage-pools': 'StoragePool'; 'backup-targets': 'BackupTarget';
  accounts: 'Account'; projects: 'Project';
  members: 'Member'; invites: 'Invite'; roles: 'Member'; 'api-keys': 'APIKey'; 'oidc-providers': 'OIDCProvider'; 'local-users': 'LocalUser'; smtp: 'SMTPSettings';
  zones: 'Zone'; 'agent-ca': 'AgentCARecord'; jobs: 'Job'; events: 'Event'; alerts: 'Alert';
};

export type Field = {
  key: string;
  label: string;
  format?: 'state' | 'bytes' | 'number' | 'percent' | 'date' | 'id' | 'address' | 'mono' | 'enum' | 'role' | 'boolean' | 'list';
  reference?: Kind;
  defaultHidden?: boolean;
};

const name = { key: 'name', label: 'Name' } as const;
const state = { key: 'state', label: 'State', format: 'state' } as const;
const cpus = { key: 'cpus', label: 'CPUs', format: 'number' } as const;
const memory = { key: 'memory_bytes', label: 'Memory', format: 'bytes' } as const;
const disk = { key: 'root_disk_bytes', label: 'Root disk', format: 'bytes' } as const;
const runtime = { key: 'runtime', label: 'Runtime' } as const;
const network = { key: 'network_id', label: 'Network', format: 'id', reference: 'networks' } as const;
const ipv4Addresses = [
  { key: 'ipv4_cidr', label: 'IPv4 CIDR', format: 'address' },
  { key: 'ipv4_gateway', label: 'IPv4 gateway', format: 'address' }
] as const;
const ipv6Addresses = [
  { key: 'ipv6_prefix', label: 'IPv6 prefix', format: 'address', defaultHidden: true },
  { key: 'ipv6_gateway', label: 'IPv6 gateway', format: 'address', defaultHidden: true }
] as const;
const created = { key: 'created_at', label: 'Created', format: 'date' } as const;
const updated = { key: 'updated_at', label: 'Updated', format: 'date' } as const;

// First field is the inspect button; the resource key is always available alongside it.
export const columns: Record<Kind, Field[]> = {
  vms: [name, state, { key: 'ip_addresses', label: 'IP addresses', format: 'list' },
    { key: 'floating_ips', label: 'Floating IPs', format: 'list' },
    { key: 'host_id', label: 'Host', format: 'id', reference: 'hosts' },
    { key: 'k3s_cluster_id', label: 'Cluster', format: 'id', reference: 'clusters', defaultHidden: true },
    cpus, memory, { key: 'cpu_percent', label: 'CPU %', format: 'percent', defaultHidden: true },
    { ...disk, defaultHidden: true },
    { key: 'storage_pool_id', label: 'Storage pool', format: 'id', reference: 'storage-pools', defaultHidden: true },
    runtime,
    { key: 'template_id', label: 'Template', format: 'id', reference: 'templates', defaultHidden: true },
    { key: 'iso_id', label: 'Boot ISO', format: 'id', reference: 'isos', defaultHidden: true },
    { key: 'offering_id', label: 'Instance type', format: 'id', reference: 'instance-types', defaultHidden: true }, created],
  clusters: [name, state, { key: 'k3s_version', label: 'K3s version', format: 'mono' }, network,
    { key: 'architecture', label: 'Arch', format: 'mono' },
    { key: 'control_plane_count', label: 'Control plane', format: 'number' },
    { key: 'worker_count', label: 'Workers', format: 'number' },
    { key: 'autoscale_enabled', label: 'Autoscale', format: 'boolean' },
    runtime,
    { key: 'storage_pool_id', label: 'Storage pool', format: 'id', reference: 'storage-pools', defaultHidden: true },
    { key: 'min_workers', label: 'Min workers', format: 'number', defaultHidden: true },
    { key: 'max_workers', label: 'Max workers', format: 'number', defaultHidden: true },
    { key: 'last_scale_reason', label: 'Last scale', defaultHidden: true },
    { key: 'cni', label: 'CNI', defaultHidden: true },
    { key: 'api_endpoint', label: 'API endpoint', format: 'address', defaultHidden: true }, created],
  'ssh-keys': [name, { key: 'fingerprint', label: 'Fingerprint', format: 'mono' }, created],
  'instance-groups': [name, { key: 'vm_ids', label: 'Instances', format: 'list' }, { key: 'description', label: 'Description' }, updated],
  'affinity-groups': [name, { key: 'type', label: 'Policy', format: 'enum' }, { key: 'vm_ids', label: 'Instances', format: 'list' }, { key: 'description', label: 'Description', defaultHidden: true }, updated],
  'autoscale-groups': [name, state,
    { key: 'current_members', label: 'Current', format: 'number' },
    { key: 'desired_members', label: 'Desired', format: 'number' },
    { key: 'min_members', label: 'Min', format: 'number' }, { key: 'max_members', label: 'Max', format: 'number' },
    { key: 'last_avg_cpu_percent', label: 'Avg CPU %', format: 'percent' },
    { key: 'last_scale_action', label: 'Last action', format: 'enum', defaultHidden: true },
    { key: 'storage_pool_id', label: 'Storage pool', format: 'id', reference: 'storage-pools', defaultHidden: true },
    { key: 'template_id', label: 'Template', format: 'id', reference: 'templates', defaultHidden: true },
    { key: 'offering_id', label: 'Instance type', format: 'id', reference: 'instance-types', defaultHidden: true }, updated],
  isos: [name, state, { key: 'architecture', label: 'Arch', format: 'mono' }, { key: 'os_type', label: 'OS' },
    { key: 'bootable', label: 'Bootable', format: 'boolean' },
    { key: 'stored', label: 'Secondary storage', format: 'boolean' },
    { key: 'size_bytes', label: 'Size', format: 'bytes' },
    { key: 'attached_vm_id', label: 'Attached instance', format: 'id', reference: 'vms', defaultHidden: true },
    { key: 'url', label: 'URL', format: 'address', defaultHidden: true }, updated],
  volumes: [name, state, { key: 'size_bytes', label: 'Size', format: 'bytes' }, { key: 'format', label: 'Format', format: 'mono' },
    { key: 'attached_vm_id', label: 'Attached instance', format: 'id', reference: 'vms' },
    { key: 'device_name', label: 'Device', format: 'mono' },
    { key: 'zone_id', label: 'Zone', format: 'id', reference: 'zones', defaultHidden: true },
    { key: 'storage_pool_id', label: 'Storage pool', format: 'id', reference: 'storage-pools', defaultHidden: true }, updated],
  'volume-snapshots': [name, state, { key: 'volume_id', label: 'Volume', format: 'id', reference: 'volumes' },
    { key: 'size_bytes', label: 'Size', format: 'bytes' }, { key: 'description', label: 'Description', defaultHidden: true }, created],
  'vm-snapshots': [name, state, { key: 'vm_id', label: 'Instance', format: 'id', reference: 'vms' },
    { key: 'size_bytes', label: 'Size', format: 'bytes' },
    { key: 'include_memory', label: 'Memory', format: 'boolean' },
    { key: 'quiesce', label: 'Quiesce', format: 'boolean', defaultHidden: true }, created],
  backups: [name, state, { key: 'source_type', label: 'Source', format: 'enum' },
    { key: 'source_name', label: 'Resource' },
    { key: 'size_bytes', label: 'Size', format: 'bytes' },
    { key: 'backup_target_id', label: 'Target', format: 'id', reference: 'backup-targets' }, created],
  hosts: [name, state, { key: 'management_address', label: 'Management IP', format: 'address' }, cpus,
    { key: 'cpu_percent', label: 'CPU %', format: 'percent' },
    memory,
    { key: 'memory_used_bytes', label: 'Memory used', format: 'bytes' },
    { key: 'load_1m', label: 'Load (1m)', format: 'number' },
    { key: 'architecture', label: 'Arch', format: 'mono' }, { key: 'kvm_available', label: 'KVM', format: 'boolean' },
    { key: 'last_heartbeat_at', label: 'Last heartbeat', format: 'date' }],
  templates: [name, state, { key: 'project_id', label: 'Project', format: 'id', reference: 'projects' },
    { key: 'architecture', label: 'Arch', format: 'mono' },
    { key: 'os_type', label: 'OS' }, { key: 'format', label: 'Format', format: 'mono' },
    { key: 'minimum_cpus', label: 'Min. CPUs', format: 'number' },
    { key: 'minimum_memory_bytes', label: 'Min. memory', format: 'bytes' },
    { key: 'raw_size_bytes', label: 'Raw size', format: 'bytes' },
    { key: 'source_vm_id', label: 'Source VM', format: 'id', reference: 'vms', defaultHidden: true }, updated],
  'instance-types': [name, state, { key: 'project_id', label: 'Project', format: 'id', reference: 'projects' }, cpus, memory, disk, created],
  networks: [name, state, { key: 'topology', label: 'Topology', format: 'enum' },
    { key: 'zone_id', label: 'Zone', format: 'id', reference: 'zones' },
    { key: 'vpc_id', label: 'VPC', format: 'id', reference: 'vpcs' }, ...ipv4Addresses, ...ipv6Addresses,
    { key: 'dhcp4_enabled', label: 'DHCPv4', format: 'boolean' },
    { key: 'dhcp6_enabled', label: 'DHCPv6', format: 'boolean', defaultHidden: true },
    { key: 'ra_enabled', label: 'IPv6 RA', format: 'boolean', defaultHidden: true },
    { key: 'offering_id', label: 'Legacy profile', format: 'id', reference: 'network-profiles', defaultHidden: true },
    { key: 'provider_network_id', label: 'Provider network', format: 'id', reference: 'provider-networks', defaultHidden: true },
    { key: 'external_provider_network_id', label: 'External provider', format: 'id', reference: 'provider-networks', defaultHidden: true },
    { key: 'snat_ip', label: 'SNAT IP', format: 'address' }],
  vpcs: [name, state, { key: 'cidr', label: 'CIDR', format: 'address' },
    { key: 'zone_id', label: 'Zone', format: 'id', reference: 'zones' },
    { key: 'external_provider_network_id', label: 'External provider', format: 'id', reference: 'provider-networks' },
    { key: 'snat_ip', label: 'SNAT IP', format: 'address' }, updated],
  'vpc-peerings': [name, state, { key: 'vpc_a_id', label: 'VPC A', format: 'id', reference: 'vpcs' },
    { key: 'vpc_b_id', label: 'VPC B', format: 'id', reference: 'vpcs' },
    { key: 'transit_cidr', label: 'Transit CIDR', format: 'address' }, updated],
  'load-balancers': [name, state, { key: 'vpc_id', label: 'VPC', format: 'id', reference: 'vpcs' },
    { key: 'vip', label: 'VIP', format: 'address' }, { key: 'protocol', label: 'Protocol' },
    { key: 'vip_port', label: 'Port', format: 'number' }, updated],
  'port-forwarding': [name, state, { key: 'floating_ip_id', label: 'Floating IP', format: 'id', reference: 'floating-ips' },
    { key: 'protocol', label: 'Protocol' }, { key: 'public_port', label: 'Public port', format: 'number' },
    { key: 'target_ip', label: 'Target IP', format: 'address' }, { key: 'private_port', label: 'Private port', format: 'number' }, created],
  'vpn-tunnels': [name, state, { key: 'vpc_id', label: 'VPC', format: 'id', reference: 'vpcs' },
    { key: 'protocol', label: 'Protocol' }, { key: 'peer_gateway_ip', label: 'Peer gateway', format: 'address' },
    { key: 'peer_cidr', label: 'Peer CIDR', format: 'address' }, { key: 'has_psk', label: 'PSK', format: 'boolean' }, updated],
  'bgp-peers': [name, state, { key: 'vpc_id', label: 'VPC', format: 'id', reference: 'vpcs' },
    { key: 'local_asn', label: 'Local ASN', format: 'number' }, { key: 'peer_asn', label: 'Peer ASN', format: 'number' },
    { key: 'peer_ip', label: 'Peer IP', format: 'address' }, { key: 'advertise_subnets', label: 'Advertise', format: 'boolean' }, updated],
  usage: [{ key: 'resource_type', label: 'Resource', format: 'mono' }, { key: 'metric', label: 'Metric', format: 'enum' },
    { key: 'quantity', label: 'Quantity', format: 'number' }, { key: 'unit', label: 'Unit' },
    { key: 'period_end', label: 'Captured', format: 'date' }],
  ports: [{ key: 'mac_address', label: 'MAC address', format: 'address' }, state,
    { key: 'ip_addresses', label: 'IP addresses', format: 'list' },
    { key: 'floating_ip', label: 'Floating IP', format: 'address' },
    { key: 'owner_type', label: 'Owner type', format: 'enum' },
    { key: 'owner_id', label: 'Owner', format: 'id', reference: 'vms' }, network, created],
  'security-groups': [name, state, { key: 'description', label: 'Description' }, updated],
  'floating-ips': [{ key: 'address', label: 'Floating IP', format: 'address' }, state,
    { key: 'port_id', label: 'Associated to', format: 'id', reference: 'ports' },
    { key: 'fixed_ip', label: 'Fixed IP', format: 'address' }, network,
    { key: 'provider_network_id', label: 'Provider network', format: 'id', reference: 'provider-networks', defaultHidden: true },
    { key: 'zone_id', label: 'Zone', format: 'id', reference: 'zones', defaultHidden: true }, updated],
  'provider-networks': [name, state, { key: 'physical_network', label: 'Physical network' },
    { key: 'vlan_id', label: 'VLAN', format: 'number' }, { key: 'mtu', label: 'MTU', format: 'number' },
    ...ipv4Addresses,
    { key: 'ipv4_allocation_start', label: 'Pool start', format: 'address' },
    { key: 'ipv4_allocation_end', label: 'Pool end', format: 'address' },
    ...ipv6Addresses],
  'network-profiles': [name, state, { key: 'project_id', label: 'Project', format: 'id', reference: 'projects' },
    { key: 'topology', label: 'Topology' },
    { key: 'ipv4_enabled', label: 'IPv4', format: 'boolean' }, { key: 'ipv6_enabled', label: 'IPv6', format: 'boolean' },
    { key: 'dhcp4_enabled', label: 'DHCPv4', format: 'boolean' }, { key: 'dhcp6_enabled', label: 'DHCPv6', format: 'boolean' },
    { key: 'ra_enabled', label: 'RA', format: 'boolean' }],
  'storage-pools': [name, state, { key: 'backend', label: 'Backend' },
    { key: 'capacity_bytes', label: 'Capacity', format: 'bytes' }, { key: 'available_bytes', label: 'Available', format: 'bytes' },
    { key: 'reserved_bytes', label: 'Reserved', format: 'bytes', defaultHidden: true }, { key: 'shared', label: 'Shared', format: 'boolean' },
    { key: 'last_reported_at', label: 'Last report', format: 'date', defaultHidden: true }],
  'backup-targets': [name, { key: 'kind', label: 'Kind', format: 'enum' },
    { key: 'is_default', label: 'Default', format: 'boolean' },
    { key: 'enabled', label: 'Enabled', format: 'boolean' },
    { key: 'last_test_ok', label: 'Last test', format: 'boolean' }, updated],
  accounts: [name, state, { key: 'id', label: 'Account ID', format: 'id', defaultHidden: true }, created],
  projects: [name, state, { key: 'account_id', label: 'Account', format: 'id', reference: 'accounts' }, created],
  members: [{ key: 'subject', label: 'Subject' }, { key: 'role', label: 'Role', format: 'role' },
    { key: 'principal_type', label: 'Principal', format: 'enum' }, { key: 'issuer', label: 'Issuer', format: 'address' }],
  invites: [{ key: 'email', label: 'Email' }, state, { key: 'role', label: 'Role', format: 'role' },
    { key: 'scope', label: 'Scope', format: 'enum' }, { key: 'expires_at', label: 'Expires', format: 'date' },
    { key: 'invited_by_subject', label: 'Invited by' }],
  roles: [{ key: 'role', label: 'Role', format: 'role' }],
  'api-keys': [name, state, { key: 'key_prefix', label: 'Prefix', format: 'mono' },
    { key: 'last_used_at', label: 'Last used', format: 'date' },
    { key: 'expires_at', label: 'Expires', format: 'date' }, created],
  'oidc-providers': [{ key: 'display_name', label: 'Provider' }, { key: 'preset', label: 'Preset', format: 'enum' },
    { key: 'issuer', label: 'Issuer', format: 'address' }, { key: 'client_id', label: 'Client ID', format: 'mono' },
    { key: 'enabled', label: 'Enabled', format: 'boolean' }, updated],
  'local-users': [{ key: 'username', label: 'Username', format: 'mono' }, { key: 'display_name', label: 'Name' },
    { key: 'email', label: 'Email' }, { key: 'system_role', label: 'System role', format: 'role' }, state,
    { key: 'last_login_at', label: 'Last login', format: 'date' }, created],
  smtp: [],
  zones: [name, state, { key: 'description', label: 'Description' }, created],
  'agent-ca': [{ key: 'fingerprint', label: 'Fingerprint', format: 'id' }, state,
    { key: 'not_after', label: 'Expires', format: 'date' }, created, updated],
  events: [{ key: 'action', label: 'Action', format: 'enum' }, { key: 'level', label: 'Level', format: 'state' },
    { key: 'category', label: 'Category', format: 'enum' }, { key: 'resource_type', label: 'Resource', format: 'mono' },
    { key: 'resource_id', label: 'Target ID', format: 'id', defaultHidden: true },
    { key: 'actor_subject', label: 'Actor' }, { key: 'message', label: 'Detail' }, created],
  alerts: [{ key: 'title', label: 'Title' }, state, { key: 'severity', label: 'Severity', format: 'state' },
    { key: 'category', label: 'Category', format: 'enum' }, { key: 'zone_id', label: 'Zone', format: 'id', reference: 'zones' },
    { key: 'acknowledged_by', label: 'Acknowledged by', defaultHidden: true }, updated],
  jobs: [{ key: 'id', label: 'Job ID', format: 'id' }, { key: 'status', label: 'Status', format: 'state' },
    { key: 'action', label: 'Action', format: 'enum' }, { key: 'resource_id', label: 'VM', format: 'id', reference: 'vms' },
    { key: 'attempts', label: 'Attempts', format: 'number' }, created, updated]
} satisfies { [K in Kind]: (Field & { key: keyof Schemas[Resources[K]] })[] };

type References = Partial<Record<Kind, Map<string, string>>>;

export function references(fields: Field[], data: Data) {
  const names: References = {};
  for (const { reference } of fields) {
    if (!reference || names[reference]) continue;
    const index = new Map<string, string>();
    for (const item of data[reference]) index.set(keyOf(item), nameOf(item));
    names[reference] = index;
  }
  return names;
}

export function referencedName(field: Field, row: Row, names: References, data?: Data) {
  if (field.key === 'owner_id' && row.owner_type !== 'vm') return;
  if (field.key === 'port_id' && field.reference === 'ports' && data) {
    if (row.port_id || row.fixed_ip) {
      const vm = (data.vms ?? []).find(v =>
        (row.address && (v.floating_ips ?? []).includes(row.address)) ||
        (row.fixed_ip && (v.ip_addresses ?? []).some((ip: string) => ip.split('/')[0] === row.fixed_ip))
      );
      if (vm) return nameOf(vm);
      const port = (data.ports ?? []).find(p => p.id === row.port_id);
      if (port?.owner_type === 'vm' || port?.owner_type === 'k3s_node') {
        const ownerVM = (data.vms ?? []).find(v => v.id === port.owner_id);
        if (ownerVM) return nameOf(ownerVM);
      }
      if (port?.owner_type === 'load_balancer') {
        const ownerLB = (data['load-balancers'] ?? []).find(lb => lb.id === port.owner_id);
        if (ownerLB) return nameOf(ownerLB);
      }
    }
    if (!row.port_id) {
      const pfCount = (data['port-forwarding'] ?? []).filter(r => r.floating_ip_id === row.id).length;
      if (pfCount > 0) return `Port forwarding (${pfCount} ${pfCount === 1 ? 'rule' : 'rules'})`;
    }
  }
  const name = field.reference ? names[field.reference]?.get(row[field.key]) : undefined;
  if (!name && field.key === 'k3s_cluster_id' && row.k3s_cluster_name) return row.k3s_cluster_name;
  return name;
}

export function shortKey(id: string) {
  return id.length > 16 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id;
}

export function display(field: Field, row: Row): string {
  const value = row[field.key];
  if (value == null || value === '') return '—';
  switch (field.format) {
    case 'id': return shortKey(value);
    case 'bytes': return bytes(value);
    case 'date': return time(value);
    case 'boolean': return value ? 'Yes' : 'No';
    case 'list': return Array.isArray(value) && value.length ? value.join(', ') : '—';
    case 'enum': return value === 'vm' ? 'VM' : title(value);
    case 'role': return title(value);
    case 'number': {
      if (field.key === 'attempts') return `${value} / ${row.max_attempts}`;
      if (field.key === 'load_1m') {
        const n = Number(value);
        return Number.isFinite(n) ? n.toFixed(2) : String(value);
      }
      return String(value);
    }
    case 'percent': {
      const n = Number(value);
      return Number.isFinite(n) ? `${n.toFixed(1)}%` : String(value);
    }
    default: return String(value);
  }
}
