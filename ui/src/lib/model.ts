import { Activity, Archive, ArrowLeftRight, Bell, Boxes, Building2, Cable, Camera, CircuitBoard, Cloud, Disc, Disc3, FolderKanban, Gauge, GitBranch, Globe, HardDrive, History, KeyRound, KeySquare, Layers3, Lock, Mail, MapPin, Monitor, Network, Router, Scale, Scaling, ScrollText, Server, Share2, Shield, ShieldCheck, SlidersHorizontal, Split, Tags, Users } from '@lucide/svelte';

export const sections = {
  Compute: {
    vms: ['Instances', Monitor, 'Create instance'],
    clusters: ['Kubernetes', Boxes, 'Create cluster'],
    'instance-types': ['Instance types', CircuitBoard, 'Create instance type'],
    'instance-groups': ['Instance groups', Tags, 'Create group'],
    'affinity-groups': ['Affinity groups', Split, 'Create affinity group'],
    'autoscale-groups': ['AutoScale groups', Scaling, 'Create AutoScale group'],
    'ssh-keys': ['SSH keys', KeyRound, 'Create SSH key']
  },
  Storage: {
    volumes: ['Volumes', HardDrive, 'Create volume'],
    'volume-snapshots': ['Volume snapshots', Camera, 'Create volume snapshot'],
    'vm-snapshots': ['Instance snapshots', History, 'Create instance snapshot'],
    backups: ['Backups', Archive, 'Create backup']
  },
  Network: {
    vpcs: ['VPCs', Cloud, 'Create VPC'],
    networks: ['Networks', Network, 'Create network'],
    ports: ['Ports', Cable, 'Create port'],
    'security-groups': ['Security groups', Shield, 'Create security group'],
    'floating-ips': ['Floating IPs', Globe, 'Allocate floating IP'],
    'load-balancers': ['Load balancers', Scale, 'Create load balancer'],
    'port-forwarding': ['Port forwarding', Share2, 'Create rule'],
    'vpn-tunnels': ['Site-to-site VPN', Lock, 'Create VPN tunnel'],
    'bgp-peers': ['BGP peers', GitBranch, 'Add BGP peer'],
    'vpc-peerings': ['VPC peerings', ArrowLeftRight, 'Create peering'],
    'network-profiles': ['Network profiles', Layers3, 'Create profile']
  },
  Images: {
    templates: ['Templates', Disc3, 'Register template'],
    isos: ['ISOs', Disc, 'Register ISO']
  },
  Projects: {
    projects: ['Projects', FolderKanban, 'Create project']
  },
  Infrastructure: {
    zones: ['Zones', MapPin, 'Create zone'],
    hosts: ['Hosts', Server, 'Register host'],
    'storage-pools': ['Storage pools', HardDrive, 'Register pool'],
    'backup-targets': ['Backup targets', Archive, 'Add backup target'],
    'provider-networks': ['Provider networks', Router, 'Register mapping'],
    'agent-ca': ['Agent CAs', ShieldCheck, 'Stage CA']
  },
  Configuration: {
    'oidc-providers': ['SSO / OIDC', SlidersHorizontal, 'Add provider'],
    smtp: ['Email / SMTP', Mail, '']
  },
  Events: {
    events: ['Events', ScrollText, ''],
    alerts: ['Alerts', Bell, 'Create alert'],
    jobs: ['Jobs', Activity, 'Track job'],
    usage: ['Usage', Gauge, 'Capture snapshot']
  },
  Accounts: {
    accounts: ['Tenant accounts', Building2, 'Create account'],
    members: ['Members', Users, 'Assign role'],
    'local-users': ['Local users', Users, 'Create user'],
    invites: ['Invites', Mail, 'Create invite'],
    roles: ['Roles', Shield, ''],
    'api-keys': ['API keys', KeySquare, 'Create API key']
  }
} as const;
export const views = {
  ...sections.Compute,
  ...sections.Storage,
  ...sections.Network,
  ...sections.Images,
  ...sections.Projects,
  ...sections.Infrastructure,
  ...sections.Configuration,
  ...sections.Events,
  ...sections.Accounts
};
export type Kind = keyof typeof views;
export const kinds = Object.keys(views) as Kind[];
export const sectionIcons: Record<keyof typeof sections, typeof Monitor> = {
  Compute: Monitor,
  Storage: HardDrive,
  Network: Network,
  Images: Disc3,
  Projects: FolderKanban,
  Infrastructure: Server,
  Configuration: SlidersHorizontal,
  Events: Activity,
  Accounts: Users
};
export const systemOnlyKinds = new Set<Kind>(['hosts', 'zones', 'storage-pools', 'backup-targets', 'provider-networks', 'agent-ca', 'accounts', 'oidc-providers', 'local-users', 'smtp', 'alerts']);
export const hiddenNavKinds = new Set<Kind>(['network-profiles']);
export const teamAccessKinds: Kind[] = ['members', 'local-users', 'invites', 'roles'];
export const nestedNetworkKinds = new Set<Kind>(['ports', 'port-forwarding', 'vpn-tunnels', 'bgp-peers', 'vpc-peerings']);
export const networkParentKind: Partial<Record<Kind, Kind>> = {
  ports: 'networks',
  'port-forwarding': 'floating-ips',
  'vpc-peerings': 'vpcs',
  'vpn-tunnels': 'vpcs',
  'bgp-peers': 'vpcs'
};
export function sectionOf(kind?: Kind): keyof typeof sections | undefined {
  if (!kind) return undefined;
  for (const [group, items] of Object.entries(sections) as [keyof typeof sections, Record<string, unknown>][]) {
    if (kind in items) return group;
  }
  return undefined;
}
export type Row = Record<string, any>;
export type Data = Record<Kind, Row[]>;
export type Scope = { projectID: string; zoneID: string; accountID: string; networkID: string; memberScope: 'project' | 'account' };
export type Action = 'create' | 'create-global' | 'account' | 'start' | 'stop' | 'delete' | 'join' | 'enrollment' | 'import' | 'create-template' | 'eject-iso' | 'scale' | 'kubeconfig' | 'allocate' | 'add-rule' | 'attach-sg' | 'associate' | 'disassociate' | 'add-route' | 'update-backends' | 'accept-invite' | 'acknowledge' | 'resolve' | 'attach' | 'detach' | 'resize' | 'revert' | 'enable' | 'disable' | 'promote' | 'retire' | 'revoke' | 'edit' | 'track';
export type RequestAction = (action: Action, rows?: Row[], prefill?: Record<string, string>) => void;
export const projectKinds: Kind[] = ['vpcs', 'vms', 'clusters', 'instance-groups', 'affinity-groups', 'autoscale-groups', 'ssh-keys', 'volumes', 'volume-snapshots', 'vm-snapshots', 'backups', 'isos', 'networks', 'ports', 'security-groups', 'floating-ips', 'load-balancers', 'port-forwarding', 'vpn-tunnels', 'bgp-peers', 'vpc-peerings', 'members', 'invites', 'jobs', 'events', 'usage'];
export const zoneKinds: Kind[] = ['hosts', 'provider-networks', 'storage-pools'];
export const keyOf = (row: Row): string => row.id ?? row.fingerprint;
export const nameOf = (row: Row): string => row.name ?? row.title ?? row.address ?? row.email ?? row.subject ?? row.mac_address ?? row.action ?? keyOf(row);
export const title = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).replaceAll('_', ' ');
export const templateState = (row: Row): string => row.state === 'preparing' ? (row.importing ? 'importing' : 'awaiting_upload') : String(row.state ?? '');
export function bytes(n: number): string {
  if (!Number.isFinite(n)) return '—';
  const i = n > 0 ? Math.min(5, Math.floor(Math.log2(n) / 10)) : 0;
  return `${+(n / 1024 ** i).toFixed(2)} ${['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'][i]}`;
}
const date = new Intl.DateTimeFormat('en-GB', { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
export const time = (iso: string) => iso ? date.format(new Date(iso)) : '—';
export function tone(s: string) {
  switch (s) {
    case 'ready': case 'running': case 'active': case 'enabled': case 'succeeded': case 'resolved': case 'available': case 'attached': return 'success';
    case 'error': case 'failed': case 'unreachable': case 'critical': case 'degraded': case 'not_ready': case 'not_joined': case 'unhealthy': return 'danger';
    case 'maintenance': case 'retiring': case 'deleting': case 'open': case 'warning': case 'down': case 'awaiting_upload': case 'cordoned': case 'orphaned': case 'replacing': case 'unknown': return 'warning';
    case 'importing': return 'pending';
    case 'disabled': case 'stopped': case 'deleted': case 'retired': case 'revoked': return 'neutral';
    case 'system_admin': case 'account_admin': case 'project_admin': return 'pending';
    case 'project_operator': return 'success';
    case 'system_reader': case 'account_reader': case 'project_reader': return 'neutral';
    default: return 'pending';
  }
}
