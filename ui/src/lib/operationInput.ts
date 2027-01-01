import ipaddr from 'ipaddr.js';
  import { validateSubnet } from './vpcAddressing';
  import { bytes, title, type Action, type Data, type Kind, type Row } from './model';
  import { schemas } from './operationSchemas';
  import { roleLabel } from './roles';
  import type { operations } from './schema';
  import type { Field, Rule, Values } from './operationFields';

export function vpcCIDROverlapWarning(values: Values, vpcs: Row[]): string | undefined {
  const raw = values.cidr?.trim();
  if (!raw || !ipaddr.IPv4.isValidCIDRFourPartDecimal(raw)) return;
  const [addrA, bitsA] = ipaddr.IPv4.parseCIDR(raw);
  const matches = vpcs.filter(v => {
    if (v.state === 'deleting') return false;
    if (values.zone_id && v.zone_id !== values.zone_id) return false;
    if (!v.cidr || !ipaddr.IPv4.isValidCIDRFourPartDecimal(v.cidr)) return false;
    const [addrB, bitsB] = ipaddr.IPv4.parseCIDR(v.cidr);
    return addrA.match(addrB, Math.min(bitsA, bitsB));
  });
  if (!matches.length) return;
  const list = matches.map(v => `${v.name} (${v.cidr})`).join(', ');
  return `Overlaps existing VPC ${list} in this zone. Allowed for isolated VPCs, but overlapping VPCs cannot be peered later.`;
}

export const units: Record<string, number> = { GiB: 2 ** 30, MiB: 2 ** 20, TiB: 2 ** 40, B: 1 };
export type Choice = { value: string; label: string };
const uuid = /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i;
const privateKey = /-----BEGIN [^-]*PRIVATE KEY-----/;

export function isSecretField(key: string, rule: Rule) {
  return rule.format === 'password' || rule.writeOnly === true ||
    ['password', 'client_secret', 'ceph_secret', 'pre_shared_key', 'enrollment_token', 'token', 'private_key_pem', 'join_token', 'secret'].includes(key) ||
    key.endsWith('_secret') || key.endsWith('_password');
}

export function choices(field: Field, kind: Kind, data: Data, values: Values, currentRow?: Row): Choice[] | undefined {
  if (field.rule.enum) return field.rule.enum.map(value => ({
    value: String(value),
    label: field.key === 'role' ? roleLabel(String(value))
      : field.key === 'import_source' ? (value === 'url' ? 'Download from HTTPS URL' : kind === 'isos' ? 'Upload local ISO file' : 'Upload local raw image')
      : field.key === 'principal_type' ? title(String(value))
      : String(value)
  }));
  let rows: Row[];
  switch (field.key) {
    case 'account_id':
      if (data.accounts.length) return data.accounts.map(a => ({ value: a.id, label: `${a.name} · ${a.state}` }));
      return [...new Set<string>(data.projects.map(p => p.account_id))].map(value => ({ value, label: value }));
    case 'ssh_key_id': rows = data['ssh-keys']; break;
    case 'floating_ip_id': return data['floating-ips'].map(row => ({ value: row.id, label: `${row.name ?? row.address} · ${row.state}` }));
    case 'volume_id': rows = data.volumes; break;
    case 'vm_id': rows = data.vms; break;
    case 'source_snapshot_id': rows = data['volume-snapshots']; break;
    case 'storage_pool_id': rows = values.zone_id ? data['storage-pools'].filter(row => row.zone_id === values.zone_id) : data['storage-pools']; break;
    case 'topology':
      if (kind === 'networks') {
        return [
          { value: 'routed', label: 'Routed — VPC subnet (NAT / floating IPs / routing)' },
          { value: 'l2', label: 'L2 — Direct LAN / VLAN bridge or isolated switch' }
        ];
      }
      return;
    case 'zone_id': rows = data.zones; break;
    case 'vpc_id':
    case 'vpc_a_id':
    case 'vpc_b_id':
      rows = values.zone_id ? data.vpcs.filter(row => row.zone_id === values.zone_id) : data.vpcs;
      break;
    case 'network_id': rows = data.networks; break;
    case 'template_id':
      rows = data.templates;
      if (kind === 'clusters') {
        const runtime = currentRow?.runtime || values.runtime || '';
        const arch = (currentRow?.architecture || values.architecture || '').toLowerCase();
        const wantFormat = runtime === 'firecracker' ? 'firecracker_ext4' : runtime === 'libvirt' ? 'raw' : '';
        rows = rows.filter(t => {
          if (t.state !== 'ready') return false;
          if (wantFormat && t.format !== wantFormat) return false;
          if (arch && t.architecture && String(t.architecture).toLowerCase() !== arch) return false;
          return true;
        });
        rows = [...rows].sort((a, b) => {
          const rankA = a.official_k3s ? 0 : a.k3s_version ? 1 : 2;
          const rankB = b.official_k3s ? 0 : b.k3s_version ? 1 : 2;
          if (rankA !== rankB) return rankA - rankB;
          if (a.k3s_version && b.k3s_version && a.k3s_version !== b.k3s_version) {
            return String(b.k3s_version).localeCompare(String(a.k3s_version));
          }
          return String(a.name).localeCompare(String(b.name));
        });
      }
      break;
    case 'iso_id': rows = data.isos; break;
    case 'offering_id': case 'control_plane_offering_id': case 'worker_offering_id':
      rows = data[kind === 'networks' ? 'network-profiles' : 'instance-types'];
      if (kind === 'networks' && values.vpc_id) {
        rows = rows.filter(o => o.topology === 'routed' && o.ipv4_enabled && o.state === 'enabled');
      }
      break;
    case 'provider_network_id':
    case 'external_provider_network_id': rows = data['provider-networks'].filter(row => row.zone_id === values.zone_id); break;
    case 'security_group_id': rows = data['security-groups'].filter(row => row.state === 'enabled'); break;
    case 'port_id': return data.ports.map(row => {
      const vm = row.owner_type === 'vm' ? data.vms.find(v => v.id === row.owner_id) : undefined;
      const ip = row.ip_addresses?.[0]?.split('/')[0];
      const who = vm ? vm.name : row.owner_type;
      return { value: row.id, label: `${who}${ip ? ` (${ip})` : ''} · ${row.mac_address} · ${row.state}` };
    });
    case 'owner_id': rows = values.owner_type === 'vm' ? data.vms : []; break;
    default: return;
  }
  return rows.map(row => {
    let detail = row.state;
    if (field.key === 'template_id' && kind === 'clusters') {
      const arch = row.architecture || 'amd64';
      if (row.official_k3s && row.k3s_version) detail = `Official K3s ${row.k3s_version} · ${arch}`;
      else if (row.k3s_version) detail = `Custom K3s ${row.k3s_version} · ${arch}`;
      else detail = `Custom ${row.format} · ${arch}`;
    } else if (row.minimum_cpus) detail = `${row.format} · ${row.state}`;
    else if (row.topology) detail = `${row.topology} · ${row.state}`;
    else if (field.key.endsWith('offering_id')) detail = `${row.cpus} vCPU · ${bytes(row.memory_bytes)} · ${bytes(row.root_disk_bytes)} disk${row.state === 'enabled' ? '' : ' · ' + row.state}`;
    else if (row.ipv4_allocation_start && row.ipv4_allocation_end) detail = `pool ${row.ipv4_allocation_start}–${row.ipv4_allocation_end} · ${row.state}`;
    else if (row.ipv4_cidr) detail = `${row.ipv4_cidr} · ${row.state}`;
    else if (row.cidr) detail = `${row.cidr} · ${row.state}`;
    return { value: row.id, label: `${row.name} · ${detail}` };
  });
}

export function templateInfo(template: Row) {
  return `Minimum ${template.minimum_cpus} vCPU · ${bytes(template.minimum_memory_bytes)} RAM`;
}

export function runtimeFor(template: Row) {
  return template.format === 'firecracker_ext4' ? 'firecracker' : 'libvirt';
}

function numeric(key: string, values: Values) {
  const multiplier = key.endsWith('_bytes') ? units[values[key + ':unit'] ?? 'GiB'] : 1;
  return Number(values[key]) * multiplier;
}

function parseValue(key: string, rule: Rule, values: Values) {
  const value = values[key];
  if (rule.type === 'boolean') return value === 'true';
  if (!value) return;
  if (rule.type === 'integer') return numeric(key, values);
  if (rule.type === 'array') return value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  if (key === 'cloud_init_user_data' || key === 'subject' || key === 'confirm') return value;
  return value.trim() || undefined;
}

function stringError(rule: Rule, value: string) {
  if (rule.minLength || rule.maxLength) {
    const length = [...value].length;
    if (rule.minLength && length < rule.minLength) return `Use at least ${rule.minLength} characters.`;
    if (rule.maxLength && length > rule.maxLength) return `Use at most ${rule.maxLength.toLocaleString()} characters.`;
  }
  if (rule.pattern && !new RegExp(rule.pattern).test(value)) return `Must match ${rule.pattern}.`;
  switch (rule.format) {
    case 'uuid': if (!uuid.test(value)) return 'Enter a UUID in 8-4-4-4-12 format.'; break;
    case 'uri': if (!URL.canParse(value) || /\s/.test(value)) return 'Enter a valid issuer URI.'; break;
    case 'ipv4': if (!ipaddr.IPv4.isValidFourPartDecimal(value)) return 'Enter an IPv4 address.'; break;
    case 'ipv6': if (!ipaddr.IPv6.isValid(value)) return 'Enter an IPv6 address.'; break;
    case 'ipv4-cidr': if (!ipaddr.IPv4.isValidCIDRFourPartDecimal(value)) return 'Enter an IPv4 CIDR, e.g. 10.10.0.0/24.'; break;
  }
}

export type InputContext = {
  kind: Kind; action: Action; values: Values; data: Data; row?: Row; issuer: string;
  confirm?: string; file?: File;
};

export function validationError({ key, rule }: Field, ctx: InputContext): string | undefined {
  const { values, data, file, kind } = ctx;
  if (key === 'template_id' && kind === 'vms' && ctx.action === 'create') {
    const hasTemplate = !!values.template_id?.trim();
    const hasISO = !!values.iso_id?.trim();
    if (!hasTemplate && !hasISO) return 'Choose a template or a boot ISO.';
    if (hasTemplate && hasISO) return 'Choose only one boot source.';
  }
  if (key === 'file') {
    const fileRequired = rule.required || ((kind === 'templates' || kind === 'isos') && values.import_source === 'file');
    if (!file) return fileRequired ? (kind === 'isos' ? 'Choose an ISO file.' : 'Choose a raw image.') : undefined;
    if (kind === 'isos') {
      if (!file.size) return 'Choose a non-empty ISO image.';
      return;
    }
    if (!file.size || file.size % 512 !== 0) return 'Use a non-empty, sector-aligned image (a multiple of 512 bytes).';
    return;
  }
  const value = parseValue(key, rule, values);
  if (value === undefined) {
    if ((kind === 'templates' || kind === 'isos') && key === 'source_url' && (values.import_source || 'url') === 'url') {
      return kind === 'isos'
        ? 'Enter a public HTTPS ISO URL (or switch Image source to Upload local ISO file).'
        : 'Enter a public HTTPS image URL (or switch Image source to Upload local raw image).';
    }
    if (kind === 'networks' && key === 'vpc_id') {
      const topology = values.topology || 'routed';
      if (topology === 'routed') return 'Routed networks must belong to a VPC. Create a VPC first or switch Topology to L2.';
    }
    return rule.required ? 'Required.' : undefined;
  }
  if (rule.enum && !rule.enum.some(option => option === value)) return 'Choose a listed value.';
  if (typeof value === 'number') {
    if (!/^\d+(?:\.\d+)?$/.test(values[key].trim()) || !Number.isSafeInteger(value)) {
      return key.endsWith('_bytes') ? 'Enter a size that resolves to a safe whole number of bytes.' : 'Enter a whole number.';
    }
    if (rule.minimum !== undefined && value < rule.minimum) return `Minimum: ${rule.minimum}${key.endsWith('_bytes') ? ' byte' : ''}.`;
    if (rule.maximum !== undefined && value > rule.maximum) return `Maximum: ${rule.maximum}.`;
    return;
  }
  if (Array.isArray(value)) {
    if (rule.maxItems && value.length > rule.maxItems) return `Enter at most ${rule.maxItems} keys.`;
    if (privateKey.test(values[key])) return 'Enter public keys only.';
    for (const [index, line] of value.entries()) {
      const error = stringError(rule.items!, line);
      if (error) return `Key ${index + 1}: ${error}`;
    }
    return;
  }
  if (typeof value !== 'string') return;
  const error = stringError(rule, value);
  if (error) return error;
  switch (key) {
    case 'confirm': if (value !== ctx.confirm) return 'The value does not match.'; break;
    case 'issuer': if (ctx.issuer && value !== ctx.issuer) return 'Use the issuer of your signed-in identity.'; break;
    case 'source_url': if (!/^https:\/\//i.test(value)) return 'Use a public https:// URL.'; break;
    case 'subject': if (!value.trim()) return 'Enter a subject.'; break;
    case 'management_address': case 'address': {
      if (!ipaddr.IPv4.isValidFourPartDecimal(value) && !ipaddr.IPv6.isValid(value)) return 'Enter an IPv4 or IPv6 address.';
      if (key === 'management_address' && ['multicast', 'broadcast', 'unspecified'].includes(ipaddr.process(value).range())) return 'Use a unicast management address.';
      break;
    }
    case 'ipv6_prefix': {
      if (!value.endsWith('/64') || !ipaddr.IPv6.isValidCIDR(value) || `${ipaddr.IPv6.networkAddressFromCIDR(value).toRFC5952String()}/64` !== value) {
        return 'Enter a canonical IPv6 /64 prefix, e.g. 2001:db8::/64.';
      }
      break;
    }
    case 'certificate_pem': {
      if (privateKey.test(value)) return 'Remove the private key. Only the public certificate is needed.';
      if (!/^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----$/.test(value)) return 'Include the BEGIN and END CERTIFICATE lines.';
      break;
    }
    case 'mac_address': if (!/^(?:(?:[\da-f]{2}[:-]){5}[\da-f]{2}|(?:[\da-f]{4}\.){2}[\da-f]{4})$/i.test(value)) return 'Enter a MAC address, e.g. 02:00:00:00:00:01.'; break;
    case 'vpc_id': {
      const vpc = data.vpcs.find(row => row.id === value);
      if (vpc && values.zone_id && vpc.zone_id !== values.zone_id) return 'Select a VPC in the chosen zone.';
      if (kind === 'networks' && values.topology === 'l2') return 'L2 networks cannot belong to a VPC.';
      if (kind === 'networks' && (values.provider_network_id || values.external_provider_network_id)) {
        return 'A VPC subnet cannot set a direct or external provider network.';
      }
      break;
    }
    case 'ssh_key_id': return data['ssh-keys'].find(r => r.id === value) ? undefined : 'Select a project SSH key.';
    case 'vpc_b_id': {
      if (values.vpc_a_id && value === values.vpc_a_id) return 'Select a different VPC to peer with.';
      break;
    }
    case 'cidr':
    case 'destination_cidr': {
      if (!ipaddr.IPv4.isValidCIDRFourPartDecimal(value)) return 'Enter an IPv4 CIDR, e.g. 10.110.0.0/16.';
      const [, bits] = ipaddr.IPv4.parseCIDR(value);
      const canonical = `${ipaddr.IPv4.networkAddressFromCIDR(value).toString()}/${bits}`;
      if (canonical !== value) return `CIDR has host bits set — use ${canonical}.`;
      if (key === 'cidr' && (bits < 16 || bits > 28)) return `VPC CIDR prefix must be between /16 and /28 (got /${bits}).`;
      break;
    }
    case 'ipv4_cidr': {
      if (!ipaddr.IPv4.isValidCIDRFourPartDecimal(value)) return 'Enter an IPv4 CIDR, e.g. 10.10.0.0/24.';
      const [, bits] = ipaddr.IPv4.parseCIDR(value);
      const canonical = `${ipaddr.IPv4.networkAddressFromCIDR(value).toString()}/${bits}`;
      if (canonical !== value) return `CIDR has host bits set — use ${canonical}.`;
      if (kind === 'networks' && values.vpc_id) {
        const vpc = data.vpcs.find(v => v.id === values.vpc_id);
        if (vpc) return validateSubnet(value, vpc.cidr, data.networks.filter(s => s.vpc_id === vpc.id));
      }
      break;
    }
    case 'next_hop':
    case 'vip': {
      if (!ipaddr.IPv4.isValidFourPartDecimal(value)) return 'Enter an IPv4 address.';
      break;
    }
    case 'backends': {
      const lines = value.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      if (!lines.length) return 'Enter at least one ip:port backend.';
      for (const line of lines) {
        const idx = line.lastIndexOf(':');
        if (idx <= 0) return `Invalid backend "${line}". Use ip:port.`;
        const ip = line.slice(0, idx);
        const port = Number(line.slice(idx + 1));
        if (!ipaddr.IPv4.isValidFourPartDecimal(ip) || !Number.isInteger(port) || port < 1 || port > 65535) {
          return `Invalid backend "${line}". Use ip:port with port 1-65535.`;
        }
      }
      break;
    }
    case 'provider_network_id':
    case 'external_provider_network_id': {
      const provider = data['provider-networks'].find(row => row.id === value);
      if (provider && provider.zone_id !== values.zone_id) return 'Select a mapping in the chosen zone.';
      if (provider && provider.state !== 'enabled') return 'Select an enabled provider network.';
      if (kind === 'networks' && values.provider_network_id && values.external_provider_network_id) {
        return 'Choose either a direct provider network or an external SNAT provider, not both.';
      }
      break;
    }
    case 'remote_cidr': {
      if (!ipaddr.IPv4.isValidCIDRFourPartDecimal(value) && !ipaddr.IPv6.isValidCIDR(value)) {
        return 'Enter an IPv4 or IPv6 CIDR, e.g. 0.0.0.0/0.';
      }
      break;
    }
    case 'port_end': {
      if (values.port_start && Number(value) < Number(values.port_start)) {
        return 'Port end must be greater than or equal to port start.';
      }
      break;
    }
    case 'template_id': case 'runtime': case 'offering_id': case 'control_plane_offering_id': case 'worker_offering_id': {
      const template = data.templates.find(row => row.id === values.template_id?.trim());
      if (key === 'template_id') {
        if (template && template.state !== 'ready') return 'Choose a ready template.';
      } else if (key === 'runtime') {
        if (template && value !== runtimeFor(template)) return `This template requires ${runtimeFor(template)}.`;
      } else {
        const offering = data[kind === 'networks' ? 'network-profiles' : 'instance-types'].find(row => row.id === value);
        if (offering && offering.state !== 'enabled') return kind === 'networks' ? 'Choose an enabled network profile.' : 'Choose an enabled instance type.';
        if (template && offering && (offering.cpus < template.minimum_cpus || offering.memory_bytes < template.minimum_memory_bytes)) {
          return `Instance type too small. ${templateInfo(template)}.`;
        }
      }
      break;
    }
  }
}

export function preview(field: Field, kind: Kind, data: Data, values: Values, file?: File) {
  const { key, rule } = field;
  if (key === 'file') return file ? `${file.name} (${bytes(file.size)})` : 'Not set';
  const value = parseValue(key, rule, values);
  if (value === undefined) {
    const template = data.templates.find(row => row.id === values.template_id);
    if (key === 'runtime') return template ? `Automatic · ${runtimeFor(template)}` : 'From template';
    return 'Not set';
  }
  if (key === 'cloud_init_user_data') return 'Provided';
  if (isSecretField(key, rule)) return '•••••••• (hidden)';
  if (Array.isArray(value)) return `${value.length} public keys`;
  if (typeof value === 'number' && key.endsWith('_bytes')) return bytes(value);
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return choices(field, kind, data, values)?.find(item => item.value === value)?.label ?? String(value);
}

export function parseBackends(raw: string): { ip: string; port: number }[] {
  return raw.split(/\r?\n/).map(l => l.trim()).filter(Boolean).map(line => {
    const idx = line.lastIndexOf(':');
    return { ip: line.slice(0, idx).trim(), port: Number(line.slice(idx + 1)) };
  });
}

type Inputs = keyof typeof schemas;
type Body<K extends Inputs> = NonNullable<operations[K]['requestBody']>['content']['application/json'];

// The same generated rules drive rendering, validation and serialization. Path IDs,
// confirmation text and display-unit selectors never enter the JSON body.
export function body<K extends Inputs>(operation: K, values: Values, previous?: Row): Body<K> {
  const output: Record<string, unknown> = {};
  const quotas: Record<string, number> = {};
  const backendConfig: Record<string, unknown> = {};
  const fields: Record<string, Rule> = schemas[operation];
  for (const [key, rule] of Object.entries(fields)) {
    const value = parseValue(key, rule, values);
    if (value === undefined || value === previous?.[key]) continue;
    if (rule.group === 'quotas' && typeof value === 'number') quotas[key] = value;
    else if (rule.group === 'backend_config') backendConfig[key] = value;
    else output[key] = value;
  }
  if (Object.keys(quotas).length) output.quotas = quotas;
  if (Object.keys(backendConfig).length) output.backend_config = backendConfig;
  return output as Body<K>;
}
