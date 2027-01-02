import assert from 'node:assert/strict';
import test from 'node:test';
import { APIError, unwrap } from './api';
import { columns, referencedName, references } from './columns';
import { kinds, sectionOf, sections, systemOnlyKinds, teamAccessKinds, templateState, tone, type Data, type Row, type Scope } from './model';
import { k3sNodeDisplayState, k3sNodeHealthDetail, matchLiveK3sNode, orphanedLiveK3sNodes } from './k3sNodes';
import { initialValues, networkDHCP4Default, workflow } from './operationFields';
import { choices, preview, validationError, vpcCIDROverlapWarning, type InputContext } from './operationInput';
import { countUsedProviderIPs, ipv4PoolSize, otherPoolIPUsages } from './providerIPs';
import { GiB, effectiveRootDisk, isCustomRootDisk, rootDiskDefaults } from './rootDisk';
import type { components } from './schema';
import { scopedHref } from './scopeLinks';

type TemplateSchema = Partial<components['schemas']['Template']>;

function emptyData(overrides: Partial<Data> = {}): Data {
  const base = Object.fromEntries(kinds.map(k => [k, [] as Row[]])) as Data;
  return { ...base, ...overrides };
}

const defaultScope: Scope = {
  projectID: '00000000-0000-4000-8000-000000000010',
  zoneID: '00000000-0000-4000-8000-000000000020',
  accountID: '00000000-0000-4000-8000-000000000030',
  networkID: '',
  memberScope: 'project'
};

test('templateState distinguishes awaiting_upload from active URL importing using API Template shape', () => {
  const manual: TemplateSchema = { state: 'preparing' };
  const manualFalse: TemplateSchema = { state: 'preparing', importing: false };
  const importing: TemplateSchema = { state: 'preparing', importing: true };
  const ready: TemplateSchema = { state: 'ready', importing: false };
  const failed: TemplateSchema = { state: 'error' };

  assert.equal(templateState(manual), 'awaiting_upload');
  assert.equal(templateState(manualFalse), 'awaiting_upload');
  assert.equal(templateState(importing), 'importing');
  assert.equal(templateState(ready), 'ready');
  assert.equal(templateState(failed), 'error');

  assert.equal(tone('awaiting_upload'), 'warning');
  assert.equal(tone('importing'), 'pending');
  assert.equal(tone('resolved'), 'success');
  assert.equal(tone('acknowledged'), 'pending');
  assert.equal(tone('open'), 'warning');
  assert.equal(tone('critical'), 'danger');
});

test('template registration validates URL mode vs file upload mode', () => {
  const plan = workflow('templates', 'create', [], defaultScope);
  const allFields = plan.steps.flatMap(s => s.fields);
  const sourceURLField = allFields.find(f => f.key === 'source_url')!;
  const fileField = allFields.find(f => f.key === 'file')!;
  const importSourceField = allFields.find(f => f.key === 'import_source')!;

  assert.ok(sourceURLField, 'source_url field should be present in template create workflow');
  assert.ok(fileField, 'file field should be present in template create workflow');
  assert.ok(importSourceField, 'import_source selector should be present in template create workflow');

  const opts = choices(importSourceField, 'templates', emptyData(), {});
  assert.deepEqual(opts?.map(o => o.value), ['url', 'file']);

  const baseCtx = (values: Record<string, string>, file?: File): InputContext => ({
    kind: 'templates', action: 'create', values, data: emptyData(), issuer: '', file
  });

  // URL mode requires an https:// source_url and does not require file.
  assert.match(validationError(sourceURLField, baseCtx({ import_source: 'url', source_url: '' })) ?? '', /HTTPS/i);
  assert.match(validationError(sourceURLField, baseCtx({ import_source: 'url', source_url: 'http://example.com/a.img' })) ?? '', /https:\/\//i);
  assert.equal(validationError(sourceURLField, baseCtx({ import_source: 'url', source_url: 'https://example.com/a.img' })), undefined);
  assert.equal(validationError(fileField, baseCtx({ import_source: 'url' })), undefined);

  // File mode requires a non-empty 512-byte-aligned raw image.
  assert.match(validationError(fileField, baseCtx({ import_source: 'file' })) ?? '', /Choose a raw image/);
  const unaligned = { name: 'bad.raw', size: 1000 } as File;
  assert.match(validationError(fileField, baseCtx({ import_source: 'file' }, unaligned)) ?? '', /512 bytes/);
  const aligned = { name: 'ubuntu.raw', size: 1024 * 1024 } as File;
  assert.equal(validationError(fileField, baseCtx({ import_source: 'file' }, aligned)), undefined);
  assert.equal(preview(fileField, 'templates', emptyData(), { import_source: 'file' }, aligned), 'ubuntu.raw (1 MiB)');

  // Template delete workflow is wired with irreversible confirmation.
  const delPlan = workflow('templates', 'delete', [{ id: 't1', name: 'proj-priv-tpl', state: 'preparing' }], defaultScope);
  assert.equal(delPlan.title, 'Delete template');
  assert.equal(delPlan.confirm, 'proj-priv-tpl');

  // Instance type delete and bulk multi-row delete require explicit confirmation.
  const itDelPlan = workflow('instance-types', 'delete', [{ id: 'it1', name: 'small', state: 'enabled' }], defaultScope);
  assert.equal(itDelPlan.title, 'Delete instance type');
  assert.equal(itDelPlan.confirm, 'small');
  const runningVMDel = workflow('vms', 'delete', [{ id: 'vm1', name: 'web-01', state: 'running' }], defaultScope);
  assert.match(runningVMDel.warning ?? '', /currently running/);
  const bulkDel = workflow('networks', 'delete', [
    { id: 'n1', name: 'net-a', state: 'ready' },
    { id: 'n2', name: 'net-b', state: 'ready' }
  ], defaultScope);
  assert.equal(bulkDel.confirm, 'DELETE 2');
});

test('routed networks require vpc_id while L2 networks reject vpc_id', () => {
  const zoneA = '00000000-0000-4000-8000-000000000020';
  const zoneB = '00000000-0000-4000-8000-000000000021';
  const vpcA = '00000000-0000-4000-8000-000000000201';
  const vpcB = '00000000-0000-4000-8000-000000000202';

  const data = emptyData({
    vpcs: [
      { id: vpcA, name: 'vpc-a', zone_id: zoneA, cidr: '10.20.0.0/16', state: 'ready' },
      { id: vpcB, name: 'vpc-b', zone_id: zoneB, cidr: '10.30.0.0/16', state: 'ready' }
    ]
  });

  const plan = workflow('networks', 'create', [], defaultScope);
  const allFields = plan.steps.flatMap(s => s.fields);
  const vpcField = allFields.find(f => f.key === 'vpc_id')!;
  assert.equal(allFields.find(f => f.key === 'offering_id'), undefined, 'legacy network profile should not be offered in create form');
  assert.equal(allFields.find(f => f.key === 'external_provider_network_id'), undefined, 'per-network SNAT should not be offered in create form');
  assert.ok(allFields.find(f => f.key === 'topology'), 'topology field should be directly configurable');
  assert.ok(allFields.find(f => f.key === 'dhcp4_enabled'), 'dhcp4_enabled should be directly configurable');

  const ctx = (values: Record<string, string>): InputContext => ({
    kind: 'networks', action: 'create', values, data, issuer: ''
  });

  // Routed without VPC -> error
  assert.match(validationError(vpcField, ctx({ zone_id: zoneA, topology: 'routed', vpc_id: '' })) ?? '', /must belong to a VPC/);
  // Routed with VPC in same zone -> valid
  assert.equal(validationError(vpcField, ctx({ zone_id: zoneA, topology: 'routed', vpc_id: vpcA })), undefined);
  // Routed with VPC in different zone -> error
  assert.match(validationError(vpcField, ctx({ zone_id: zoneA, topology: 'routed', vpc_id: vpcB })) ?? '', /chosen zone/);
  // L2 without VPC -> valid
  assert.equal(validationError(vpcField, ctx({ zone_id: zoneA, topology: 'l2', vpc_id: '' })), undefined);
  // L2 with VPC -> error
  assert.match(validationError(vpcField, ctx({ zone_id: zoneA, topology: 'l2', vpc_id: vpcA })) ?? '', /L2 networks cannot belong to a VPC/);
});

test('provider IP pool accounting deduplicates multi-port LBs, avoids FIP double-counting, and filters by zone', () => {
  const zoneA = 'z-a';
  const zoneB = 'z-b';
  const pnA = {
    id: 'pn-a', name: 'lan-a', zone_id: zoneA, state: 'enabled',
    ipv4_cidr: '192.168.1.0/24', ipv4_allocation_start: '192.168.1.200', ipv4_allocation_end: '192.168.1.250'
  };
  assert.equal(ipv4PoolSize(pnA), 51);

  const data = emptyData({
    'provider-networks': [pnA],
    vpcs: [
      { id: 'vpc-1', name: 'prod-vpc', zone_id: zoneA, cidr: '10.20.0.0/16', external_provider_network_id: 'pn-a', snat_ip: '192.168.1.200', state: 'ready' },
      { id: 'vpc-del', name: 'old-vpc', zone_id: zoneA, cidr: '10.21.0.0/16', external_provider_network_id: 'pn-a', snat_ip: '192.168.1.209', state: 'deleting' }
    ],
    networks: [
      { id: 'net-l2', name: 'lan-l2', zone_id: zoneA, provider_network_id: 'pn-a', ipv4_cidr: '192.168.1.0/24', state: 'ready' }
    ],
    'floating-ips': [
      { id: 'fip-1', address: '192.168.1.201', zone_id: zoneA, provider_network_id: 'pn-a', port_id: 'p-1', fixed_ip: '10.20.1.5', state: 'ready' },
      { id: 'fip-b', address: '198.51.100.10', zone_id: zoneB, provider_network_id: 'pn-b', state: 'ready' }
    ],
    'load-balancers': [
      { id: 'lb-1', name: 'svc-80', zone_id: zoneA, network_id: 'net-l2', k3s_cluster_id: 'k3s-1', k3s_service_namespace: 'default', k3s_service_name: 'ingress', vip: '192.168.1.202', protocol: 'tcp', vip_port: 80, state: 'ready' },
      { id: 'lb-2', name: 'svc-443', zone_id: zoneA, network_id: 'net-l2', k3s_cluster_id: 'k3s-1', k3s_service_namespace: 'default', k3s_service_name: 'ingress', vip: '192.168.1.202', protocol: 'tcp', vip_port: 443, state: 'ready' }
    ],
    vms: [
      // VM on private VPC with floating IP 192.168.1.201 (must NOT show up again under provider L2)
      { id: 'vm-1', name: 'web-01', state: 'running', ip_addresses: ['10.20.1.5'], floating_ips: ['192.168.1.201'] },
      // VM directly on provider L2 network
      { id: 'vm-2', name: 'lan-vm', state: 'running', ip_addresses: ['192.168.1.205/24'] },
      // Deleted VM on provider L2 (must be excluded)
      { id: 'vm-del', name: 'old-vm', state: 'deleted', ip_addresses: ['192.168.1.206'] }
    ]
  });

  const others = otherPoolIPUsages(data, zoneA);
  assert.deepEqual(others.map(o => [o.address, o.usage, o.detail]), [
    ['192.168.1.200', 'VPC SNAT', '10.20.0.0/16'],
    ['192.168.1.202', 'K3s LoadBalancer', 'tcp/80, tcp/443'],
    ['192.168.1.205', 'VM (provider L2)', undefined]
  ]);
  // 1 FIP (201) + 3 other pool usages (200, 202, 205) = 4 unique IPs in zoneA
  assert.equal(countUsedProviderIPs(data, zoneA), 4);
  // Across all zones includes fip-b = 5 unique IPs
  assert.equal(countUsedProviderIPs(data, ''), 5);
});

test('floating-ips Associated to column resolves VM names and port-forwarding summaries', () => {
  const data = emptyData({
    vms: [
      { id: 'vm-1', name: 'app-server', ip_addresses: ['10.20.1.10/24'], floating_ips: ['192.168.1.201'] }
    ],
    'port-forwarding': [
      { id: 'pf-1', floating_ip_id: 'fip-pf', public_port: 80, private_port: 8080 },
      { id: 'pf-2', floating_ip_id: 'fip-pf', public_port: 443, private_port: 8443 }
    ]
  });
  const fields = columns['floating-ips'];
  const assocField = fields.find(f => f.key === 'port_id')!;
  assert.equal(assocField.label, 'Associated to');
  assert.equal(assocField.defaultHidden, undefined, 'Associated to should be visible by default');

  const names = references(fields, data);
  assert.equal(
    referencedName(assocField, { id: 'fip-1', address: '192.168.1.201', port_id: 'port-1', fixed_ip: '10.20.1.10' }, names, data),
    'app-server'
  );
  assert.equal(
    referencedName(assocField, { id: 'fip-pf', address: '192.168.1.202', port_id: '' }, names, data),
    'Port forwarding (2 rules)'
  );
  assert.equal(
    referencedName(assocField, { id: 'fip-free', address: '192.168.1.203', port_id: '' }, names, data),
    undefined
  );
});

test('Local users is consolidated into Accounts / Team & access and preserves access scope', () => {
  assert.equal(sectionOf('local-users'), 'Accounts');
  assert.equal('local-users' in sections.Configuration, false);
  assert.equal(teamAccessKinds.includes('local-users'), true);
  assert.equal(systemOnlyKinds.has('local-users'), true);

  const href = scopedHref('/local-users', { ...defaultScope, memberScope: 'account' });
  assert.match(href, /memberScope=account/);
  assert.match(href, /accountID=00000000-0000-4000-8000-000000000030/);
});

test('vpcCIDROverlapWarning warns for overlapping active VPCs in the same zone only', () => {
  const vpcs: Row[] = [
    { id: 'v1', name: 'main-vpc', zone_id: 'z1', cidr: '10.20.0.0/16', state: 'ready' },
    { id: 'v2', name: 'deleting-vpc', zone_id: 'z1', cidr: '10.40.0.0/16', state: 'deleting' },
    { id: 'v3', name: 'other-zone-vpc', zone_id: 'z2', cidr: '10.50.0.0/16', state: 'ready' }
  ];
  assert.match(vpcCIDROverlapWarning({ zone_id: 'z1', cidr: '10.20.1.0/24' }, vpcs) ?? '', /main-vpc/);
  assert.equal(vpcCIDROverlapWarning({ zone_id: 'z1', cidr: '10.40.0.0/16' }, vpcs), undefined);
  assert.equal(vpcCIDROverlapWarning({ zone_id: 'z1', cidr: '10.50.0.0/16' }, vpcs), undefined);
});

test('ISO registration supports URL and file upload modes and VM create-template pre-fills memory in MiB', () => {
  const isoPlan = workflow('isos', 'create', [], defaultScope);
  const isoFields = isoPlan.steps.flatMap(s => s.fields);
  const sourceURLField = isoFields.find(f => f.key === 'source_url')!;
  const fileField = isoFields.find(f => f.key === 'file')!;
  assert.ok(sourceURLField && fileField);

  const isoCtx = (values: Record<string, string>, file?: File): InputContext => ({
    kind: 'isos', action: 'create', values, data: emptyData(), issuer: '', file
  });
  assert.match(validationError(sourceURLField, isoCtx({ import_source: 'url', source_url: '' })) ?? '', /HTTPS/i);
  assert.equal(validationError(sourceURLField, isoCtx({ import_source: 'url', source_url: 'https://example.com/debian.iso' })), undefined);
  assert.match(validationError(fileField, isoCtx({ import_source: 'file' })) ?? '', /Choose an ISO file/);
  assert.equal(validationError(fileField, isoCtx({ import_source: 'file' }, { name: 'debian.iso', size: 700_000_123 } as File)), undefined);

  const exportPlan = workflow('vms', 'create-template', [{ id: 'vm-1', name: 'win-gold', cpus: 4, memory_bytes: 4 * 1024 ** 3 }], defaultScope);
  const init = initialValues(exportPlan, 'create-template', defaultScope, { id: 'vm-1', name: 'win-gold', cpus: 4, memory_bytes: 4 * 1024 ** 3 }, '');
  assert.equal(init.name, 'win-gold-template');
  assert.equal(init.minimum_cpus, '4');
  assert.equal(init.minimum_memory_bytes, '4096');
  assert.equal(init['minimum_memory_bytes:unit'], 'MiB');
  assert.equal(init.architecture ?? '', '');

  const snapExportPlan = workflow('vm-snapshots', 'create-template', [{ id: 'snap-1', name: 'web-snap' }], defaultScope);
  const snapInit = initialValues(snapExportPlan, 'create-template', defaultScope, { id: 'snap-1', name: 'web-snap' }, '');
  assert.equal(snapInit.name, 'web-snap-template');
  assert.equal(snapInit.minimum_cpus, '1');
  assert.equal(snapInit.minimum_memory_bytes, '1024');
  assert.equal(snapInit['minimum_memory_bytes:unit'], 'MiB');

  const vmPlan = workflow('vms', 'create', [], defaultScope);
  const vmFields = vmPlan.steps.flatMap(s => s.fields);
  assert.ok(vmFields.some(f => f.key === 'iso_id'));
  assert.ok(vmFields.some(f => f.key === 'root_disk_bytes'));
  const templateField = vmFields.find(f => f.key === 'template_id')!;
  const vmCtx = (values: Record<string, string>): InputContext => ({
    kind: 'vms', action: 'create', values, data: emptyData(), issuer: ''
  });
  assert.match(validationError(templateField, vmCtx({})) ?? '', /template or a boot ISO/i);
  assert.equal(validationError(templateField, vmCtx({ iso_id: 'iso-1' })), undefined);
  assert.match(validationError(templateField, vmCtx({ template_id: 'tpl-1', iso_id: 'iso-1' })) ?? '', /only one boot source/i);

  const ejectPlan = workflow('vms', 'eject-iso', [{ id: 'vm-1', name: 'win-gold' }], defaultScope);
  assert.equal(ejectPlan.title, 'Eject boot ISO');
});

test('non-GiB instance-type root disks are not sent as implicit overrides', () => {
  const offeringBytes = 1.5 * GiB;
  const defaults = rootDiskDefaults(offeringBytes, 1);
  assert.equal(defaults.defaultBytes, offeringBytes);
  assert.equal(defaults.inputGiB, 2);
  const untouched = effectiveRootDisk(defaults.defaultBytes, false, defaults.inputGiB, true);
  assert.equal(untouched, offeringBytes);
  assert.equal(isCustomRootDisk(untouched, offeringBytes), false);
  const customized = effectiveRootDisk(defaults.defaultBytes, true, defaults.inputGiB, true);
  assert.equal(customized, 2 * GiB);
  assert.equal(isCustomRootDisk(customized, offeringBytes), true);
});

test('K3s scale modal defaults template_id to auto and filters templates by runtime and architecture', () => {
  const clusterRow: Row = {
    id: 'c-1',
    name: 'fc-k3s',
    runtime: 'firecracker',
    architecture: 'amd64',
    k3s_version: 'v1.37.4+k3s1',
    template_id: 'tpl-fc-amd64'
  };
  const scalePlan = workflow('clusters', 'scale', [clusterRow], defaultScope);
  const init = initialValues(scalePlan, 'scale', defaultScope, clusterRow, '');
  assert.equal(init.template_id, '');

  const templateField = scalePlan.steps.flatMap(s => s.fields).find(f => f.key === 'template_id')!;
  const data = emptyData({
    templates: [
      { id: 'tpl-alpine', name: 'alpine-3.21', format: 'raw', architecture: 'amd64', state: 'ready', minimum_cpus: 1, minimum_memory_bytes: 512 << 20 },
      { id: 'tpl-fc-arm64', name: 'k3s-arm64', format: 'firecracker_ext4', architecture: 'arm64', official_k3s: true, k3s_version: 'v1.37.4+k3s1', state: 'ready', minimum_cpus: 2, minimum_memory_bytes: 1024 << 20 },
      { id: 'tpl-fc-custom', name: 'custom-fc', format: 'firecracker_ext4', architecture: 'amd64', state: 'ready', minimum_cpus: 2, minimum_memory_bytes: 1024 << 20 },
      { id: 'tpl-fc-amd64', name: 'k3s-amd64', format: 'firecracker_ext4', architecture: 'amd64', official_k3s: true, k3s_version: 'v1.37.4+k3s1', state: 'ready', minimum_cpus: 2, minimum_memory_bytes: 1024 << 20 },
      { id: 'tpl-fc-prep', name: 'k3s-prep', format: 'firecracker_ext4', architecture: 'amd64', state: 'preparing', minimum_cpus: 2, minimum_memory_bytes: 1024 << 20 }
    ]
  });
  const opts = choices(templateField, 'clusters', data, {}, clusterRow) ?? [];
  assert.deepEqual(opts.map(o => o.value), ['tpl-fc-amd64', 'tpl-fc-custom']);
  assert.match(opts[0].label, /Official K3s v1\.37\.4\+k3s1/);
  assert.match(opts[1].label, /Custom firecracker_ext4/);
});

test('K3s node matching prioritizes node_name over recycled IP and computes real display status', () => {
  const liveNodes = [
    { name: 'k3s-fc-k3s-agent-0-8a6d54df', internal_ip: '192.168.1.201', ready: false, unschedulable: false, roles: ['worker'] },
    { name: 'k3s-fc-k3s-agent-0-b53b2ee9', internal_ip: '192.168.1.201', ready: true, unschedulable: false, roles: ['worker'] },
    { name: 'k3s-fc-k3s-agent-0-c8b34036', internal_ip: '192.168.1.201', ready: false, unschedulable: false, roles: ['worker'] },
    { name: 'k3s-fc-k3s-server-0-0500aee1', internal_ip: '192.168.1.200', ready: true, unschedulable: false, roles: ['control-plane'] }
  ];
  const catalogNodes = [
    { node_name: 'k3s-fc-k3s-server-0-0500aee1', node_ip: '192.168.1.200', state: 'ready' as const, vm_state: 'running' as const },
    { node_name: 'k3s-fc-k3s-agent-0-b53b2ee9', node_ip: '192.168.1.201', state: 'ready' as const, vm_state: 'running' as const }
  ];

  // Must match b53b2ee9 (Ready), NOT stale 8a6d54df (NotReady) sharing 192.168.1.201.
  const matched = matchLiveK3sNode(liveNodes, catalogNodes[1]);
  assert.equal(matched?.name, 'k3s-fc-k3s-agent-0-b53b2ee9');
  assert.equal(k3sNodeDisplayState(catalogNodes[1], matched, true), 'ready');

  // If a new node hasn't joined yet, do not falsely match stale k3s-* nodes sharing its IP.
  const notJoined = { node_name: 'k3s-fc-k3s-agent-0-new99999', node_ip: '192.168.1.201', state: 'ready' as const, vm_state: 'running' as const };
  assert.equal(matchLiveK3sNode(liveNodes, notJoined), undefined);
  assert.equal(k3sNodeDisplayState(notJoined, undefined, true), 'joining');

  // Orphaned live K8s nodes are surfaced separately so Nodes table matches Upgrade preflight.
  const orphans = orphanedLiveK3sNodes(liveNodes, catalogNodes);
  assert.deepEqual(orphans.map(n => n.name), ['k3s-fc-k3s-agent-0-8a6d54df', 'k3s-fc-k3s-agent-0-c8b34036']);

  // Real status reflects VM/K8s states cleanly.
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running' }, { ...liveNodes[0], ready: false }, true), 'not_ready');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'stopped' }, liveNodes[1], true), 'stopped');
  assert.equal(k3sNodeDisplayState({ state: 'error', vm_state: 'error' }, liveNodes[1], true), 'error');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running', health_state: 'unreachable' }, undefined, false), 'unreachable');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running', health_state: 'not_ready' }, undefined, false), 'not_ready');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running', health_state: 'not_joined' }, undefined, false), 'not_joined');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running', health_state: 'unhealthy' }, undefined, false), 'unhealthy');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running', health_state: 'unknown' }, undefined, false), 'unknown');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running', health_state: 'ready' }, undefined, false), 'ready');
  assert.equal(k3sNodeDisplayState({ state: 'ready', vm_state: 'running', health_state: 'not_joined' }, undefined, true), 'not_joined');
  assert.equal(k3sNodeHealthDetail({ health_reason: 'Kubernetes API server /readyz check failed' }, 'unreachable'), 'Kubernetes API server /readyz check failed');
  assert.equal(k3sNodeHealthDetail({ health_reason: 'stale reason' }, 'ready'), '');
  assert.equal(tone('not_ready'), 'danger');
  assert.equal(tone('not_joined'), 'danger');
  assert.equal(tone('unhealthy'), 'danger');
  assert.equal(tone('unknown'), 'warning');
  assert.equal(tone('orphaned'), 'warning');
  assert.equal(tone('cordoned'), 'warning');

  const clusterCreate = workflow('clusters', 'create', [], defaultScope);
  const clusterFields = clusterCreate.steps.flatMap(s => s.fields);
  assert.equal(clusterFields.find(f => f.key === 'control_plane_offering_id')?.label, 'Control plane instance type');
  assert.equal(clusterFields.find(f => f.key === 'worker_offering_id')?.label, 'Worker instance type');
});

test('network create defaults DHCPv4 on unless using a provider bridge or prefilled', () => {
  assert.equal(networkDHCP4Default(undefined, undefined), 'true');
  assert.equal(networkDHCP4Default('', ''), 'true');
  assert.equal(networkDHCP4Default(undefined, 'provider-network-id'), 'false');
  assert.equal(networkDHCP4Default('false', ''), 'false');
  assert.equal(networkDHCP4Default('true', 'provider-network-id'), 'true');
});

test('K3s node matching handles Firecracker sanitized hostnames', () => {
  const longName = 'k3s-A-Very-Long-Cluster-Name-With-Strong-Characters-Agent-0-0500aee1';
  const sanitized = longName.trim().toLowerCase().slice(0, 63).replace(/-+$/, '');
  const liveNodes = [
    { name: sanitized, internal_ip: '192.168.1.201', ready: true, unschedulable: false, roles: ['worker'] }
  ];
  const catalogNode = { node_name: longName, node_ip: '192.168.1.201', state: 'ready' as const, vm_state: 'running' as const };
  assert.equal(matchLiveK3sNode(liveNodes, catalogNode)?.name, sanitized);
  assert.deepEqual(orphanedLiveK3sNodes(liveNodes, [catalogNode]), []);
});

test('template and ISO creation workflows expose firmware and vTPM options', () => {
  const tplPlan = workflow('templates', 'create', [], defaultScope);
  const tplFields = tplPlan.steps.flatMap(s => s.fields);
  assert.equal(tplFields.find(f => f.key === 'firmware')?.label, 'Guest firmware');
  assert.equal(tplFields.find(f => f.key === 'tpm_enabled')?.label, 'Virtual TPM 2.0');

  const isoPlan = workflow('isos', 'create', [], defaultScope);
  const isoFields = isoPlan.steps.flatMap(s => s.fields);
  assert.equal(isoFields.find(f => f.key === 'firmware')?.label, 'Guest firmware');
  assert.equal(isoFields.find(f => f.key === 'tpm_enabled')?.label, 'Virtual TPM 2.0');
});

test('unwrap formats Problem JSON details and HTTP/2 empty statusText fallbacks', async () => {
  await assert.rejects(
    () => unwrap(Promise.resolve({
      response: new Response(null, { status: 422, statusText: '' }),
      error: { title: 'Incompatible configuration', detail: 'disk size cannot shrink' }
    })),
    (err: unknown) => {
      assert.ok(err instanceof APIError);
      assert.equal(err.status, 422);
      assert.equal(err.message, '422 · Incompatible configuration: disk size cannot shrink');
      return true;
    }
  );

  await assert.rejects(
    () => unwrap(Promise.resolve({ response: new Response(null, { status: 429, statusText: '' }) })),
    (err: unknown) => {
      assert.ok(err instanceof APIError);
      assert.equal(err.status, 429);
      assert.equal(err.message, '429 · Too many requests');
      return true;
    }
  );

  await assert.rejects(
    () => unwrap(Promise.resolve({ response: new Response(null, { status: 504, statusText: '' }) })),
    (err: unknown) => {
      assert.ok(err instanceof APIError);
      assert.equal(err.status, 504);
      assert.equal(err.message, '504 · Gateway timeout');
      return true;
    }
  );

  await assert.rejects(
    () => unwrap(Promise.resolve({ response: new Response(null, { status: 599, statusText: '' }) })),
    (err: unknown) => {
      assert.ok(err instanceof APIError);
      assert.equal(err.status, 599);
      assert.equal(err.message, '599 · Request failed');
      return true;
    }
  );
});
