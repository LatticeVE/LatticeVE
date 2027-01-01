import { nameOf, title, views, type Action, type Kind, type Row, type Scope } from './model';
import { idRule, schemas } from './operationSchemas';

export type Values = Record<string, string>;
export type Rule = {
  type?: string;
  $ref?: string;
  required?: boolean;
  format?: string;
  writeOnly?: boolean;
  group?: string;
  enum?: readonly (number | string)[];
  default?: number | string | boolean;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  maxItems?: number;
  items?: Rule;
  pattern?: string;
};
export type Field = { key: string; label: string; rule: Rule; locked?: boolean };
type Step = { name: string; fields: Field[] };
type Plan = {
  title: string;
  description: string;
  steps: Step[];
  warning?: string;
  confirm?: string;
  danger?: boolean;
};

type Fields = Record<string, Rule>;
const labels: Values = {
  account_id: 'Account ID', job_id: 'Job ID', zone_id: 'Zone', network_id: 'Project network',
  template_id: 'Template', iso_id: 'Boot ISO', offering_id: 'Instance type', provider_network_id: 'Provider network',
  global: 'Share globally (all projects)',
  external_provider_network_id: 'External provider (SNAT)',
  vpc_id: 'VPC', cidr: 'VPC CIDR', destination_cidr: 'Destination CIDR', next_hop: 'Next hop',
  vpc_a_id: 'VPC A', vpc_b_id: 'VPC B', vip: 'Virtual IP', vip_port: 'VIP port', backends: 'Backends (ip:port per line)',
  ssh_key_id: 'Project SSH key', public_key: 'SSH public key (optional)', token: 'Invite token',
  email: 'Tracking email', expires_in_hours: 'Expires in (hours)',
  security_group_id: 'Security group', port_id: 'Port',
  remote_cidr: 'Remote CIDR', port_start: 'Port start', port_end: 'Port end',
  control_plane_offering_id: 'Control plane instance type', worker_offering_id: 'Worker instance type',
  control_plane_count: 'Control plane nodes', worker_count: 'Worker nodes',
  k3s_version: 'K3s version', cni: 'CNI', ssh_authorized_keys: 'SSH public keys',
  firmware: 'Guest firmware', tpm_enabled: 'Virtual TPM 2.0',
  auto_upgrade_enabled: 'Auto-upgrade', upgrade_channel: 'Upgrade channel',
  auto_heal_enabled: 'Auto-heal unhealthy nodes',
  cloud_init_user_data: 'Cloud-init user data', image_ref: 'Image reference', os_type: 'OS type',
  import_source: 'Image source', source_url: 'Image URL (HTTPS)', source_sha256: 'Expected SHA-256 (optional)',
  cpus: 'vCPUs', minimum_cpus: 'Minimum vCPUs', minimum_memory_bytes: 'Minimum memory',
  memory_bytes: 'Memory', root_disk_bytes: 'Root disk', capacity_bytes: 'Total capacity',
  vcpus: 'vCPUs', public_ipv4: 'Public IPv4 addresses', storage_bytes: 'Storage',
  vlan_id: 'VLAN ID', mtu: 'MTU', ipv4_cidr: 'IPv4 CIDR', ipv4_gateway: 'IPv4 gateway',
  ipv6_prefix: 'IPv6 prefix', ipv6_gateway: 'IPv6 gateway', ipv4_allocation_start: 'IPv4 range start',
  ipv4_allocation_end: 'IPv4 range end', ipv4_enabled: 'IPv4', ipv6_enabled: 'IPv6',
  dhcp4_enabled: 'DHCPv4', dhcp6_enabled: 'DHCPv6', ra_enabled: 'Router advertisements',
  mac_address: 'MAC address', owner_id: 'Owner ID', address: 'Requested IP address',
  certificate_pem: 'CA certificate (PEM)', file: 'Raw disk image', confirm: 'Confirm by typing the exact value',
  expires_in_days: 'Expires in (days)', severity: 'Severity', category: 'Category', title: 'Title', message: 'Message', resource_type: 'Resource type', resource_id: 'Resource ID',
  size_bytes: 'Size', volume_id: 'Volume', vm_id: 'Instance', device_name: 'Device name (optional)',
  source_snapshot_id: 'From snapshot (optional)', include_memory: 'Include memory', quiesce: 'Quiesce filesystem',
  min_members: 'Min members', max_members: 'Max members', desired_members: 'Desired members',
  cooldown_seconds: 'Cooldown (seconds)', scale_up_cpu_percent: 'Scale up CPU (%)', scale_down_cpu_percent: 'Scale down CPU (%)',
  bootable: 'Bootable', url: 'ISO URL', type: 'Affinity policy',
  floating_ip_id: 'Floating IP', public_port: 'Public port', target_ip: 'Target private IP', private_port: 'Private port',
  peer_gateway_ip: 'Remote gateway IP', peer_cidr: 'Remote CIDR', ike_policy: 'IKE policy', esp_policy: 'ESP policy', pre_shared_key: 'Pre-shared key',
  local_asn: 'Local ASN', peer_asn: 'Peer ASN', peer_ip: 'Peer IP', hold_time_seconds: 'Hold time (seconds)', advertise_subnets: 'Advertise VPC subnets',
  path: 'Host mount path', server: 'NFS server', export_path: 'NFS export path', mount_options: 'Mount options',
  volume_group: 'LVM volume group', thin_pool: 'LVM thin pool (optional)',
  monitors: 'Ceph monitors', ceph_pool: 'Ceph RBD pool', ceph_user: 'Ceph client user', secret_uuid: 'Libvirt secret UUID',
  ceph_secret: 'CephX secret (encrypted)'
};

export function storagePoolFieldVisible(key: string, backend: string): boolean {
  switch (key) {
    case 'path': return backend === 'directory' || backend === 'nfs';
    case 'server':
    case 'export_path':
    case 'mount_options': return backend === 'nfs';
    case 'volume_group':
    case 'thin_pool': return backend === 'lvm';
    case 'monitors':
    case 'ceph_pool':
    case 'ceph_user':
    case 'secret_uuid':
    case 'ceph_secret': return backend === 'ceph';
    default: return true;
  }
}

function form(heading: string, description: string, schema: Fields = {}, groups?: Record<string, string[]>): Plan {
  const steps = Object.entries(groups ?? { Details: Object.keys(schema) }).map(([name, keys]) => ({
    name,
    fields: keys.map(key => ({ key, label: labels[key] ?? title(key), rule: schema[key] }))
  }));
  if (groups) steps.push({ name: 'Review', fields: [] });
  return { title: heading, description, steps };
}

function irreversible(heading: string, description: string, warning: string, confirm: string): Plan {
  return {
    ...form(heading, description, { confirm: { type: 'string', required: true } }),
    warning, confirm, danger: true
  };
}

function memberForm(scope: Scope, edit: boolean) {
  const account = scope.memberScope === 'account';
  const plan = form(edit ? 'Update role' : 'Set member role',
    `This replaces any existing ${scope.memberScope} role for the same identity. The issuer must match yours.`,
    account ? schemas.setAccountMember : schemas.setProjectMember);
  for (const field of plan.steps[0].fields) field.locked = edit && field.key !== 'role';
  return plan;
}

const addressing = ['ipv4_cidr', 'ipv4_gateway', 'ipv6_prefix', 'ipv6_gateway'];

export function networkDHCP4Default(prefillValue: string | undefined, providerNetworkID: string | undefined): string {
  if (prefillValue !== undefined && prefillValue !== '') return prefillValue;
  return providerNetworkID ? 'false' : 'true';
}

export function allNetworkRuleWarning(values: Values): string | undefined {
  const cidr = values.remote_cidr?.trim();
  if (values.action !== 'allow' || !cidr || !/\/0+$/.test(cidr)) return;
  const family = cidr.includes(':') ? 'IPv6' : 'IPv4';
  if (values.direction === 'egress') {
    return `Unrestricted destination: this rule allows matching traffic to any ${family} address (${cidr}). Use a narrower CIDR unless this is intentional.`;
  }
  return `Unrestricted source: this rule allows matching traffic from any ${family} address (${cidr}), including the public internet where reachable. Use a narrower CIDR unless this is intentional.`;
}

export function workflow(kind: Kind, action: Action, rows: Row[], scope: Scope, prefill?: Values): Plan {
  if (kind === 'networks' && action === 'create' && prefill?.vpc_id) {
    const plan = form('Add subnet', 'Connect a routed subnet to this VPC. Review the suggested IPv4 range and DHCP settings before creating it.', {
      ...schemas.createProjectNetwork,
      topology: { ...schemas.createProjectNetwork.topology, default: 'routed' },
      ipv4_cidr: { ...schemas.createProjectNetwork.ipv4_cidr, required: true }
    }, {
      Subnet: ['name', 'zone_id', 'vpc_id'],
      Addressing: addressing,
      Services: ['dhcp4_enabled', 'dhcp6_enabled', 'ra_enabled']
    });
    for (const field of plan.steps[0].fields) field.locked = field.key === 'zone_id' || field.key === 'vpc_id';
    return plan;
  }
  if (kind === 'port-forwarding' && action === 'create' && prefill?.floating_ip_id) {
    const plan = form('Add port forwarding rule', 'Forward a TCP or UDP port from this Floating IP to a private instance IP.', schemas.createPortForwardingRule);
    for (const field of plan.steps[0].fields) field.locked = field.key === 'floating_ip_id';
    return plan;
  }
  if ((kind === 'vpn-tunnels' || kind === 'bgp-peers') && action === 'create' && prefill?.vpc_id) {
    const plan = kind === 'vpn-tunnels'
      ? form('Create site-to-site VPN tunnel', 'Connect this VPC to a remote gateway over IPsec or WireGuard.', schemas.createVPNTunnel)
      : form('Add BGP peer', 'Configure an eBGP/iBGP neighbor for dynamic route exchange on this VPC.', schemas.createBGPPeer);
    for (const field of plan.steps[0].fields) field.locked = field.key === 'vpc_id';
    return plan;
  }
  const target = rows[0];
  switch (action) {
    case 'account': return form('Create account', 'Save the returned account ID to create projects and manage membership.', schemas.createAccount);
    case 'track': return form('Track job', 'Look up a VM operation in the current project by its job ID.', { job_id: idRule });
    case 'edit':
      if (kind === 'zones') return form('Rename zone', 'Update this zone name or description.', schemas.updateZone);
      if (kind === 'projects') return form('Rename project', 'Update this project name.', schemas.updateProject);
      if (kind === 'vpcs') return form('Rename VPC', 'Update this VPC name.', schemas.updateVPC);
      if (kind === 'provider-networks') return form(
        'Edit IPv4 allocation pool',
        `Update the start and end IPv4 addresses used for Floating IPs and VPC SNAT inside ${target?.ipv4_cidr || 'this provider network'}${target?.ipv4_gateway ? ` (excluding gateway ${target.ipv4_gateway})` : ''}. Currently allocated IPs must remain inside the new range.`,
        schemas.updateProviderNetwork
      );
      return memberForm(scope, true);
    case 'join': return form('Join host', 'Register this host and issue a one-time enrollment token. The agent must still enroll and report capacity.', schemas.joinHostToZone);
    case 'enrollment': return {
      ...form('Issue enrollment token', 'Issue a new one-time token valid for 15 minutes. The controller needs HTTPS and a host-agent CA.'),
      warning: 'This supersedes prior enrollment tokens and certificates for this host. Be ready to re-enroll the agent.', danger: true
    };
    case 'import':
      if (kind === 'isos') return form('Upload ISO image', 'Upload an ISO image into Secondary Storage. The controller computes its SHA-256 digest and marks the ISO ready.', { file: { type: 'file', required: true } });
      return form('Import image', 'Upload the raw disk image. The controller verifies its SHA-256 digest and marks the template ready.', { file: { type: 'file', required: true } });
    case 'create-template':
      if (kind === 'vm-snapshots') {
        return form('Create template from snapshot', 'Export this ready snapshot’s root disk into Secondary Storage as a reusable template without stopping the instance.', schemas.createTemplateFromSnapshot);
      }
      return form('Create template from instance', 'Export this stopped instance’s root disk into Secondary Storage as a reusable template. The export runs in the background on the compute host.', schemas.createTemplateFromVM);
    case 'eject-iso':
      return {
        ...form('Eject boot ISO', 'Detach the boot ISO from this instance so future boots start from the root hard disk.'),
        warning: 'If the instance is currently running, restart it after ejecting so the guest boots from the hard disk.'
      };
    case 'start': case 'stop': return {
      ...form(`${title(action)} ${rows.length > 1 ? `${rows.length} VMs` : 'VM'}`, 'Each VM receives a separate job. Follow progress in Jobs.'),
      warning: action === 'stop' ? 'Stopping a VM interrupts running workloads. Save any unsaved work before continuing.' : undefined
    };
    case 'delete':
      if (rows.length > 1) {
        const label = views[kind][0].toLowerCase();
        const verb = kind === 'floating-ips' ? 'Release' : (kind === 'invites' || kind === 'api-keys') ? 'Revoke' : 'Delete';
        const hasRunningVM = kind === 'vms' && rows.some(r => r.state === 'running');
        return irreversible(
          `${verb} ${rows.length} ${label}`,
          `${verb} ${rows.length} selected ${label}.`,
          hasRunningVM
            ? 'This cannot be undone. Running instances will be force-stopped and their root disks destroyed.'
            : 'This cannot be undone. Resources still referenced by active workloads will be rejected by the controller.',
          `${verb.toUpperCase()} ${rows.length}`
        );
      }
      if (kind === 'vms') return irreversible('Delete VM', 'Queue a deletion job for this VM.',
        target?.state === 'running'
          ? 'This instance is currently running. Deleting it will force-stop the guest and permanently destroy its root disk. This cannot be undone.'
          : 'This cannot be undone. Back up the root disk and any data you need before deletion.',
        nameOf(target));
      if (kind === 'instance-types') return irreversible('Delete instance type', 'Remove this instance type from the catalog.', 'Instance types referenced by active VMs, K3s clusters, or AutoScale groups cannot be deleted. This cannot be undone.', nameOf(target));
      if (kind === 'networks') return irreversible('Delete network', 'Remove this subnet or network.', 'Ensure no active ports or workloads are attached.', nameOf(target));
      if (kind === 'vpcs') return irreversible('Delete VPC', 'Remove this VPC and its logical router.', 'Delete all subnets, peerings, and load balancers in this VPC first.', nameOf(target));
      if (kind === 'vpc-peerings') return irreversible('Delete VPC peering', 'Remove this peering link and its inter-VPC routes.', 'Traffic between the peered VPCs will stop immediately.', nameOf(target));
      if (kind === 'load-balancers') return irreversible('Delete load balancer', 'Remove this OVN L4 load balancer.', 'VIP traffic will stop forwarding to backends.', nameOf(target));
      if (kind === 'security-groups') return irreversible('Delete security group', 'Remove this security group and its OVN ACLs.', 'Ports currently attached to this security group will lose its firewall rules.', nameOf(target));
      if (kind === 'floating-ips') return irreversible('Release floating IP', 'Release this floating IP back to the provider network pool.', 'Any NAT mapping for this address will stop working.', nameOf(target));
      if (kind === 'ssh-keys') return irreversible('Delete SSH key', 'Remove this SSH key from the project catalog.', 'Existing VMs keep their authorized_keys, but new VMs cannot select this key.', nameOf(target));
      if (kind === 'invites') return irreversible('Revoke invite', 'Invalidate this pending invite token.', 'No one will be able to redeem this token after it is revoked.', nameOf(target));
      if (kind === 'api-keys') return irreversible('Revoke API key', 'Revoke this API key immediately. Any scripts or CI jobs using it will receive 401 Unauthorized.', 'This action cannot be undone.', nameOf(target));
      if (kind === 'volumes') return irreversible('Delete volume', 'Permanently delete this detached data volume.', 'All data on this volume will be lost. Detach it and remove snapshots first.', nameOf(target));
      if (kind === 'volume-snapshots') return irreversible('Delete volume snapshot', 'Delete this volume snapshot.', 'This cannot be undone.', nameOf(target));
      if (kind === 'vm-snapshots') return irreversible('Delete instance snapshot', 'Delete this instance snapshot.', 'This cannot be undone.', nameOf(target));
      if (kind === 'instance-groups') return irreversible('Delete instance group', 'Delete this instance group (member instances are not deleted).', 'This cannot be undone.', nameOf(target));
      if (kind === 'affinity-groups') return irreversible('Delete affinity group', 'Delete this affinity group.', 'Scheduling constraints for member instances will be removed.', nameOf(target));
      if (kind === 'autoscale-groups') return irreversible('Delete AutoScale group', 'Delete this AutoScale group.', 'Automatic scaling policies for this group will stop.', nameOf(target));
      if (kind === 'isos') return irreversible('Delete ISO', 'Delete this detached ISO record.', 'This cannot be undone.', nameOf(target));
      if (kind === 'port-forwarding') return irreversible('Delete port forwarding rule', 'Remove this port forwarding rule.', 'Traffic to this public port will stop forwarding.', nameOf(target));
      if (kind === 'vpn-tunnels') return irreversible('Delete VPN tunnel', 'Remove this site-to-site VPN tunnel.', 'Site-to-site connectivity to the remote CIDR will stop.', nameOf(target));
      if (kind === 'bgp-peers') return irreversible('Delete BGP peer', 'Remove this BGP peer session.', 'Dynamic routes exchanged with this peer will be withdrawn.', nameOf(target));
      if (kind === 'zones') return irreversible('Delete zone', 'Remove this empty zone. Zones with active hosts, storage pools, provider networks, VPCs, networks, or volumes cannot be deleted.', 'This cannot be undone.', nameOf(target));
      if (kind === 'projects') return irreversible('Delete project', 'Remove this empty project. Projects with active workloads, networks, VPCs, volumes, or in-flight jobs cannot be deleted.', 'This cannot be undone.', nameOf(target));
      if (kind === 'templates') return irreversible('Delete template', 'Remove this template from the catalog.', 'Templates referenced by active VMs or K3s clusters cannot be deleted. This cannot be undone.', nameOf(target));
      return irreversible('Delete cluster', 'Mark this K3s cluster for deletion.', 'Cluster workloads and nodes are at risk of permanent loss. Back up your data and move workloads first.', nameOf(target));
    case 'attach':
      if (kind === 'instance-groups') return form('Add instance to group', 'Add a project instance to this group.', schemas.addInstanceGroupVM);
      if (kind === 'affinity-groups') return form('Add instance to affinity group', 'Add a project instance to this affinity/anti-affinity group.', schemas.addAffinityGroupVM);
      if (kind === 'isos') return form('Attach ISO', 'Mount this ISO image to an instance CD-ROM drive.', schemas.attachISO);
      return form('Attach volume', 'Attach this volume to an instance as a virtio block device.', schemas.attachVolume);
    case 'detach':
      if (kind === 'isos') return form('Detach ISO', 'Eject this ISO from its current instance.');
      return { ...form('Detach volume', 'Detach this volume from its current instance.'), warning: 'Ensure the guest has unmounted the filesystem before detaching.' };
    case 'resize': return form('Resize volume', 'Grow this volume to a larger size (512-byte aligned, minimum 1 GiB).', schemas.resizeVolume);
    case 'revert': return { ...form('Revert instance to snapshot', 'Restore this stopped instance to the selected snapshot state.'), warning: 'Changes made since this snapshot was taken will be discarded. The instance must be stopped.' };
    case 'acknowledge': return form('Acknowledge alert', 'Mark this alert as acknowledged by your operator account.');
    case 'resolve': return form('Resolve alert', 'Mark this alert as resolved.');
    case 'accept-invite': return form('Accept invite', 'Redeem a one-time token to join an account or project as your signed-in identity. The tracking email is not verified and does not restrict who can redeem the token. Only use a token you received through a trusted channel.', schemas.acceptInvite);
    case 'add-route': return form('Add VPC static route', 'Add a custom IPv4 route on the VPC logical router.', schemas.addVPCRoute);
    case 'update-backends': return form('Update load balancer backends', 'Replace backend targets (one ip:port per line).', {
      backends: { type: 'string', required: true }
    });
    case 'add-rule': return form('Add security group rule', 'Enter the remote CIDR, such as 192.0.2.0/24 or 2001:db8::/64, then review the rule. Use 0.0.0.0/0 or ::/0 only if you intend to match every address in that IP family.', schemas.addSecurityGroupRule, {
      Rule: Object.keys(schemas.addSecurityGroupRule)
    });
    case 'attach-sg': return form('Attach security group', 'Apply a project security group to this port.', schemas.attachPortSecurityGroup);
    case 'associate': return form('Associate floating IP', 'Map this floating IP (1:1 NAT) to a project port.', schemas.associateFloatingIP);
    case 'disassociate': return { ...form('Disassociate floating IP', 'Remove the 1:1 NAT mapping from the current port.'), warning: 'Traffic to this floating IP will stop reaching the instance.' };
    case 'create-global':
      if (kind === 'templates') return form('Register global template', 'Register a global template visible to all projects and import its image from an HTTPS URL or local raw file.', {
        ...schemas.createTemplate,
        import_source: { type: 'string', enum: ['url', 'file'], default: 'url', required: true },
        file: { type: 'file', required: false }
      }, {
        Image: ['name', 'image_ref', 'os_type', 'format', 'architecture', 'firmware', 'tpm_enabled', 'k3s_version'],
        Source: ['import_source', 'source_url', 'source_sha256', 'file'],
        Requirements: ['minimum_cpus', 'minimum_memory_bytes']
      });
      if (kind === 'instance-types') return form('Create global instance type', 'Define a global instance type visible to all projects.', schemas.createInstanceType);
      return form('Create global network profile', 'Define a global network profile visible to all projects.', schemas.createNetworkProfile);
    case 'scale':
      if (kind === 'autoscale-groups') return form('Scale AutoScale group', 'Adjust desired, min, max members or enable/disable scaling.', schemas.scaleAutoScaleGroup);
      return {
        ...form('Scale or upgrade cluster', 'Only changed counts or versions are submitted.', schemas.scaleK3sCluster),
        warning: 'Scaling down removes nodes. Version changes and node removal can interrupt workloads.'
      };
    case 'kubeconfig': return { ...form('Download kubeconfig', 'Download the cluster configuration as a YAML file.'), warning: 'This file may grant cluster access. Store it securely.' };
    case 'allocate': return form('Allocate IP', 'Public addresses can be assigned automatically. The current controller requires an explicit private address.', schemas.allocatePortIP);
    case 'enable': return { ...form('Enable provider network', 'Make this mapping available for project networks.'), warning: 'Verify the host bridge mapping and external connectivity before enabling.' };
    case 'disable': return { ...form('Disable provider network', 'Disable this provider network mapping.'), warning: 'Check dependent networks before disabling. New connections and public allocations may be affected.', danger: true };
    case 'promote': return { ...form('Promote agent CA', 'Activate the staged certificate authority.'), warning: 'Confirm that agents trust the new CA before changing the active signing authority.' };
    case 'retire': return irreversible('Retire agent CA', 'Retire this non-active authority.', 'Agents still using certificates from this CA may lose access. Confirm rotation is complete.', target.fingerprint);
    case 'revoke': return irreversible('Revoke role', `Remove the ${target.role} assignment for this ${scope.memberScope}.`, 'The principal will lose access granted by this role. Check dependent services first.', target.subject);
  }
  switch (kind) {
    case 'vms': return form('Launch VM', 'Submit a VM request. A queued job does not mean the guest is running.',
      { ...schemas.createProjectVM, ssh_key_id: idRule }, {
      Compute: ['name', 'template_id', 'iso_id', 'offering_id', 'root_disk_bytes'], Configuration: ['network_id', 'ssh_key_id', 'cloud_init_user_data']
    });
    case 'clusters': return form('Create K3s cluster', 'Configure the cluster and save the one-time join token after creation.',
      { ...schemas.createK3sCluster, ssh_key_id: idRule }, {
      Cluster: ['name', 'network_id', 'k3s_version', 'cni'],
      Nodes: ['template_id', 'runtime', 'control_plane_offering_id', 'control_plane_count', 'worker_offering_id', 'worker_count'],
      Access: ['ssh_key_id', 'ssh_authorized_keys']
    });
    case 'ssh-keys': return form('Create SSH key', 'Leave Public key blank to generate a new Ed25519 keypair, or paste an existing OpenSSH public key.', schemas.createSSHKey);
    case 'instance-groups': return form('Create instance group', 'Group related instances for organization and bulk management.', schemas.createInstanceGroup);
    case 'affinity-groups': return form('Create affinity group', 'Enforce host placement rules (anti-affinity spreads instances across different hosts).', schemas.createAffinityGroup);
    case 'autoscale-groups': return form('Create AutoScale group', 'Define min/max/desired capacity and CPU scaling thresholds.', schemas.createAutoScaleGroup, {
      Group: ['name', 'template_id', 'offering_id', 'network_id', 'storage_pool_id'],
      Scaling: ['min_members', 'max_members', 'desired_members', 'cooldown_seconds', 'scale_up_cpu_percent', 'scale_down_cpu_percent']
    });
    case 'isos': return form('Register ISO', 'Import an ISO image into Secondary Storage from an HTTPS URL or upload a local .iso file.', {
      ...schemas.createISO,
      import_source: { type: 'string', enum: ['url', 'file'], default: 'url', required: true },
      file: { type: 'file', required: false }
    }, {
      ISO: ['name', 'os_type', 'architecture', 'firmware', 'tpm_enabled', 'bootable'],
      Source: ['import_source', 'source_url', 'source_sha256', 'file']
    });
    case 'volumes': return form('Create volume', 'Create a standalone data volume (minimum 1 GiB, 512-byte aligned) in the selected zone.', schemas.createVolume);
    case 'volume-snapshots': return form('Create volume snapshot', 'Capture a point-in-time snapshot of a project volume.', schemas.createVolumeSnapshot);
    case 'vm-snapshots': return form('Create instance snapshot', 'Capture a point-in-time snapshot of an instance.', schemas.createVMSnapshot);
    case 'accounts': return form('Create account', 'Create a tenant account.', schemas.createAccount);
    case 'invites': return form('Create invite', `Create a one-time token for this ${scope.memberScope}. The email is for tracking only; no email is sent or verified. Any authenticated holder can redeem the token, so share it only through a trusted channel.`,
      scope.memberScope === 'account' ? schemas.createAccountInvite : schemas.createProjectInvite);
    case 'networks': return form('Create network', 'Choose Routed for a VPC subnet, or L2 for a direct LAN/VLAN bridge or isolated L2 switch.', {
      ...schemas.createProjectNetwork,
      topology: { ...schemas.createProjectNetwork.topology, required: true, default: 'routed' }
    }, {
      Network: ['name', 'zone_id', 'topology', 'vpc_id', 'provider_network_id'],
      Addressing: addressing,
      Services: ['dhcp4_enabled', 'dhcp6_enabled', 'ra_enabled']
    });
    case 'vpcs': return form('Create VPC', 'Create a multi-subnet VPC with an isolated OVN logical router and optional SNAT gateway.', schemas.createVPC);
    case 'vpc-peerings': return form('Create VPC peering', 'Connect two non-overlapping VPCs in the same zone with a private /30 transit link.', schemas.createVPCPeering);
    case 'load-balancers': return form('Create load balancer', 'Create an OVN L4 load balancer attached to a VPC router and its subnets.', {
      ...schemas.createLoadBalancer,
      backends: { type: 'string', required: true }
    });
    case 'port-forwarding': return form('Create port forwarding rule', 'Forward a TCP or UDP port from a project Floating IP to a private instance IP.', schemas.createPortForwardingRule);
    case 'vpn-tunnels': return form('Create site-to-site VPN tunnel', 'Connect a VPC to a remote gateway over IPsec or WireGuard.', schemas.createVPNTunnel);
    case 'bgp-peers': return form('Add BGP peer', 'Configure an eBGP/iBGP neighbor for dynamic route exchange on a VPC.', schemas.createBGPPeer);
    case 'usage': return form('Capture usage snapshot', 'Record a point-in-time metering snapshot of active project resources.');
    case 'security-groups': return form('Create security group', 'Define an OVN port-group firewall for project ports.', schemas.createSecurityGroup);
    case 'floating-ips': return form('Allocate floating IP', 'Allocate a public IP from a provider network’s IPv4 allocation pool (configured under Infrastructure → Provider networks). Optionally associate it 1:1 immediately.', schemas.createFloatingIP);
    case 'provider-networks': return form('Register provider network', 'New mappings start disabled. Verify connectivity before enabling.', schemas.registerProviderNetwork, {
      Mapping: ['name', 'physical_network', 'vlan_id', 'mtu'],
      Addressing: ['ipv4_cidr', 'ipv4_gateway', 'ipv4_allocation_start', 'ipv4_allocation_end', 'ipv6_prefix', 'ipv6_gateway']
    });
    case 'network-profiles': return form('Create network profile', 'Set the topology and address services available to project networks.', schemas.createNetworkProfile);
    case 'ports': return form('Create port', 'Attach a network port to an owner in the selected network.', schemas.createNetworkPort);
    case 'projects': return form('Create project', 'Set optional hard limits. Leave a limit blank for no explicit quota.', { account_id: idRule, ...schemas.createProject }, {
      Project: ['account_id', 'name'], Quotas: Object.keys(schemas.createProject).filter(key => key !== 'name')
    });
    case 'members': return memberForm(scope, false);
    case 'hosts': return form('Register host', 'Register inventory only. The host starts as discovered without enrollment or capacity.', schemas.registerZoneHost);
    case 'storage-pools': return form('Register storage pool', 'Available capacity remains zero until an agent verifies the pool.', schemas.registerZoneStoragePool);
    case 'instance-types': return form('Create instance type', 'Define requested compute resources. This does not reserve host capacity.', schemas.createInstanceType);
    case 'templates': return form('Register template', 'Register a template and import its image from an HTTPS URL or upload a local raw disk image.', {
      ...schemas.createTemplate,
      import_source: { type: 'string', enum: ['url', 'file'], default: 'url', required: true },
      file: { type: 'file', required: false }
    }, {
      Image: ['name', 'image_ref', 'os_type', 'format', 'architecture', 'firmware', 'tpm_enabled', 'k3s_version'],
      Source: ['import_source', 'source_url', 'source_sha256', 'file'],
      Requirements: ['minimum_cpus', 'minimum_memory_bytes']
    });
    case 'agent-ca': return form('Stage agent CA', 'Add the public CA certificate for rotation. Do not paste a private key.', schemas.stageAgentCA);
    case 'zones': return form('Create zone', 'Create a zone in inventory. This does not provision hosts.', schemas.createZone);
    case 'oidc-providers': return form('Add SSO / OIDC provider', 'Use the SSO / OIDC settings page to configure providers.', schemas.createOIDCProvider);
    case 'backup-targets': return { title: 'Backup targets', description: 'Use the Backup targets view to manage S3 and NFS backup targets.', steps: [] };
    case 'backups': return { title: 'Backups', description: 'Use the Backups view to manage off-cluster backups, schedules, and restores.', steps: [] };
    case 'local-users': return { title: 'Local users', description: 'Use the Local users settings page to manage local accounts.', steps: [] };
    case 'smtp': return { title: 'Email / SMTP', description: 'Use the Email / SMTP settings page to configure SMTP delivery.', steps: [] };
    case 'api-keys': return form('Create API key', 'Generate a long-lived API key for automation and CLI access. The secret is shown only once.', schemas.createAPIKey);
    case 'alerts': return form('Create alert', 'Publish an operational alert for system administrators.', schemas.createAlert);
    case 'events': return form('Events', 'Audit events are recorded automatically on API mutations.');
    case 'roles': return { title: 'Roles', description: 'Role definitions are fixed by the API.', steps: [] };
    case 'jobs': return form('Track job', 'Look up a VM operation by its job ID.', { job_id: idRule });
  }
}

export function initialValues(plan: Plan, action: Action, scope: Scope, row: Row | undefined, issuer: string): Values {
  const values: Values = {};
  for (const { fields } of plan.steps) {
    for (const { key, rule } of fields) {
      if (action === 'edit' || action === 'scale') {
        values[key] = (action === 'scale' && key === 'template_id') ? '' : String(row?.[key] ?? '');
      }
      else if (action === 'update-backends') {
        values[key] = Array.isArray(row?.backends) ? row.backends.map((b: { ip: string; port: number }) => `${b.ip}:${b.port}`).join('\n') : '';
      }
      else if (action === 'add-rule') {
        const defaults: Values = { direction: 'ingress', priority: '1000', action: 'allow', protocol: 'tcp' };
        values[key] = defaults[key] ?? String(rule.default ?? '');
      }
      else if (action === 'create-template') {
        if (key === 'name') values[key] = row?.name ? `${row.name}-template` : '';
        else if (key === 'minimum_cpus') values[key] = String(row?.cpus ?? 1);
        else if (key === 'minimum_memory_bytes') {
          const fallbackBytes = plan.title.toLowerCase().includes('snapshot') ? 1024 * 1024 ** 2 : 536870912;
          values[key] = String(Math.max(1, Math.round((row?.memory_bytes ?? fallbackBytes) / (1024 ** 2))));
          values['minimum_memory_bytes:unit'] = 'MiB';
        } else if (rule.type === 'boolean') values[key] = String(rule.default ?? false);
        else values[key] = String(rule.default ?? '');
      }
      else if (key === 'issuer') values[key] = issuer;
      else if (key === 'account_id') values[key] = scope.accountID;
      else if (key === 'zone_id') values[key] = scope.zoneID;
      else if (rule.type === 'boolean') values[key] = String(rule.default ?? false);
      else values[key] = String(rule.default ?? '');
    }
  }
  return values;
}
