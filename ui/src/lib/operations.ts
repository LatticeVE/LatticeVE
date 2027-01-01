import { unwrap, type Client } from './api';
import type { components } from './schema';
import { bytes, type Row, type Scope } from './model';
import { body, parseBackends, type InputContext } from './operationInput';
import { scopedHref } from './scopeLinks';

export type Receipt = {
  title: string;
  description: string;
  fields?: Record<string, string>;
  secret?: boolean;
  download?: { filename: string; content: string; label?: string; mime?: string };
  link?: { label: string; href: string };
};

export type Track = (id: string, job?: components['schemas']['Job']) => void;

type Submission = InputContext & {
  client: Client;
  upload: (path: string, file: File, onProgress?: (loaded: number, total: number) => void) => Promise<Record<string, unknown>>;
  onProgress?: (loaded: number, total: number) => void;
  scope: Scope;
  track: Track;
  requestKey: () => string;
};

function vmJobReceipt(title: string, scope: Scope, jobID: string): Receipt {
  return {
    title,
    description: 'The controller accepted the request. Follow its progress in Jobs.',
    fields: { 'Job ID': jobID },
    link: { label: 'View job', href: scopedHref(`/jobs/${encodeURIComponent(jobID)}`, scope) }
  };
}

export async function queueVMAction(client: Client, projectID: string, vmID: string, action: 'start' | 'stop' | 'delete', idempotencyKey: string, track: Track): Promise<string> {
  const result = await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/actions', {
    params: { path: { projectID, vmID }, header: { 'Idempotency-Key': idempotencyKey } }, body: { action }
  }));
  track(result.job_id);
  return result.job_id;
}

function enrollment(token: string, ttl: number, hostID: string, clusterID?: string): Receipt {
  return {
    title: 'Enrollment token issued', secret: true,
    description: `Transfer the token securely to this host. It expires in ${ttl / 60} minutes and cannot be retrieved again.`,
    fields: { 'Enrollment token': token, 'Host ID': hostID, ...(clusterID ? { 'Cluster ID': clusterID } : {}) }
  };
}

function download(name: string, yaml: string) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([yaml], { type: 'application/yaml' }));
  link.download = `${name.replace(/[^a-z0-9._-]/gi, '-')}-kubeconfig.yaml`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export async function submit(ctx: Submission): Promise<Receipt | string> {
  const { client, upload, onProgress, action, kind, scope, values, file, track, requestKey } = ctx;
  const { projectID, zoneID, accountID, networkID } = scope;
  const project = { path: { projectID } };
  const zone = { path: { zoneID } };
  const row: Row = ctx.row!;
  switch (action) {
    case 'account': {
      const { account } = await unwrap(client.POST('/api/v1/accounts', { body: body('createAccount', values) }));
      return { title: 'Account created', description: 'Save this ID for project creation and membership. Accounts cannot be listed separately.', fields: { Account: account.name, 'Account ID': account.id } };
    }
    case 'edit': {
      if (kind === 'zones') {
        await unwrap(client.PATCH('/api/v1/zones/{zoneID}', { params: { path: { zoneID: row.id } }, body: body('updateZone', values) }));
        return 'Zone updated';
      }
      if (kind === 'projects') {
        await unwrap(client.PATCH('/api/v1/projects/{projectID}', { params: { path: { projectID: row.id } }, body: body('updateProject', values) }));
        return 'Project updated';
      }
      if (kind === 'vpcs') {
        await unwrap(client.PATCH('/api/v1/projects/{projectID}/vpcs/{vpcID}', { params: { path: { projectID: row.project_id ?? projectID, vpcID: row.id } }, body: body('updateVPC', values) }));
        return 'VPC renamed';
      }
      if (kind === 'provider-networks') {
        await unwrap(client.PATCH('/api/v1/zones/{zoneID}/provider-networks/{providerNetworkID}', {
          params: { path: { zoneID: row.zone_id ?? zoneID, providerNetworkID: row.id } },
          body: body('updateProviderNetwork', values)
        }));
        return 'Provider network pool updated';
      }
      if (scope.memberScope === 'account') {
        await unwrap(client.POST('/api/v1/accounts/{accountID}/members', { params: { path: { accountID } }, body: body('setAccountMember', values) }));
      } else {
        await unwrap(client.POST('/api/v1/projects/{projectID}/members', { params: project, body: body('setProjectMember', values) }));
      }
      return 'Member role saved';
    }
    case 'revoke':
      if (scope.memberScope === 'account') {
        await unwrap(client.DELETE('/api/v1/accounts/{accountID}/members/{memberID}', { params: { path: { accountID, memberID: row.id } } }));
      } else {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/members/{memberID}', { params: { path: { projectID, memberID: row.id } } }));
      }
      return 'Role revoked';
    case 'enrollment': {
      const result = await unwrap(client.POST('/api/v1/zones/{zoneID}/hosts/{hostID}/enrollment', { params: { path: { zoneID, hostID: row.id } } }));
      return enrollment(result.token, result.expires_in_seconds, row.id);
    }
    case 'join': {
      const result = await unwrap(client.POST('/api/v1/zones/{zoneID}/hosts/join', { params: zone, body: body('joinHostToZone', values) }));
      return enrollment(result.enrollment_token, result.expires_in_seconds, result.host.id, result.cluster_id);
    }
    case 'promote':
      await unwrap(client.POST('/api/v1/cluster/agent-ca/promote', { body: { fingerprint: row.fingerprint } }));
      return 'Agent CA promoted';
    case 'retire':
      await unwrap(client.POST('/api/v1/cluster/agent-ca/retire', { body: { fingerprint: row.fingerprint } }));
      return 'Agent CA retired';
    case 'enable': case 'disable': {
      const state = action === 'enable' ? 'enabled' : 'disabled';
      await unwrap(client.POST('/api/v1/zones/{zoneID}/provider-networks/{providerNetworkID}/state', {
        params: { path: { zoneID, providerNetworkID: row.id } }, body: { state }
      }));
      return `Provider network ${state}`;
    }
    case 'allocate': {
      const { allocation } = await unwrap(client.POST('/api/v1/projects/{projectID}/ports/{portID}/allocations', {
        params: { path: { projectID, portID: row.id } }, body: body('allocatePortIP', values)
      }));
      return {
        title: 'IP allocated', description: 'Save this address now. Port listings do not include allocations.',
        fields: { 'IP address': allocation.address, Type: allocation.allocation_type, 'Port ID': allocation.port_id, 'Network ID': allocation.network_id }
      };
    }
    case 'import': {
      if (kind === 'isos') {
        if (!file) throw new Error('Choose an ISO image.');
        const isoProjectID = row.project_id ?? projectID;
        const path = `/api/v1/projects/${encodeURIComponent(isoProjectID)}/isos/${encodeURIComponent(row.id)}/import`;
        const result = await upload(path, file, onProgress) as { raw_sha256: string; size_bytes: number };
        return { title: 'ISO ready', description: 'The controller verified and stored the ISO in Secondary Storage.', fields: { 'SHA-256': result.raw_sha256, Size: bytes(result.size_bytes) } };
      }
      if (!file) throw new Error('Choose a raw image.');
      const path = row.project_id
        ? `/api/v1/projects/${encodeURIComponent(row.project_id)}/templates/${encodeURIComponent(row.id)}/import`
        : `/api/v1/templates/${encodeURIComponent(row.id)}/import`;
      const result = await upload(path, file, onProgress) as { raw_sha256: string; raw_size_bytes: number };
      return { title: 'Template ready', description: 'The controller verified and stored the image.', fields: { 'SHA-256': result.raw_sha256, Size: bytes(result.raw_size_bytes) } };
    }
    case 'create-template': {
      if (kind === 'vm-snapshots') {
        const res = await unwrap(client.POST('/api/v1/projects/{projectID}/vm-snapshots/{snapshotID}/create-template', {
          params: { path: { projectID: row.project_id ?? projectID, snapshotID: row.id } },
          body: body('createTemplateFromSnapshot', values)
        }));
        return {
          title: 'Template export queued',
          description: 'The compute host is exporting the snapshot root disk into Secondary Storage without stopping the live instance.',
          fields: { Template: res.template.name, 'Template ID': res.template.id, State: res.template.state },
          link: { label: 'View template', href: scopedHref(`/templates/${encodeURIComponent(res.template.id)}`, scope) }
        };
      }
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/create-template', {
        params: { path: { projectID: row.project_id ?? projectID, vmID: row.id } },
        body: body('createTemplateFromVM', values)
      }));
      return {
        title: 'Template export queued',
        description: 'The compute host is exporting the stopped instance root disk into Secondary Storage.',
        fields: { Template: res.template.name, 'Template ID': res.template.id, State: res.template.state },
        link: { label: 'View template', href: scopedHref(`/templates/${encodeURIComponent(res.template.id)}`, scope) }
      };
    }
    case 'eject-iso': {
      await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/iso/detach', {
        params: { path: { projectID: row.project_id ?? projectID, vmID: row.id } }
      }));
      return 'Boot ISO ejected';
    }
    case 'accept-invite': {
      const res = await unwrap(client.POST('/api/v1/invites/accept', { body: { token: values.token.trim() } }));
      return `Joined ${res.invite.scope} as ${res.member.role}`;
    }
    case 'acknowledge':
      await unwrap(client.POST('/api/v1/alerts/{alertID}/acknowledge', { params: { path: { alertID: row.id } } }));
      return 'Alert acknowledged';
    case 'resolve':
      await unwrap(client.POST('/api/v1/alerts/{alertID}/resolve', { params: { path: { alertID: row.id } } }));
      return 'Alert resolved';
    case 'attach':
      if (kind === 'instance-groups') {
        await unwrap(client.POST('/api/v1/projects/{projectID}/instance-groups/{groupID}/vms', {
          params: { path: { projectID, groupID: row.id } }, body: body('addInstanceGroupVM', values)
        }));
        return 'Instance added to group';
      }
      if (kind === 'affinity-groups') {
        await unwrap(client.POST('/api/v1/projects/{projectID}/affinity-groups/{groupID}/vms', {
          params: { path: { projectID, groupID: row.id } }, body: body('addAffinityGroupVM', values)
        }));
        return 'Instance added to affinity group';
      }
      if (kind === 'isos') {
        await unwrap(client.POST('/api/v1/projects/{projectID}/isos/{isoID}/attach', {
          params: { path: { projectID, isoID: row.id } }, body: body('attachISO', values)
        }));
        return 'ISO attached';
      }
      await unwrap(client.POST('/api/v1/projects/{projectID}/volumes/{volumeID}/attach', {
        params: { path: { projectID, volumeID: row.id } }, body: body('attachVolume', values)
      }));
      return 'Volume attached';
    case 'detach':
      if (kind === 'isos') {
        await unwrap(client.POST('/api/v1/projects/{projectID}/isos/{isoID}/detach', {
          params: { path: { projectID, isoID: row.id } }
        }));
        return 'ISO detached';
      }
      await unwrap(client.POST('/api/v1/projects/{projectID}/volumes/{volumeID}/detach', {
        params: { path: { projectID, volumeID: row.id } }
      }));
      return 'Volume detached';
    case 'resize':
      await unwrap(client.POST('/api/v1/projects/{projectID}/volumes/{volumeID}/resize', {
        params: { path: { projectID, volumeID: row.id } }, body: body('resizeVolume', values)
      }));
      return 'Volume resized';
    case 'revert':
      await unwrap(client.POST('/api/v1/projects/{projectID}/vm-snapshots/{snapshotID}/revert', {
        params: { path: { projectID, snapshotID: row.id } }
      }));
      return 'Instance reverted to snapshot';
    case 'add-rule':
      await unwrap(client.POST('/api/v1/projects/{projectID}/security-groups/{securityGroupID}/rules', {
        params: { path: { projectID, securityGroupID: row.id } }, body: body('addSecurityGroupRule', values)
      }));
      return 'Security group rule added';
    case 'attach-sg':
      await unwrap(client.POST('/api/v1/projects/{projectID}/ports/{portID}/security-groups', {
        params: { path: { projectID, portID: row.id } }, body: body('attachPortSecurityGroup', values)
      }));
      return 'Security group attached';
    case 'associate':
      await unwrap(client.POST('/api/v1/projects/{projectID}/floating-ips/{floatingIPID}/associate', {
        params: { path: { projectID, floatingIPID: row.id } }, body: body('associateFloatingIP', values)
      }));
      return 'Floating IP associated';
    case 'disassociate':
      await unwrap(client.POST('/api/v1/projects/{projectID}/floating-ips/{floatingIPID}/disassociate', {
        params: { path: { projectID, floatingIPID: row.id } }
      }));
      return 'Floating IP disassociated';
    case 'add-route':
      await unwrap(client.POST('/api/v1/projects/{projectID}/vpcs/{vpcID}/routes', {
        params: { path: { projectID, vpcID: row.id } }, body: body('addVPCRoute', values)
      }));
      return 'VPC route added';
    case 'update-backends':
      await unwrap(client.PUT('/api/v1/projects/{projectID}/load-balancers/{loadBalancerID}', {
        params: { path: { projectID, loadBalancerID: row.id } }, body: { backends: parseBackends(values.backends) }
      }));
      return 'Load balancer backends updated';
    case 'create-global':
      if (kind === 'templates') {
        const { template } = await unwrap(client.POST('/api/v1/templates', { body: body('createTemplate', values) }));
        if (values.import_source === 'file' && file) {
          const result = await upload(`/api/v1/templates/${encodeURIComponent(template.id)}/import`, file, onProgress) as { raw_sha256: string; raw_size_bytes: number };
          return { title: 'Global template ready', description: 'The controller verified and stored the uploaded image.', fields: { Template: template.name, 'SHA-256': result.raw_sha256, Size: bytes(result.raw_size_bytes) } };
        }
        return values.source_url?.trim() ? 'Global template registered — importing from URL' : 'Global template registered';
      }
      if (kind === 'instance-types') {
        await unwrap(client.POST('/api/v1/instance-types', { body: body('createInstanceType', values) }));
        return 'Global instance type created';
      }
      await unwrap(client.POST('/api/v1/network-profiles', { body: body('createNetworkProfile', values) }));
      return 'Global network profile created';
    case 'scale': {
      if (kind === 'autoscale-groups') {
        const changes = body('scaleAutoScaleGroup', values, row);
        if (!Object.keys(changes).length) throw new Error('Change at least one AutoScale setting.');
        await unwrap(client.POST('/api/v1/projects/{projectID}/autoscale-groups/{groupID}/scale', {
          params: { path: { projectID, groupID: row.id } }, body: changes
        }));
        return 'AutoScale group updated';
      }
      const changes = body('scaleK3sCluster', values, row);
      if (!Object.keys(changes).length) throw new Error('Change at least one node count or the K3s version.');
      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/scale', {
        params: { path: { projectID, clusterID: row.id } }, body: changes
      }));
      return 'Cluster changes requested';
    }
    case 'kubeconfig': {
      const yaml = await unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/kubeconfig', {
        params: { path: { projectID, clusterID: row.id } }, cache: 'no-store', parseAs: 'text'
      }));
      download(row.name, yaml);
      return 'Kubeconfig download started';
    }
    case 'start': case 'stop': case 'delete': {
      if (kind === 'clusters' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}', { params: { path: { projectID, clusterID: row.id } } }));
        return 'Cluster marked for deletion';
      }
      if (kind === 'security-groups' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/security-groups/{securityGroupID}', { params: { path: { projectID, securityGroupID: row.id } } }));
        return 'Security group marked for deletion';
      }
      if (kind === 'floating-ips' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/floating-ips/{floatingIPID}', { params: { path: { projectID, floatingIPID: row.id } } }));
        return 'Floating IP marked for release';
      }
      if (kind === 'networks' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/networks/{networkID}', { params: { path: { projectID, networkID: row.id } } }));
        return 'Network marked for deletion';
      }
      if (kind === 'vpcs' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/vpcs/{vpcID}', { params: { path: { projectID, vpcID: row.id } } }));
        return 'VPC marked for deletion';
      }
      if (kind === 'zones' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/zones/{zoneID}', { params: { path: { zoneID: row.id } } }));
        return 'Zone deleted';
      }
      if (kind === 'projects' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}', { params: { path: { projectID: row.id } } }));
        return 'Project deleted';
      }
      if (kind === 'templates' && action === 'delete') {
        if (row.project_id) {
          await unwrap(client.DELETE('/api/v1/projects/{projectID}/templates/{templateID}', { params: { path: { projectID: row.project_id, templateID: row.id } } }));
        } else {
          await unwrap(client.DELETE('/api/v1/templates/{templateID}', { params: { path: { templateID: row.id } } }));
        }
        return 'Template deleted';
      }
      if (kind === 'instance-types' && action === 'delete') {
        if (row.project_id) {
          await unwrap(client.DELETE('/api/v1/projects/{projectID}/instance-types/{instanceTypeID}', { params: { path: { projectID: row.project_id, instanceTypeID: row.id } } }));
        } else {
          await unwrap(client.DELETE('/api/v1/instance-types/{instanceTypeID}', { params: { path: { instanceTypeID: row.id } } }));
        }
        return 'Instance type deleted';
      }
      if (kind === 'vpc-peerings' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/vpc-peerings/{peeringID}', { params: { path: { projectID, peeringID: row.id } } }));
        return 'VPC peering marked for deletion';
      }
      if (kind === 'load-balancers' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/load-balancers/{loadBalancerID}', { params: { path: { projectID, loadBalancerID: row.id } } }));
        return 'Load balancer marked for deletion';
      }
      if (kind === 'ssh-keys' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/ssh-keys/{sshKeyID}', { params: { path: { projectID, sshKeyID: row.id } } }));
        return 'SSH key deleted';
      }
      if (kind === 'invites' && action === 'delete') {
        if (scope.memberScope === 'account') {
          await unwrap(client.DELETE('/api/v1/accounts/{accountID}/invites/{inviteID}', { params: { path: { accountID, inviteID: row.id } } }));
        } else {
          await unwrap(client.DELETE('/api/v1/projects/{projectID}/invites/{inviteID}', { params: { path: { projectID, inviteID: row.id } } }));
        }
        return 'Invite revoked';
      }
      if (kind === 'api-keys' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/api-keys/{keyID}', { params: { path: { keyID: row.id } } }));
        return 'API key revoked';
      }
      if (kind === 'volumes' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/volumes/{volumeID}', { params: { path: { projectID, volumeID: row.id } } }));
        return 'Volume deleted';
      }
      if (kind === 'volume-snapshots' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/volume-snapshots/{snapshotID}', { params: { path: { projectID, snapshotID: row.id } } }));
        return 'Volume snapshot deleted';
      }
      if (kind === 'vm-snapshots' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/vm-snapshots/{snapshotID}', { params: { path: { projectID, snapshotID: row.id } } }));
        return 'Instance snapshot deleted';
      }
      if (kind === 'instance-groups' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/instance-groups/{groupID}', { params: { path: { projectID, groupID: row.id } } }));
        return 'Instance group deleted';
      }
      if (kind === 'affinity-groups' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/affinity-groups/{groupID}', { params: { path: { projectID, groupID: row.id } } }));
        return 'Affinity group deleted';
      }
      if (kind === 'autoscale-groups' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/autoscale-groups/{groupID}', { params: { path: { projectID, groupID: row.id } } }));
        return 'AutoScale group deleted';
      }
      if (kind === 'isos' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/isos/{isoID}', { params: { path: { projectID, isoID: row.id } } }));
        return 'ISO deleted';
      }
      if (kind === 'port-forwarding' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/port-forwarding/{ruleID}', { params: { path: { projectID, ruleID: row.id } } }));
        return 'Port forwarding rule deleted';
      }
      if (kind === 'vpn-tunnels' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/vpn-tunnels/{tunnelID}', { params: { path: { projectID, tunnelID: row.id } } }));
        return 'VPN tunnel deleted';
      }
      if (kind === 'bgp-peers' && action === 'delete') {
        await unwrap(client.DELETE('/api/v1/projects/{projectID}/bgp-peers/{peerID}', { params: { path: { projectID, peerID: row.id } } }));
        return 'BGP peer deleted';
      }
      return vmJobReceipt(`VM ${action} queued`, scope, await queueVMAction(client, projectID, row.id, action, requestKey(), track));
    }
  }
  switch (kind) {
    case 'accounts': {
      const { account } = await unwrap(client.POST('/api/v1/accounts', { body: body('createAccount', values) }));
      return { title: 'Account created', description: 'Account is ready for project creation and membership.', fields: { Account: account.name, 'Account ID': account.id } };
    }
    case 'projects':
      await unwrap(client.POST('/api/v1/accounts/{accountID}/projects', { params: { path: { accountID: values.account_id.trim() } }, body: body('createProject', values) }));
      return 'Project created';
    case 'ssh-keys': {
      const { ssh_key, private_key_pem } = await unwrap(client.POST('/api/v1/projects/{projectID}/ssh-keys', {
        params: project, body: body('createSSHKey', values)
      }));
      if (private_key_pem) {
        const filename = `${ssh_key.name.replace(/[^a-z0-9._-]/gi, '-')}.pem`;
        return {
          title: 'SSH keypair generated', secret: true,
          description: 'Save this private key now. It is returned only once and cannot be retrieved again.',
          fields: { Name: ssh_key.name, Fingerprint: ssh_key.fingerprint, 'Private key (OpenSSH PEM)': private_key_pem },
          download: { filename, content: private_key_pem, label: `Download ${filename}`, mime: 'application/x-pem-file' }
        };
      }
      return 'SSH key imported';
    }
    case 'invites': {
      const res = scope.memberScope === 'account'
        ? await unwrap(client.POST('/api/v1/accounts/{accountID}/invites', { params: { path: { accountID } }, body: body('createAccountInvite', values) }))
        : await unwrap(client.POST('/api/v1/projects/{projectID}/invites', { params: project, body: body('createProjectInvite', values) }));
      const description = res.email_sent
        ? `Invite email sent to ${res.invite.email}. You can also share this one-time token manually if needed.`
        : res.email_error
          ? 'Invite created, but email delivery failed. Share this one-time token manually through a trusted channel.'
          : 'SMTP invite emails are disabled. Share this one-time token only through a trusted channel. Any authenticated holder can redeem it via Accept invite; the tracking email is not verified.';
      const delivery = res.email_sent ? 'Sent' : res.email_error ? 'Failed' : 'Disabled';
      return {
        title: 'Invite created', secret: true,
        description,
        fields: { 'Tracking email': res.invite.email, Role: res.invite.role, 'Email delivery': delivery, Token: res.token }
      };
    }
      await unwrap(client.POST('/api/v1/accounts/{accountID}/projects', { params: { path: { accountID: values.account_id.trim() } }, body: body('createProject', values) }));
      return 'Project created';
    case 'members':
      if (scope.memberScope === 'account') {
        await unwrap(client.POST('/api/v1/accounts/{accountID}/members', { params: { path: { accountID } }, body: body('setAccountMember', values) }));
      } else {
        await unwrap(client.POST('/api/v1/projects/{projectID}/members', { params: project, body: body('setProjectMember', values) }));
      }
      return 'Member role saved';
    case 'zones':
      await unwrap(client.POST('/api/v1/zones', { body: body('createZone', values) }));
      return 'Zone created';
    case 'hosts':
      await unwrap(client.POST('/api/v1/zones/{zoneID}/hosts', { params: zone, body: body('registerZoneHost', values) }));
      return 'Host registered';
    case 'storage-pools':
      await unwrap(client.POST('/api/v1/zones/{zoneID}/storage-pools', { params: zone, body: body('registerZoneStoragePool', values) }));
      return 'Storage pool registered';
    case 'agent-ca':
      await unwrap(client.POST('/api/v1/cluster/agent-ca/stage', { body: body('stageAgentCA', values) }));
      return 'Agent CA staged';
    case 'templates': {
      const { template } = projectID
        ? await unwrap(client.POST('/api/v1/projects/{projectID}/templates', { params: project, body: body('createProjectTemplate', values) }))
        : await unwrap(client.POST('/api/v1/templates', { body: body('createTemplate', values) }));
      if (values.import_source === 'file' && file) {
        const path = template.project_id
          ? `/api/v1/projects/${encodeURIComponent(template.project_id)}/templates/${encodeURIComponent(template.id)}/import`
          : `/api/v1/templates/${encodeURIComponent(template.id)}/import`;
        const result = await upload(path, file, onProgress) as { raw_sha256: string; raw_size_bytes: number };
        return { title: 'Template ready', description: 'The controller verified and stored the uploaded image.', fields: { Template: template.name, 'SHA-256': result.raw_sha256, Size: bytes(result.raw_size_bytes) } };
      }
      return values.source_url?.trim() ? 'Template registered — importing from URL' : 'Template registered';
    }
    case 'instance-types':
      if (projectID) await unwrap(client.POST('/api/v1/projects/{projectID}/instance-types', { params: project, body: body('createProjectInstanceType', values) }));
      else await unwrap(client.POST('/api/v1/instance-types', { body: body('createInstanceType', values) }));
      return 'Instance type created';
    case 'provider-networks':
      await unwrap(client.POST('/api/v1/zones/{zoneID}/provider-networks', { params: zone, body: body('registerProviderNetwork', values) }));
      return 'Provider network registered';
    case 'network-profiles':
      if (projectID) await unwrap(client.POST('/api/v1/projects/{projectID}/network-profiles', { params: project, body: body('createProjectNetworkProfile', values) }));
      else await unwrap(client.POST('/api/v1/network-profiles', { body: body('createNetworkProfile', values) }));
      return 'Network profile created';
    case 'security-groups':
      await unwrap(client.POST('/api/v1/projects/{projectID}/security-groups', { params: project, body: body('createSecurityGroup', values) }));
      return 'Security group created';
    case 'floating-ips': {
      const { floating_ip } = await unwrap(client.POST('/api/v1/projects/{projectID}/floating-ips', { params: project, body: body('createFloatingIP', values) }));
      return {
        title: 'Floating IP allocated',
        description: 'Allocated from the selected provider network.',
        fields: { Address: floating_ip.address, State: floating_ip.state, 'Floating IP ID': floating_ip.id }
      };
    }
    case 'networks': {
      const payload = body('createProjectNetwork', values);
      if (!values.ipv4_cidr?.trim()) payload.dhcp4_enabled = false;
      if (!values.ipv6_prefix?.trim()) {
        payload.dhcp6_enabled = false;
        payload.ra_enabled = false;
      }
      await unwrap(client.POST('/api/v1/projects/{projectID}/networks', { params: project, body: payload }));
      return 'Network requested';
    }
    case 'vpcs': {
      const { vpc } = await unwrap(client.POST('/api/v1/projects/{projectID}/vpcs', { params: project, body: body('createVPC', values) }));
      return {
        title: 'VPC created',
        description: 'Open the topology to add the first routed subnet.',
        fields: { VPC: vpc.name, 'IPv4 CIDR': vpc.cidr },
        link: { label: 'Open VPC', href: scopedHref(`/vpcs/${vpc.id}`, { ...scope, zoneID: vpc.zone_id }) }
      };
    }
    case 'vpc-peerings':
      await unwrap(client.POST('/api/v1/projects/{projectID}/vpc-peerings', { params: project, body: body('createVPCPeering', values) }));
      return 'VPC peering created';
    case 'load-balancers':
      await unwrap(client.POST('/api/v1/projects/{projectID}/load-balancers', {
        params: project,
        body: {
          vpc_id: values.vpc_id, name: values.name.trim(), vip: values.vip.trim(),
          protocol: values.protocol as 'tcp' | 'udp', vip_port: Number(values.vip_port),
          backends: parseBackends(values.backends)
        }
      }));
      return 'Load balancer created';
    case 'ports': {
      const targetNetworkID = values.network_id || networkID;
      await unwrap(client.POST('/api/v1/projects/{projectID}/networks/{networkID}/ports', {
        params: { path: { projectID, networkID: targetNetworkID } }, body: body('createNetworkPort', values)
      }));
      return 'Port created';
    }
    case 'clusters': {
      const clusterBody = body('createK3sCluster', values);
      if (values.ssh_key_id) clusterBody.ssh_key_ids = [values.ssh_key_id];
      const result = await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters', { params: project, body: clusterBody }));
      return { title: 'Cluster created', description: 'Save this join token securely. It is returned only once.', secret: true, fields: { 'Join token': result.join_token, 'Cluster ID': result.cluster.id } };
    }
    case 'vms': {
      const vmBody = body('createProjectVM', values);
      if (values.ssh_key_id) vmBody.ssh_key_ids = [values.ssh_key_id];
      const result = await unwrap(client.POST('/api/v1/projects/{projectID}/vms', {
        params: { ...project, header: { 'Idempotency-Key': requestKey() } }, body: vmBody
      }));
      track(result.job_id);
      return vmJobReceipt('VM creation queued', scope, result.job_id);
    }
    case 'jobs': {
      const jobID = values.job_id.trim();
      const { job } = await unwrap(client.GET('/api/v1/projects/{projectID}/jobs/{jobID}', {
        params: { path: { projectID, jobID } }
      }));
      track(job.id, job);
      return 'Job added for tracking';
    }
    case 'api-keys': {
      const res = await unwrap(client.POST('/api/v1/api-keys', { body: body('createAPIKey', values) }));
      return {
        title: 'API key created',
        description: 'Copy this secret now — it cannot be retrieved again. Send it via X-API-Key or Authorization: Bearer.',
        secret: true,
        fields: { Name: res.api_key.name, Prefix: res.api_key.key_prefix, Secret: res.secret }
      };
    }
    case 'alerts':
      await unwrap(client.POST('/api/v1/alerts', { body: body('createAlert', values) }));
      return 'Alert created';
    case 'volumes':
      await unwrap(client.POST('/api/v1/projects/{projectID}/volumes', { params: project, body: body('createVolume', values) }));
      return 'Volume created';
    case 'volume-snapshots':
      await unwrap(client.POST('/api/v1/projects/{projectID}/volume-snapshots', { params: project, body: body('createVolumeSnapshot', values) }));
      return 'Volume snapshot created';
    case 'vm-snapshots':
      await unwrap(client.POST('/api/v1/projects/{projectID}/vm-snapshots', { params: project, body: body('createVMSnapshot', values) }));
      return 'Instance snapshot created';
    case 'instance-groups':
      await unwrap(client.POST('/api/v1/projects/{projectID}/instance-groups', { params: project, body: body('createInstanceGroup', values) }));
      return 'Instance group created';
    case 'affinity-groups':
      await unwrap(client.POST('/api/v1/projects/{projectID}/affinity-groups', { params: project, body: body('createAffinityGroup', values) }));
      return 'Affinity group created';
    case 'autoscale-groups':
      await unwrap(client.POST('/api/v1/projects/{projectID}/autoscale-groups', { params: project, body: body('createAutoScaleGroup', values) }));
      return 'AutoScale group created';
    case 'isos': {
      const isoBody = body('createISO', values);
      if (values.import_source === 'file') {
        isoBody.upload_pending = true;
        delete isoBody.source_url;
        delete isoBody.source_sha256;
      }
      const { iso } = await unwrap(client.POST('/api/v1/projects/{projectID}/isos', { params: project, body: isoBody }));
      if (values.import_source === 'file' && file) {
        const path = `/api/v1/projects/${encodeURIComponent(projectID)}/isos/${encodeURIComponent(iso.id)}/import`;
        const result = await upload(path, file, onProgress) as { raw_sha256: string; size_bytes: number };
        return { title: 'ISO ready', description: 'The controller verified and stored the ISO in Secondary Storage.', fields: { ISO: iso.name, 'SHA-256': result.raw_sha256, Size: bytes(result.size_bytes) } };
      }
      return values.source_url?.trim() ? 'ISO registered — importing into Secondary Storage' : 'ISO registered';
    }
    case 'port-forwarding':
      await unwrap(client.POST('/api/v1/projects/{projectID}/port-forwarding', { params: project, body: body('createPortForwardingRule', values) }));
      return 'Port forwarding rule created';
    case 'vpn-tunnels':
      await unwrap(client.POST('/api/v1/projects/{projectID}/vpn-tunnels', { params: project, body: body('createVPNTunnel', values) }));
      return 'VPN tunnel created';
    case 'bgp-peers':
      await unwrap(client.POST('/api/v1/projects/{projectID}/bgp-peers', { params: project, body: body('createBGPPeer', values) }));
      return 'BGP peer added';
    case 'usage':
      await unwrap(client.POST('/api/v1/projects/{projectID}/usage/snapshot', { params: project }));
      return 'Usage snapshot captured';
    case 'events':
      throw new Error('Events are read-only audit records.');
    case 'smtp':
      throw new Error('Use the Email / SMTP settings page to update SMTP settings.');
    case 'roles':
      throw new Error('Role definitions are fixed by the API.');
    case 'oidc-providers':
      throw new Error('Use the SSO / OIDC settings view to manage providers.');
    case 'backup-targets':
      throw new Error('Use the Backup targets view to manage backup targets.');
    case 'backups':
      throw new Error('Use the Backups view to manage backups and schedules.');
    case 'local-users':
      throw new Error('Use the Local users settings view to manage local users.');
  }
}
