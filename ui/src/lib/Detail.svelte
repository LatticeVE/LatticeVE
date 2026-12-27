<script lang="ts">
  import { Tabs } from 'bits-ui';
  import { untrack } from 'svelte';
  import VmConsole from './VmConsole.svelte';
  import type { ConsoleClient } from './consoleClient';
  import { consoleUnavailable } from './consoleAvailability';
  import {
    ArrowLeft, ArrowRight, Download, KeyRound, Link2, Pencil,
    Play, Plus, RefreshCw, Shield, Square, SquareTerminal, Trash2, Unlink
  } from '@lucide/svelte';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { columns, display } from './columns';
  import type { Kind, Row, RequestAction } from './model';
  import { bytes, time, title, nameOf, keyOf, views, sectionOf, systemOnlyKinds } from './model';
  import type { Client } from './api';
  import { unwrap } from './api';
  import type { components } from './schema';
  import { scopedHref } from './scopeLinks';
  import Badge from './Badge.svelte';
  import Copy from './Copy.svelte';
  import JobProgress from './JobProgress.svelte';
  import VpcTopology from './VpcTopology.svelte';

  type Port = components['schemas']['Port'];

  let {
    kind, row, catalog, client, consoleClient, initialTab, refreshTick = 0, canViewSystem = true,
    mutationBlocked, back, request, createResource, notify
  }: {
    kind: Kind; row: Row; catalog: Catalog; client: Client; consoleClient: ConsoleClient;
    initialTab?: string; refreshTick?: number; canViewSystem?: boolean; mutationBlocked?: string;
    back: () => void; request: RequestAction; createResource?: (kind: Kind, prefill?: Record<string, string>) => void; notify: (msg: string) => void;
  } = $props();

  const uid = $props.id();
  const consoleReasonID = `${uid}-console-reason`;
  const unavailable = $derived(kind === 'vms' ? consoleUnavailable(row) : '');
  let localTick = $state(0);
  let sgBusy = $state(false);
  let vpcBusy = $state(false);

  const tabs = $derived([
    ...(kind === 'vpcs' ? ['Topology', 'Details'] : ['Details']),
    ...(kind === 'vms' ? ['Networking', 'Storage', 'Snapshots', 'Events / Jobs', 'Console']
      : kind === 'clusters' ? ['Nodes']
      : kind === 'instance-groups' || kind === 'affinity-groups' ? ['Instances']
      : kind === 'security-groups' ? ['Rules', 'Ports']
      : kind === 'vpcs' ? ['Subnets', 'Routes', 'Peerings', 'Load balancers']
      : kind === 'projects' ? ['Members', 'Invites', 'Quotas']
      : kind === 'accounts' ? ['Projects', 'Members', 'Invites']
      : []),
    'Raw JSON'
  ]);

  const defaultTab = (k: Kind) => (k === 'vpcs' ? 'Topology' : 'Details');
  let tab = $state<string>(untrack(() => (initialTab && tabs.includes(initialTab) ? initialTab : defaultTab(kind))));
  let lastResource = untrack(() => `${kind}:${keyOf(row)}:${initialTab ?? ''}`);
  $effect(() => {
    const marker = `${kind}:${keyOf(row)}:${initialTab ?? ''}`;
    if (marker !== lastResource) {
      lastResource = marker;
      tab = initialTab && tabs.includes(initialTab) ? initialTab : defaultTab(kind);
    }
  });

  const tick = $derived(refreshTick + localTick);
  const disk = ['storage_pool_id', 'root_disk_id', 'root_disk_bytes'];
  const related = $derived(catalog.data.jobs.filter(j => j.resource_id === row.id).sort((a, b) => b.updated_at.localeCompare(a.updated_at)));
  const relatedEvents = $derived(catalog.data.events.filter(e => e.resource_id === row.id).sort((a, b) => b.created_at.localeCompare(a.created_at)));
  const Icon = $derived(views[kind][1]);
  const sectionName = $derived(sectionOf(kind));
  const fields = $derived(
    Object.entries(row)
      .filter(([key]) => kind !== 'vms' || !disk.includes(key))
      .flatMap(([key, value]): [string, unknown][] => {
        if (key === 'backend_config' && value && typeof value === 'object' && !Array.isArray(value)) {
          return Object.entries(value as Record<string, unknown>).filter(([, v]) => v !== '' && v != null);
        }
        return [[key, value]];
      })
  );
  const busy = $derived(row.desired_generation !== row.observed_generation || related.some(j => ['queued', 'running'].includes(j.status)));
  const statusValue = $derived(row.state ?? row.status);
  const primaryKey = $derived(keyOf(row));
  const keyLabel = $derived(kind === 'agent-ca' ? 'Fingerprint' : 'ID');

  const mapping: Record<string, Kind> = $derived({
    project_id: 'projects', zone_id: 'zones', host_id: 'hosts', storage_pool_id: 'storage-pools',
    account_id: 'accounts', template_id: 'templates', network_id: 'networks', provider_network_id: 'provider-networks',
    external_provider_network_id: 'provider-networks', port_id: 'ports', floating_ip_id: 'floating-ips',
    vpc_id: 'vpcs', vpc_a_id: 'vpcs', vpc_b_id: 'vpcs',
    volume_id: 'volumes', vm_id: 'vms', attached_vm_id: 'vms', source_snapshot_id: 'volume-snapshots',
    offering_id: kind === 'networks' ? 'network-offerings' : 'vm-offerings',
    worker_offering_id: 'vm-offerings', control_plane_offering_id: 'vm-offerings', resource_id: 'vms'
  });

  const summaryFields = $derived(
    columns[kind].filter(f => !['name', 'state', 'status', 'created_at', 'updated_at', 'id', 'fingerprint'].includes(f.key)).slice(0, 8)
  );

  function refreshAll() {
    localTick++;
    void catalog.refresh();
  }

  function accountAccessHref(accountID: string, target: 'members' | 'invites') {
    return scopedHref(`/${target}`, { ...catalog.scope, memberScope: 'account', accountID });
  }

  function resourceHref(target: Kind, id: string, resource?: Row): string {
    const projectID = target === 'projects' ? id : resource?.project_id ?? row.project_id ?? catalog.scope.projectID;
    const networkID = target === 'networks' ? id
      : target === 'ports' ? resource?.network_id ?? row.network_id
      : projectID === catalog.scope.projectID ? catalog.scope.networkID : '';
    const zoneID = target === 'zones' ? id : resource?.zone_id
      ?? (target === 'ports' ? catalog.data.networks.find(n => n.id === networkID)?.zone_id : undefined)
      ?? row.zone_id ?? catalog.scope.zoneID;
    return scopedHref(`/${target}/${encodeURIComponent(id)}`, { projectID, zoneID, networkID });
  }

  function linkable(targetKind: Kind | undefined, value: unknown, resource?: Row): string | undefined {
    if (!targetKind || value == null || value === '') return undefined;
    if (!canViewSystem && systemOnlyKinds.has(targetKind)) return undefined;
    return resourceHref(targetKind, String(value), resource);
  }

  const cluster = $derived.by(() => {
    tick;
    if (tab !== 'Nodes') return undefined;
    return unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}', {
      params: { path: { projectID: row.project_id, clusterID: row.id } }
    }));
  });

  const vpcDetail = $derived.by(() => {
    tick;
    if (kind !== 'vpcs' || !['Topology', 'Subnets', 'Routes', 'Peerings', 'Load balancers'].includes(tab)) return undefined;
    return unwrap(client.GET('/api/v1/projects/{projectID}/vpcs/{vpcID}', {
      params: { path: { projectID: row.project_id, vpcID: row.id } }
    }));
  });

  async function removeVPCRoute(routeID: string) {
    if (mutationBlocked) return;
    vpcBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/vpcs/{vpcID}/routes/{routeID}', {
        params: { path: { projectID: row.project_id, vpcID: row.id, routeID } }
      }));
      localTick++;
      notify('Route removed');
    } catch (e) { notify(message(e)); }
    finally { vpcBusy = false; }
  }

  const sgDetail = $derived.by(() => {
    tick;
    if (kind !== 'security-groups' || (tab !== 'Rules' && tab !== 'Ports')) return undefined;
    return unwrap(client.GET('/api/v1/projects/{projectID}/security-groups/{securityGroupID}', {
      params: { path: { projectID: row.project_id, securityGroupID: row.id } }
    })).then(r => r.security_group);
  });

  function addPresetRule(protocol: 'tcp' | 'icmp', port?: string) {
    request('add-rule', [row], port ? { protocol, port_start: port, port_end: port } : { protocol });
  }

  function networkPorts(projectID: string, networkID: string) {
    return unwrap(client.GET('/api/v1/projects/{projectID}/networks/{networkID}/ports', {
      params: { path: { projectID, networkID } }
    })).then(r => r.ports);
  }

  const attachedPorts = $derived.by(() => {
    if (tab !== 'Ports' || !sgDetail) return undefined;
    const projectID = row.project_id;
    const networkIDs = catalog.data.networks.filter(n => n.project_id === projectID).map(n => n.id);
    const cachedPorts = catalog.data.ports;
    return sgDetail.then(async sg => {
      const ids = sg.port_ids ?? [];
      const missing = new Set(ids);
      const found = new Map<string, Row>();
      for (const port of cachedPorts) {
        if (port.project_id === projectID && port.network_id && missing.delete(port.id)) found.set(port.id, port);
      }
      if (missing.size) {
        // The security group returns IDs, not network assignments. Resolve them from the project's port lists.
        const lists = await Promise.allSettled(networkIDs.map(networkID => networkPorts(projectID, networkID)));
        for (const result of lists) {
          if (result.status !== 'fulfilled') continue;
          for (const port of result.value) {
            if (missing.delete(port.id)) found.set(port.id, port);
          }
        }
      }
      return { ids, found, unresolved: missing.size > 0 };
    });
  });

  async function removeRule(ruleID: string) {
    if (mutationBlocked) return;
    sgBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/security-groups/{securityGroupID}/rules/{ruleID}', {
        params: { path: { projectID: row.project_id, securityGroupID: row.id, ruleID } }
      }));
      localTick++;
      notify('Rule removed');
    } catch (e) { notify(message(e)); }
    finally { sgBusy = false; }
  }

  async function detachPort(portID: string) {
    if (mutationBlocked) return;
    sgBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/ports/{portID}/security-groups/{securityGroupID}', {
        params: { path: { projectID: row.project_id, portID, securityGroupID: row.id } }
      }));
      localTick++;
      notify('Port detached');
    } catch (e) { notify(message(e)); }
    finally { sgBusy = false; }
  }

  async function interfaces(projectID: string, vmID: string, networks: Row[]): Promise<Port[]> {
    if (catalog.errors.networks) throw new Error(catalog.errors.networks);
    const results = await Promise.all(networks.filter(n => n.project_id === projectID).map(async n => {
      const ports = await networkPorts(projectID, n.id);
      return ports.filter(p => p.owner_type === 'vm' && p.owner_id === vmID);
    }));
    return results.flat();
  }
  const ports = $derived.by(() => {
    tick;
    return tab === 'Networking' ? interfaces(row.project_id, row.id, catalog.data.networks) : undefined;
  });

  const scopeMembers = $derived.by(() => {
    tick;
    if (tab !== 'Members') return undefined;
    if (kind === 'projects') {
      return unwrap(client.GET('/api/v1/projects/{projectID}/members', { params: { path: { projectID: row.id } } })).then(r => r.members);
    }
    if (kind === 'accounts') {
      return unwrap(client.GET('/api/v1/accounts/{accountID}/members', { params: { path: { accountID: row.id } } })).then(r => r.members);
    }
    return undefined;
  });

  const scopeInvites = $derived.by(() => {
    tick;
    if (tab !== 'Invites') return undefined;
    if (kind === 'projects') {
      return unwrap(client.GET('/api/v1/projects/{projectID}/invites', { params: { path: { projectID: row.id } } })).then(r => r.invites);
    }
    if (kind === 'accounts') {
      return unwrap(client.GET('/api/v1/accounts/{accountID}/invites', { params: { path: { accountID: row.id } } })).then(r => r.invites);
    }
    return undefined;
  });

  const projectQuotas = $derived.by(() => {
    tick;
    if (kind !== 'projects' || tab !== 'Quotas') return undefined;
    return unwrap(client.GET('/api/v1/projects/{projectID}/quotas', { params: { path: { projectID: row.id } } })).then(r => r.quotas);
  });

  const accountProjects = $derived(kind === 'accounts' ? catalog.data.projects.filter(p => p.account_id === row.id) : []);

  const copyable = (key: string) => /^(id|fingerprint|name|vip)$|_id$|address|_ip|ipv[46]|sha256|endpoint|cidr/.test(key);
</script>

{#snippet properties(entries: [string, unknown][])}
  <dl>
    {#each entries as [key, value]}
      {const targetKind = $derived(mapping[key])}
      {const foreign = $derived(targetKind && catalog.data[targetKind].find(r => r.id === value))}
      {const href = $derived(linkable(targetKind, value, foreign || undefined))}
      <div class="property">
        <dt>{title(key.replace(/_bytes$/, '')).replace(/\b(id|ids|ip|mac|cidr|kvm|cni|mtu|api|vlan|os|ca|sha256|vm|vms|vpc|vpcs|bgp|vpn|iso|isos|ssh|dns|nat|ovn|lb|url|uuid)\b/gi, s => s.toLowerCase() === 'ids' ? 'IDs' : s.toUpperCase()).replace(/cpus/i,'CPUs').replace(/ipv([46])/i,'IPv$1')}</dt>
        <dd>
          {#if key === 'state' || key === 'status'}<Badge value={String(value)}/>
          {:else if value == null || value === ''}<span class="muted">—</span>
          {:else if typeof value === 'boolean'}{value ? 'Yes' : 'No'}
          {:else if key.endsWith('_bytes')}<span class="mono" title={String(value)}>{bytes(Number(value))}</span>
          {:else if key.endsWith('_at')}<span class="mono" title={String(value)}>{time(String(value))}</span>
          {:else if key.endsWith('_pem')}<pre>{value}</pre>
          {:else if key === 'backends' && Array.isArray(value)}<span class="mono">{value.map((b: { ip: string; port: number }) => `${b.ip}:${b.port}`).join(', ') || '—'}</span>
          {:else}
            {const text = $derived(Array.isArray(value) ? value.join(', ') : String(value))}
            {#if foreign}
              <p class="mb-1">
                {#if href}<a class="link" {href}>{nameOf(foreign)}</a>{:else}{nameOf(foreign)}{/if}
              </p>
            {/if}
            <div class="copy-value">
              <span class="mono">{text || '—'}</span>
              {#if text && copyable(key)}<Copy value={text}/>{/if}
            </div>
          {/if}
        </dd>
      </div>
    {/each}
  </dl>
{/snippet}

<div class="detail-page">
  <div class="detail-header">
    <div class="detail-title">
      <button class="btn back-btn" type="button" onclick={back} aria-label={`Back to ${views[kind][0]}`} title={`Back to ${views[kind][0]}`}>
        <ArrowLeft size={15}/><span>Back</span>
      </button>
      <span class="detail-icon"><Icon size={19}/></span>
      <div class="detail-heading">
        <div class="row detail-name-row">
          <h1 class="detail-name" title={nameOf(row)}>{nameOf(row)}</h1>
          {#if statusValue}<Badge value={String(statusValue)}/>{/if}
        </div>
        <p class="text-xs muted">{views[kind][0]}{#if sectionName && sectionName !== views[kind][0]}{' · '}{sectionName}{/if}</p>
      </div>
    </div>
    <div class="detail-actions">
      <button class="btn refresh" type="button" disabled={catalog.loading} aria-label="Refresh resource" title="Refresh resource" onclick={refreshAll}>
        <RefreshCw size={15} class={catalog.loading ? 'animate-spin' : ''}/>
      </button>
      {#if kind === 'vms'}
        {#if busy && row.state !== 'error'}<span class="text-xs muted">Waiting for pending operation…</span>
        {:else}
          {#if row.state === 'stopped'}<button class="btn primary" type="button" onclick={() => request('start', [row])}><Play size={14}/>Start</button>{/if}
          {#if row.state === 'running'}<button class="btn" type="button" onclick={() => request('stop', [row])}><Square size={14}/>Stop</button>{/if}
          {#if row.state === 'stopped' || row.state === 'error'}<button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>{/if}
        {/if}
        {#if tab !== 'Console'}
          <button class="btn" type="button" disabled={!!unavailable} aria-describedby={unavailable ? consoleReasonID : undefined} onclick={() => tab = 'Console'}><SquareTerminal size={14}/>Console</button>
          {#if unavailable}<p class="console-reason text-xs muted" id={consoleReasonID}>{unavailable}</p>{/if}
        {/if}
      {:else if kind === 'clusters' && !['deleted', 'deleting'].includes(row.state)}
        <button class="btn" type="button" onclick={() => request('scale', [row])}>Scale or upgrade</button>
        {#if row.kubeconfig_ready}<button class="btn" type="button" onclick={() => request('kubeconfig', [row])}><Download size={14}/>Kubeconfig</button>{/if}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'hosts' && row.state === 'discovered'}
        <button class="btn primary" type="button" onclick={() => request('enrollment', [row])}><KeyRound size={14}/>Issue enrollment token</button>
      {:else if kind === 'templates' && row.state === 'preparing'}
        <button class="btn primary" type="button" onclick={() => request('import', [row])}>Import raw image</button>
      {:else if kind === 'agent-ca'}
        {#if row.state === 'staged'}<button class="btn primary" type="button" onclick={() => request('promote', [row])}>Promote CA</button>{/if}
        {#if ['staged', 'retiring'].includes(row.state)}<button class="btn danger-outline" type="button" onclick={() => request('retire', [row])}>Retire CA</button>{/if}
      {:else if kind === 'members'}
        <button class="btn" type="button" onclick={() => request('edit', [row])}><Pencil size={14}/>Change role</button>
        <button class="btn danger-outline" type="button" onclick={() => request('revoke', [row])}>Revoke access</button>
      {:else if kind === 'ports'}
        <button class="btn" type="button" onclick={() => request('allocate', [row])}>Allocate IP</button>
        <button class="btn" type="button" onclick={() => request('attach-sg', [row])}><Shield size={14}/>Attach security group</button>
      {:else if kind === 'security-groups' && row.state !== 'deleting'}
        <button class="btn primary" type="button" onclick={() => request('add-rule', [row])}><Plus size={14}/>Add rule</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'floating-ips' && row.state !== 'deleting'}
        {#if !row.port_id}<button class="btn primary" type="button" onclick={() => request('associate', [row])}><Link2 size={14}/>Associate to port</button>
        {:else}<button class="btn" type="button" onclick={() => request('disassociate', [row])}><Unlink size={14}/>Disassociate</button>{/if}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Release</button>
      {:else if kind === 'networks'}
        <a href={scopedHref('/ports', { projectID: row.project_id, zoneID: row.zone_id, networkID: row.id })} class="btn">View ports <ArrowRight size={14}/></a>
        {#if row.state !== 'deleting'}<button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>{/if}
      {:else if kind === 'vpcs' && row.state !== 'deleting'}
        <button class="btn primary" type="button" onclick={() => request('add-route', [row])}><Plus size={14}/>Add route</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if (kind === 'vpc-peerings' || kind === 'port-forwarding' || kind === 'vpn-tunnels' || kind === 'bgp-peers') && row.state !== 'deleting'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'load-balancers' && row.state !== 'deleting'}
        <button class="btn" type="button" onclick={() => request('update-backends', [row])}><Pencil size={14}/>Update backends</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'ssh-keys'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'volumes' && row.state !== 'deleting'}
        {#if row.state === 'available'}
          <button class="btn primary" type="button" onclick={() => request('attach', [row])}><Link2 size={14}/>Attach to instance</button>
        {:else if row.state === 'attached'}
          <button class="btn" type="button" onclick={() => request('detach', [row])}><Unlink size={14}/>Detach</button>
        {/if}
        <button class="btn" type="button" onclick={() => request('resize', [row])}>Resize</button>
        {#if createResource}
          <button class="btn" type="button" onclick={() => createResource('volume-snapshots', { volume_id: row.id })}><Plus size={14}/>Create snapshot</button>
        {/if}
        {#if row.state !== 'attached'}
          <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
        {/if}
      {:else if kind === 'volume-snapshots' && row.state !== 'deleting'}
        {#if createResource}
          <button class="btn primary" type="button" onclick={() => createResource('volumes', { source_snapshot_id: row.id, size_bytes: String(row.size_bytes) })}><Plus size={14}/>Create volume</button>
        {/if}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'vm-snapshots' && row.state !== 'deleting'}
        <button class="btn primary" type="button" onclick={() => request('revert', [row])}>Revert instance</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'instance-groups' || kind === 'affinity-groups'}
        <button class="btn primary" type="button" onclick={() => request('attach', [row])}><Plus size={14}/>Add instance</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'autoscale-groups'}
        <button class="btn primary" type="button" onclick={() => request('scale', [row])}>Scale / configure</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'isos' && row.state !== 'deleting'}
        {#if !row.attached_vm_id}
          <button class="btn primary" type="button" onclick={() => request('attach', [row])}><Link2 size={14}/>Attach to instance</button>
          <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
        {:else}
          <button class="btn" type="button" onclick={() => request('detach', [row])}><Unlink size={14}/>Detach</button>
        {/if}
      {:else if kind === 'invites' && row.state === 'pending'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Revoke</button>
      {:else if kind === 'api-keys' && row.state === 'active'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Revoke API key</button>
      {:else if kind === 'alerts'}
        {#if row.state === 'open'}<button class="btn" type="button" onclick={() => request('acknowledge', [row])}>Acknowledge</button>{/if}
        {#if row.state !== 'resolved'}<button class="btn primary" type="button" onclick={() => request('resolve', [row])}>Resolve</button>{/if}
      {:else if kind === 'provider-networks'}
        {#if row.state !== 'enabled'}<button class="btn primary" type="button" onclick={() => request('enable', [row])}>Enable</button>{/if}
        {#if row.state !== 'disabled'}<button class="btn" type="button" onclick={() => request('disable', [row])}>Disable</button>{/if}
      {:else if kind === 'accounts'}
        {#if createResource}<button class="btn primary" type="button" onclick={() => createResource('projects', { account_id: row.id })}><Plus size={14}/>Create project</button>{/if}
      {:else if kind === 'projects'}
        <a class="btn primary" href={scopedHref('/', { ...catalog.scope, projectID: row.id, networkID: '' })}>Select project</a>
      {:else if kind === 'zones'}
        <a class="btn primary" href={scopedHref('/', { ...catalog.scope, zoneID: row.id })}>Select zone</a>
      {/if}
    </div>
  </div>

  <div class={['detail-layout', { 'console-mode': tab === 'Console' }]}>
    {#if tab !== 'Console'}
      <aside class="panel info-card">
        <div class="info-head">
          <div class="info-type">
            <span class="info-icon"><Icon size={18}/></span>
            <div class="info-identity">
              {#if sectionName && sectionName !== views[kind][0]}<p class="text-xs muted">{sectionName}</p>{/if}
              <p class="font-medium">{views[kind][0]}</p>
            </div>
          </div>
          <div class="info-id">
            <span class="text-xs muted">{keyLabel}</span>
            <span class="mono text-xs">{primaryKey}</span>
            <Copy value={primaryKey}/>
          </div>
        </div>
        <div class="info-body">
          {#each summaryFields as f (f.key)}
            {const raw = $derived(row[f.key])}
            {const targetKind = $derived(f.reference)}
            {const refRow = $derived(targetKind && catalog.data[targetKind].find(r => keyOf(r) === raw))}
            {const href = $derived(linkable(targetKind, raw, refRow || undefined))}
            <div class="info-row">
              <span class="info-key text-xs muted">{f.label}</span>
              <div class="info-val">
                {#if raw == null || raw === '' || (Array.isArray(raw) && !raw.length)}
                  <span class="muted">—</span>
                {:else}
                  <div class="copy-value">
                    {#if href && refRow}
                      <a class="link" {href}>{nameOf(refRow)}</a>
                    {:else}
                      <span class={{ mono: !!f.format && f.format !== 'boolean' && f.format !== 'enum' }}>{f.format === 'id' ? raw : display(f, row)}</span>
                    {/if}
                    {#if copyable(f.key)}<Copy value={Array.isArray(raw) ? raw.join(', ') : String(raw)}/>{/if}
                  </div>
                {/if}
              </div>
            </div>
          {/each}
        </div>
        {#if row.created_at || row.updated_at}
          <div class="info-foot text-xs muted">
            {#if row.created_at}<div>Created <span class="mono">{time(row.created_at)}</span></div>{/if}
            {#if row.updated_at}<div>Updated <span class="mono">{time(row.updated_at)}</span></div>{/if}
          </div>
        {/if}
      </aside>
    {/if}

    <section class="panel detail-main">
      <Tabs.Root bind:value={tab} class="flex flex-col min-h-0 flex-1">
        <Tabs.List class="row overflow-x-auto border-b border-border px-5 shrink-0" aria-label="Resource details">
          {#each tabs as label}<Tabs.Trigger class="detail-tab" value={label}>{label}</Tabs.Trigger>{/each}
        </Tabs.List>
        {#each tabs as label}
          <Tabs.Content value={label} class={label === 'Console' ? 'console-wrap' : 'detail-content overflow-x-auto'}>
            {#if label === 'Details'}
              {#if kind === 'jobs'}<JobProgress job={row}/>{/if}
              {#if kind === 'invites'}
                <p class="muted mb-4">The email is for tracking only. No email is sent or verified. Share the token only through a trusted channel: any authenticated holder can redeem it.</p>
              {/if}
              {@render properties(fields)}
            {:else if label === 'Console' && tab === 'Console'}
              <VmConsole vmID={row.id} projectID={row.project_id} name={row.name} {unavailable} {consoleClient}/>
            {:else if label === 'Raw JSON'}
              <pre>{JSON.stringify(row, null, 2)}</pre>
            {:else if label === 'Storage'}
              {@render properties(disk.map(key => [key, row[key]]))}
              {const attachedVolumes = $derived((catalog.data.volumes ?? []).filter(v => v.attached_vm_id === row.id))}
              <div class="row mt-6 mb-3">
                <h3 class="text-sm font-semibold">Attached Data Volumes</h3>
                <span class="spacer"></span>
                {#if createResource}
                  <button class="btn small primary" type="button" onclick={() => createResource('volumes', { zone_id: catalog.scope.zoneID })}><Plus size={13}/>Create volume</button>
                {/if}
              </div>
              {#if attachedVolumes.length}
                <table class="sub-table">
                  <thead><tr><th>Volume</th><th>Device</th><th>Size</th><th>State</th><th></th></tr></thead>
                  <tbody>
                    {#each attachedVolumes as vol (vol.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('volumes', vol.id, vol)}>{vol.name}</a></td>
                        <td class="mono">{vol.device_name || '—'}</td>
                        <td class="mono">{bytes(vol.size_bytes)}</td>
                        <td><Badge value={vol.state}/></td>
                        <td class="text-right"><button class="btn small" type="button" onclick={() => request('detach', [vol])}>Detach</button></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No data volumes attached to this instance.</p>{/if}
            {:else if label === 'Snapshots'}
              {const vmSnaps = $derived((catalog.data['vm-snapshots'] ?? []).filter(s => s.vm_id === row.id))}
              <div class="row mb-4">
                <span class="text-xs muted">Point-in-time snapshots for this instance</span>
                <span class="spacer"></span>
                {#if createResource}
                  <button class="btn small primary" type="button" onclick={() => createResource('vm-snapshots', { vm_id: row.id })}><Plus size={13}/>Create snapshot</button>
                {/if}
              </div>
              {#if vmSnaps.length}
                <table class="sub-table">
                  <thead><tr><th>Name</th><th>Size</th><th>Memory</th><th>State</th><th>Created</th><th></th></tr></thead>
                  <tbody>
                    {#each vmSnaps as snap (snap.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('vm-snapshots', snap.id, snap)}>{snap.name}</a></td>
                        <td class="mono">{bytes(snap.size_bytes)}</td>
                        <td>{snap.include_memory ? 'Yes' : 'No'}</td>
                        <td><Badge value={snap.state}/></td>
                        <td class="mono text-xs muted">{time(snap.created_at)}</td>
                        <td class="text-right row justify-end">
                          <button class="btn small" type="button" onclick={() => request('revert', [snap])}>Revert</button>
                          <button class="icon" type="button" aria-label={`Delete ${snap.name}`} onclick={() => request('delete', [snap])}><Trash2 size={14}/></button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No snapshots for this instance yet.</p>{/if}
            {:else if label === 'Events / Jobs'}
              <div class="stack">
                <section aria-labelledby="vm-jobs-heading">
                  <div class="row mb-3">
                    <h3 id="vm-jobs-heading" class="text-sm font-semibold">Jobs</h3>
                    <span class="text-xs muted">{related.length}</span>
                    <span class="spacer"></span>
                    <a class="link" href={scopedHref('/jobs', catalog.scope)}>View all jobs</a>
                  </div>
                  {#if related.length}
                    <table class="sub-table">
                      <thead><tr><th>Action</th><th>Status</th><th>Attempts</th><th>Updated</th><th></th></tr></thead>
                      <tbody>
                        {#each related as job (keyOf(job))}
                          <tr>
                            <td class="font-medium">{title(job.action)} VM</td>
                            <td><Badge value={job.status}/></td>
                            <td class="mono">{job.attempts} / {job.max_attempts}</td>
                            <td class="mono text-xs muted">{time(job.updated_at)}</td>
                            <td class="text-right"><a class="link" href={resourceHref('jobs', keyOf(job), job)}>Inspect</a></td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  {:else}<p class="muted">No tracked jobs for this VM.</p>{/if}
                </section>
                <section aria-labelledby="vm-events-heading">
                  <div class="row mb-3">
                    <h3 id="vm-events-heading" class="text-sm font-semibold">Events</h3>
                    <span class="text-xs muted">{relatedEvents.length}</span>
                    <span class="spacer"></span>
                    <a class="link" href={scopedHref('/events', catalog.scope)}>View all events</a>
                  </div>
                  {#if relatedEvents.length}
                    <table class="sub-table">
                      <thead><tr><th>Event</th><th>Level</th><th>When</th><th></th></tr></thead>
                      <tbody>
                        {#each relatedEvents as event (keyOf(event))}
                          <tr>
                            <td>
                              <span class="font-medium">{title(event.action)}</span>
                              {#if event.message}<div class="text-xs muted">{event.message}</div>{/if}
                            </td>
                            <td><Badge value={event.level}/></td>
                            <td class="mono text-xs muted">{time(event.created_at)}</td>
                            <td class="text-right"><a class="link" href={resourceHref('events', keyOf(event), event)}>Inspect</a></td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  {:else}<p class="muted">No audit events recorded for this VM.</p>{/if}
                </section>
              </div>
            {:else if label === 'Networking'}
              {#await ports}<p class="muted">Loading ports…</p>{:then list}
                {#if list?.length}
                  <table class="sub-table">
                    <thead><tr><th>MAC address</th><th>State</th><th>IP addresses</th><th>Floating IP</th><th></th></tr></thead>
                    <tbody>
                      {#each list as port (port.id)}
                        <tr>
                          <td class="mono">{port.mac_address}</td>
                          <td><Badge value={port.state}/></td>
                          <td class="mono">{port.ip_addresses?.join(', ') || '—'}</td>
                          <td class="mono">{port.floating_ip || '—'}</td>
                          <td class="text-right"><a class="link" href={resourceHref('ports', port.id, port)}>Inspect</a></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No VM ports found in project networks.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Instances'}
              {const memberIDs = $derived((row.vm_ids ?? []) as string[])}
              <div class="row mb-4">
                <span class="text-xs muted">Instances in this group</span>
                <span class="spacer"></span>
                <button class="btn small primary" type="button" onclick={() => request('attach', [row])}><Plus size={13}/>Add instance</button>
              </div>
              {#if memberIDs.length}
                <table class="sub-table">
                  <thead><tr><th>Instance</th><th>State</th><th></th></tr></thead>
                  <tbody>
                    {#each memberIDs as vmID (vmID)}
                      {const vm = $derived(catalog.data.vms.find(v => v.id === vmID))}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('vms', vmID, vm)}>{vm?.name ?? vmID}</a></td>
                        <td>{#if vm}<Badge value={vm.state}/>{:else}<span class="muted">—</span>{/if}</td>
                        <td class="text-right">
                          <button class="btn small" type="button" onclick={async () => {
                            try {
                              if (kind === 'instance-groups') {
                                await unwrap(client.DELETE('/api/v1/projects/{projectID}/instance-groups/{groupID}/vms/{vmID}', {
                                  params: { path: { projectID: row.project_id, groupID: row.id, vmID } }
                                }));
                              } else {
                                await unwrap(client.DELETE('/api/v1/projects/{projectID}/affinity-groups/{groupID}/vms/{vmID}', {
                                  params: { path: { projectID: row.project_id, groupID: row.id, vmID } }
                                }));
                              }
                              refreshAll();
                              notify('Instance removed from group');
                            } catch (e) { notify(message(e)); }
                          }}>Remove</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No instances in this group yet.</p>{/if}
            {:else if label === 'Nodes'}
              {#if row.state === 'upgrading'}
                <div class="panel p-3 mb-4 text-xs muted">Rolling upgrade in progress toward <span class="mono">{row.k3s_version}</span> — surging replacement nodes before draining old nodes.</div>
              {/if}
              {#await cluster}<p class="muted">Loading nodes…</p>{:then result}
                {#if result?.nodes?.length}
                  <table class="sub-table">
                    <thead><tr><th>Role</th><th>Ordinal</th><th>Version</th><th>State</th><th>Node IP</th><th>VM</th></tr></thead>
                    <tbody>
                      {#each result.nodes as node (node.id)}
                        <tr>
                          <td class="font-medium">{title(node.role)}</td>
                          <td class="mono">{node.ordinal}</td>
                          <td class="mono">{node.k3s_version || '—'}</td>
                          <td><Badge value={node.state}/></td>
                          <td class="mono">{node.node_ip || '—'}</td>
                          <td class="mono text-xs">{#if node.vm_id}<a class="link" href={resourceHref('vms', node.vm_id)}>{node.vm_id}</a>{:else}<span class="muted">—</span>{/if}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No nodes reported.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Rules'}
              <div class="row flex-wrap mb-4">
                <span class="text-xs muted">Quick ingress:</span>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('tcp', '22')}>+ SSH 22</button>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('tcp', '80')}>+ HTTP 80</button>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('tcp', '443')}>+ HTTPS 443</button>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('icmp')}>+ ICMP</button>
                <span class="spacer"></span>
                <button class="btn small primary" type="button" onclick={() => request('add-rule', [row])}><Plus size={13}/>Add rule</button>
              </div>
              {#await sgDetail}<p class="muted">Loading rules…</p>{:then sg}
                {#if sg?.rules?.length}
                  <table class="sub-table">
                    <thead><tr><th>Action</th><th>Direction</th><th>Protocol &amp; Ports</th><th>Remote CIDR</th><th>Priority</th><th></th></tr></thead>
                    <tbody>
                      {#each sg.rules as rule (rule.id)}
                        <tr>
                          <td><Badge value={rule.action === 'allow' ? 'enabled' : 'error'}/></td>
                          <td>{title(rule.direction)}</td>
                          <td class="mono">{rule.protocol.toUpperCase()}{#if rule.port_start} {rule.port_start}{rule.port_end && rule.port_end !== rule.port_start ? `–${rule.port_end}` : ''}{/if}</td>
                          <td class="mono">{rule.remote_cidr}</td>
                          <td class="mono muted">{rule.priority}</td>
                          <td class="text-right"><button class="icon" type="button" disabled={sgBusy || !!mutationBlocked} aria-label="Remove rule" title={mutationBlocked || 'Remove rule'} onclick={() => removeRule(rule.id)}><Trash2 size={14}/></button></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No firewall rules defined yet.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Ports'}
              {#await attachedPorts}<p class="muted">Loading ports…</p>{:then result}
                {#if result?.ids.length}
                  {#if result.unresolved}<p class="muted mb-4">Ports without a known network are shown by ID only.</p>{/if}
                  <table class="sub-table">
                    <thead><tr><th>Port</th><th>IP addresses</th><th></th></tr></thead>
                    <tbody>
                      {#each result.ids as portID (portID)}
                        {const port = $derived(result.found.get(portID))}
                        <tr>
                          <td>
                            {#if port?.network_id}
                              <a class="link mono" href={resourceHref('ports', portID, port)}>{port.mac_address}</a>
                              <div class="mono text-xs muted">{portID}</div>
                            {:else}<span class="mono">{portID}</span>{/if}
                          </td>
                          <td class="mono">{port?.ip_addresses?.join(', ') || '—'}</td>
                          <td class="text-right"><button class="btn small" type="button" disabled={sgBusy || !!mutationBlocked} title={mutationBlocked} onclick={() => detachPort(portID)}>Detach</button></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No ports attached to this security group.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Topology'}
              {#await vpcDetail}<p class="muted">Loading VPC topology…</p>{:then d}
                {#if d}
                  <VpcTopology
                    detail={d}
                    {catalog}
                    {client}
                    refreshTick={tick}
                    {mutationBlocked}
                    {resourceHref}
                    onAddRoute={() => request('add-route', [row])}
                    onCreate={createResource}
                    onSelectTab={next => { tab = next; }}
                  />
                {/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Subnets'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">Routed subnet tiers attached to this VPC</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('networks', { zone_id: row.zone_id, vpc_id: row.id })}><Plus size={13}/>Add subnet</button>
                </div>
              {/if}
              {#await vpcDetail}<p class="muted">Loading subnets…</p>{:then d}
                {#if d?.subnets?.length}
                  <table class="sub-table">
                    <thead><tr><th>Name</th><th>IPv4 CIDR</th><th>Gateway</th><th>State</th></tr></thead>
                    <tbody>
                      {#each d.subnets as sub (sub.id)}
                        <tr>
                          <td><a class="link font-medium" href={resourceHref('networks', sub.id, sub)}>{sub.name}</a></td>
                          <td class="mono">{sub.ipv4_cidr}</td>
                          <td class="mono muted">{sub.ipv4_gateway}</td>
                          <td><Badge value={sub.state}/></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No subnets in this VPC.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Routes'}
              <div class="row mb-4">
                <span class="text-xs muted">Static routes for VPC traffic steering</span>
                <span class="spacer"></span>
                <button class="btn small primary" type="button" onclick={() => request('add-route', [row])}><Plus size={13}/>Add route</button>
              </div>
              {#await vpcDetail}<p class="muted">Loading routes…</p>{:then d}
                {#if d?.routes?.length}
                  <table class="sub-table">
                    <thead><tr><th>Destination CIDR</th><th>Next hop</th><th></th></tr></thead>
                    <tbody>
                      {#each d.routes as r (r.id)}
                        <tr>
                          <td class="mono">{r.destination_cidr}</td>
                          <td class="mono">{r.next_hop}</td>
                          <td class="text-right"><button class="icon" type="button" disabled={vpcBusy || !!mutationBlocked} aria-label="Remove route" title={mutationBlocked || 'Remove route'} onclick={() => removeVPCRoute(r.id)}><Trash2 size={14}/></button></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No custom static routes.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Peerings'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">Transit peerings to other VPCs in this zone</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('vpc-peerings', { zone_id: row.zone_id, vpc_a_id: row.id })}><Plus size={13}/>Add peering</button>
                </div>
              {/if}
              {#await vpcDetail}<p class="muted">Loading peerings…</p>{:then d}
                {#if d?.peerings?.length}
                  <table class="sub-table">
                    <thead><tr><th>Name</th><th>Transit CIDR</th><th>State</th></tr></thead>
                    <tbody>
                      {#each d.peerings as p (p.id)}
                        <tr>
                          <td><a class="link font-medium" href={resourceHref('vpc-peerings', p.id, p)}>{p.name}</a></td>
                          <td class="mono">{p.transit_cidr}</td>
                          <td><Badge value={p.state}/></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No VPC peerings attached.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Load balancers'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">OVN L4 load balancers attached to this VPC</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('load-balancers', { vpc_id: row.id })}><Plus size={13}/>Add load balancer</button>
                </div>
              {/if}
              {#await vpcDetail}<p class="muted">Loading load balancers…</p>{:then d}
                {#if d?.load_balancers?.length}
                  <table class="sub-table">
                    <thead><tr><th>Name</th><th>VIP</th><th>Backends</th><th>State</th></tr></thead>
                    <tbody>
                      {#each d.load_balancers as lb (lb.id)}
                        <tr>
                          <td><a class="link font-medium" href={resourceHref('load-balancers', lb.id, lb)}>{lb.name}</a></td>
                          <td class="mono">{lb.protocol.toUpperCase()} {lb.vip}:{lb.vip_port}</td>
                          <td class="mono muted">{lb.backends.map(b => `${b.ip}:${b.port}`).join(', ') || '—'}</td>
                          <td><Badge value={lb.state}/></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No load balancers in this VPC.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Projects'}
              {#if accountProjects.length}
                <table class="sub-table">
                  <thead><tr><th>Project</th><th>State</th><th>Created</th></tr></thead>
                  <tbody>
                    {#each accountProjects as p (p.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('projects', p.id, p)}>{p.name}</a></td>
                        <td><Badge value={p.state}/></td>
                        <td class="mono text-xs muted">{time(p.created_at)}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No projects in this account.</p>{/if}
            {:else if label === 'Members'}
              {#if kind === 'accounts'}
                <div class="row mb-3">
                  <span class="text-xs muted">Account role assignments</span>
                  <span class="spacer"></span>
                  <a class="btn small" href={accountAccessHref(row.id, 'members')}>Manage members</a>
                </div>
              {/if}
              {#await scopeMembers}<p class="muted">Loading members…</p>{:then list}
                {#if list?.length}
                  <table class="sub-table">
                    <thead><tr><th>Subject</th><th>Role</th><th>Principal</th><th>Issuer</th></tr></thead>
                    <tbody>
                      {#each list as m (m.id)}
                        <tr>
                          <td class="font-medium">{m.subject}</td>
                          <td><Badge value={m.role}/></td>
                          <td class="muted">{title(m.principal_type)}</td>
                          <td class="mono text-xs muted">{m.issuer}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No members assigned in this {kind === 'projects' ? 'project' : 'account'}.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Invites'}
              {#if kind === 'accounts'}
                <div class="row mb-3">
                  <span class="text-xs muted">Account invites</span>
                  <span class="spacer"></span>
                  <a class="btn small" href={accountAccessHref(row.id, 'invites')}>Manage invites</a>
                </div>
              {/if}
              <p class="muted mb-4">Emails are recorded for tracking only. LatticeVE does not send or verify them. Share one-time tokens only through a trusted channel; any authenticated holder can redeem them.</p>
              {#await scopeInvites}<p class="muted">Loading invites…</p>{:then list}
                {#if list?.length}
                  <table class="sub-table">
                    <thead><tr><th>Tracking email</th><th>Role</th><th>State</th><th>Expires</th><th>Invited by</th></tr></thead>
                    <tbody>
                      {#each list as inv (inv.id)}
                        <tr>
                          <td class="font-medium">{inv.email}</td>
                          <td><Badge value={inv.role}/></td>
                          <td><Badge value={inv.state}/></td>
                          <td class="mono text-xs muted">{time(inv.expires_at)}</td>
                          <td class="muted">{inv.invited_by_subject}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No invites in this {kind === 'projects' ? 'project' : 'account'}.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Quotas'}
              {#await projectQuotas}<p class="muted">Loading quotas…</p>{:then quotas}
                {#if quotas?.length}
                  <div class="grid sm:grid-cols-2 gap-4">
                    {#each quotas as q (q.resource)}
                      {const ratio = $derived(q.limit ? Math.round(q.used / q.limit * 100) : 0)}
                      {const fmt = (n: number) => q.resource.endsWith('_bytes') ? bytes(n) : String(n)}
                      <div class="panel p-4 grid gap-2 bg-(--raised)">
                        <div class="row">
                          <span class="font-medium">{title(q.resource.replace(/_bytes$/, ''))}</span>
                          <span class="spacer"></span>
                          <span class="mono text-xs">{fmt(q.used)}{#if q.limit !== undefined} / {fmt(q.limit)}{:else} · Unlimited{/if}</span>
                        </div>
                        {#if q.limit !== undefined}
                          <div class="h-2 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={Math.min(ratio, 100) + '%'}></div></div>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {:else}<p class="muted">No quota data reported.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {/if}
          </Tabs.Content>
        {/each}
      </Tabs.Root>
    </section>
  </div>
</div>

<style>
  .detail-page { display: grid; grid-template-columns: minmax(0, 1fr); gap: 18px; container: detail / inline-size; }
  .detail-header { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
  .detail-title { display: flex; align-items: center; gap: 12px; min-width: 0; flex: 1 1 22rem; }
  .back-btn { flex: none; }
  .detail-icon { width: 38px; height: 38px; border-radius: 9px; background: var(--active); color: var(--accent); display: grid; place-items: center; flex: none; }
  .detail-heading { min-width: 0; }
  .detail-name-row { flex-wrap: wrap; gap: 8px; min-width: 0; }
  .detail-name { font-size: 20px; line-height: 1.3; font-weight: 610; letter-spacing: -.02em; min-width: 0; overflow-wrap: anywhere; }
  .detail-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
  .console-reason { max-width: 40ch; }
  .refresh { padding: 0; width: 34px; background: var(--panel); color: var(--soft); }
  .danger-outline { color: var(--danger); border-color: color-mix(in srgb, var(--danger) 35%, var(--border-strong)); }
  .danger-outline:enabled:hover { background: color-mix(in srgb, var(--danger) 12%, var(--raised)); border-color: var(--danger); color: var(--danger); }

  .detail-layout { display: grid; grid-template-columns: minmax(0, 1fr); gap: 18px; align-items: start; }
  .info-head { padding: 18px 18px 14px; border-bottom: 1px solid var(--line); display: grid; gap: 12px; }
  .info-type { display: flex; align-items: center; gap: 11px; }
  .info-icon { width: 36px; height: 36px; border-radius: 9px; background: var(--active); color: var(--accent); display: grid; place-items: center; flex: none; }
  .info-identity { min-width: 0; flex: 1; }
  .info-id { display: flex; align-items: center; gap: 6px; padding: 6px 9px; border-radius: 7px; background: var(--raised); border: 1px solid var(--line); }
  .info-id .mono { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .info-body { padding: 6px 18px; }
  .info-row { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; padding: 9px 0; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
  .info-row:last-child { border-bottom: none; }
  .info-key { flex: none; max-width: 45%; }
  .info-val { min-width: 0; text-align: right; font-size: 12.5px; }
  .info-val .copy-value { justify-content: flex-end; }
  .info-foot { padding: 12px 18px; border-top: 1px solid var(--line); display: grid; gap: 4px; background: color-mix(in srgb, var(--raised) 50%, transparent); }

  .detail-main { container: detail-panel / inline-size; min-width: 0; overflow: hidden; }
  .detail-main :global(.detail-tab) { flex: none; padding: 12px 6px; color: var(--muted); font-weight: 500; border-bottom: 2px solid transparent; white-space: nowrap; }
  .detail-main :global(.detail-tab[data-state=active]) { color: var(--fg); border-color: var(--accent); }
  .detail-main :global(.detail-tab:focus-visible) { outline-offset: -2px; }
  .detail-main :global(.detail-content) { padding: 24px; }
  .detail-main :global(.console-wrap) { padding: 14px; height: max(21rem, calc(100dvh - 210px)); }
  .property { display: grid; grid-template-columns: minmax(120px, 28%) minmax(0, 1fr); gap: 12px; align-items: center; padding: 11px 0; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
  .property:last-child { border-bottom: none; }
  dt { color: var(--muted); }
  dd { font-size: 12.5px; }
  .copy-value { display: flex; align-items: center; gap: 6px; }
  .copy-value > span, .copy-value > a { min-width: 0; }
  .copy-value > a, dd a { display: inline; }
  .copy-value :global(.copy), .info-id :global(.copy) { border: 1px solid var(--border-strong); }
  pre { white-space: pre-wrap; font-size: 12px; overflow-wrap: anywhere; line-height: 1.7; }
  .sub-table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
  .sub-table th { font-size: 12px; font-weight: 500; color: var(--muted); padding: 8px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
  .sub-table td { padding: 10px; border-bottom: 1px solid var(--line); vertical-align: middle; overflow-wrap: anywhere; }
  .sub-table tbody tr:last-child td { border-bottom: none; }
  @container detail (min-width: 55rem) {
    .detail-layout:not(.console-mode) { grid-template-columns: minmax(270px, 320px) minmax(0, 1fr); }
    @media (min-height: 700px) {
      .info-card { position: sticky; top: 82px; max-height: calc(100dvh - 100px); overflow: auto; }
    }
  }
  @container detail (max-width: 34rem) {
    .detail-title { flex: 1 1 100%; align-items: flex-start; flex-wrap: wrap; }
    .detail-heading { flex: 1 1 10rem; }
    .back-btn span { display: none; }
    .back-btn { width: 34px; padding: 0; }
    .info-row { display: grid; gap: 4px; }
    .info-key { max-width: none; }
    .info-val { text-align: left; }
    .info-val .copy-value { justify-content: flex-start; }
  }
  @container detail-panel (max-width: 30rem) {
    .property { grid-template-columns: minmax(0, 1fr); gap: 4px; }
    .detail-main :global(.detail-content) { padding: 16px; }
    .detail-main :global(.console-wrap) { padding: 8px; }
  }
  @media (any-pointer: coarse) {
    .copy-value :global(.copy), .info-id :global(.copy) { min-width: 44px; min-height: 44px; }
  }
</style>
