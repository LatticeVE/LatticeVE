<script lang="ts">
  import {
    ArrowRight, Boxes, Globe, Layers, Network, Plus, Route, Server, Share2, Waypoints
  } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import type { Catalog } from './catalog.svelte';
  import type { Kind, Row } from './model';
  import { scopedHref } from './scopeLinks';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type Port = components['schemas']['Port'];
  type VPCDetail = components['schemas']['VPCDetail'];

  let {
    detail, catalog, client, refreshTick = 0, mutationBlocked,
    resourceHref, onAddRoute, onCreate, onSelectTab
  }: {
    detail: VPCDetail;
    catalog: Catalog;
    client: Client;
    refreshTick?: number;
    mutationBlocked?: string;
    resourceHref: (target: Kind, id: string, resource?: Row) => string;
    onAddRoute: () => void;
    onCreate?: (kind: Kind, prefill?: Record<string, string>) => void;
    onSelectTab: (tab: string) => void;
  } = $props();

  const vpc = $derived(detail.vpc);
  const subnets = $derived(detail.subnets ?? []);
  const routes = $derived(detail.routes ?? []);
  const peerings = $derived(detail.peerings ?? []);
  const loadBalancers = $derived(detail.load_balancers ?? []);

  const vmByID = $derived(new Map((catalog.data.vms ?? []).map(v => [v.id, v])));
  const vpcByID = $derived(new Map((catalog.data.vpcs ?? []).map(v => [v.id, v])));
  const providerNet = $derived(
    vpc.external_provider_network_id
      ? (catalog.data['provider-networks'] ?? []).find(p => p.id === vpc.external_provider_network_id)
      : undefined
  );
  const fipByPortID = $derived.by(() => {
    const map = new Map<string, Row>();
    for (const fip of catalog.data['floating-ips'] ?? []) {
      if (fip.port_id) map.set(fip.port_id, fip);
    }
    return map;
  });
  const clustersByNetwork = $derived.by(() => {
    const map = new Map<string, Row[]>();
    for (const cl of catalog.data.clusters ?? []) {
      if (!cl.network_id) continue;
      const list = map.get(cl.network_id);
      if (list) list.push(cl);
      else map.set(cl.network_id, [cl]);
    }
    return map;
  });

  let portsBySubnet = $state<Record<string, Port[]>>({});
  let portsLoading = $state(false);
  let fetchSeq = 0;

  $effect(() => {
    refreshTick;
    const projectID = vpc.project_id;
    const subnetIDs = subnets.map(s => s.id);
    if (!subnetIDs.length) {
      portsBySubnet = {};
      portsLoading = false;
      return;
    }
    const seq = ++fetchSeq;
    portsLoading = true;
    Promise.allSettled(
      subnetIDs.map(async networkID => {
        const res = await unwrap(client.GET('/api/v1/projects/{projectID}/networks/{networkID}/ports', {
          params: { path: { projectID, networkID } }
        }));
        return [networkID, res.ports ?? []] as const;
      })
    ).then(results => {
      if (seq !== fetchSeq) return;
      const next: Record<string, Port[]> = {};
      for (const r of results) {
        if (r.status === 'fulfilled') {
          next[r.value[0]] = r.value[1];
        }
      }
      portsBySubnet = next;
      portsLoading = false;
    });
  });

  function peerVPCID(p: components['schemas']['VPCPeering']) {
    return p.vpc_a_id === vpc.id ? p.vpc_b_id : p.vpc_a_id;
  }

  function stateTone(state: string) {
    if (state === 'ready' || state === 'running' || state === 'enabled') return 'ready';
    if (state === 'error') return 'error';
    return 'pending';
  }
</script>

<div class="vpc-topology">
  <!-- Top Node: OVN Logical Router & External SNAT Gateway -->
  <section class="router-node" aria-label="OVN Logical Router">
    <div class="router-head">
      <div class="router-identity">
        <div class="router-icon" aria-hidden="true"><Waypoints size={18}/></div>
        <div class="router-titles">
          <div class="row flex-wrap">
            <span class="router-eyebrow">OVN Logical Router</span>
            <Badge value={vpc.state}/>
            <span class="cidr-pill mono">{vpc.cidr}</span>
          </div>
          <h3 class="router-name">{vpc.name}</h3>
        </div>
      </div>
      <div class="router-actions">
        {#if onCreate}
          <button
            class="btn small primary"
            type="button"
            disabled={!!mutationBlocked}
            title={mutationBlocked}
            onclick={() => onCreate('networks', { zone_id: vpc.zone_id, vpc_id: vpc.id })}
          ><Plus size={13}/>Add subnet</button>
        {/if}
        <button
          class="btn small"
          type="button"
          disabled={!!mutationBlocked}
          title={mutationBlocked}
          onclick={onAddRoute}
        ><Plus size={13}/>Add route</button>
        {#if onCreate}
          <button
            class="btn small"
            type="button"
            disabled={!!mutationBlocked}
            title={mutationBlocked}
            onclick={() => onCreate('load-balancers', { vpc_id: vpc.id })}
          ><Plus size={13}/>Add LB</button>
          <button
            class="btn small"
            type="button"
            disabled={!!mutationBlocked}
            title={mutationBlocked}
            onclick={() => onCreate('vpc-peerings', { zone_id: vpc.zone_id, vpc_a_id: vpc.id })}
          ><Plus size={13}/>Add peering</button>
        {/if}
      </div>
    </div>

    <div class="router-meta">
      <div class="gateway-strip">
        <Globe size={14} class="muted"/>
        {#if vpc.external_provider_network_id}
          <span class="muted">External SNAT:</span>
          {#if providerNet}
            <a class="link font-medium" href={resourceHref('provider-networks', vpc.external_provider_network_id, providerNet)}>{providerNet.name}</a>
          {:else}
            <span class="mono">{vpc.external_provider_network_id}</span>
          {/if}
          <span class="snat-chip mono">SNAT {vpc.snat_ip || 'Pending'}</span>
        {:else}
          <span class="muted">Internal VPC (no external SNAT gateway)</span>
        {/if}
      </div>

      <div class="router-metrics">
        <button class="metric-pill" type="button" onclick={() => onSelectTab('Subnets')}>
          <span class="metric-num mono">{subnets.length}</span>
          <span class="metric-label">Subnets</span>
        </button>
        <button class="metric-pill" type="button" onclick={() => onSelectTab('Routes')}>
          <span class="metric-num mono">{routes.length}</span>
          <span class="metric-label">Routes</span>
        </button>
        <button class="metric-pill" type="button" onclick={() => onSelectTab('Peerings')}>
          <span class="metric-num mono">{peerings.length}</span>
          <span class="metric-label">Peerings</span>
        </button>
        <button class="metric-pill" type="button" onclick={() => onSelectTab('Load balancers')}>
          <span class="metric-num mono">{loadBalancers.length}</span>
          <span class="metric-label">Load balancers</span>
        </button>
      </div>
    </div>
  </section>

  <!-- Connector Trunk -->
  <div class="trunk" aria-hidden="true">
    <div class="trunk-stem"></div>
    <div class="trunk-bar">
      <span class="trunk-label"><Layers size={12}/> Subnet Tiers · OVN Logical Switches</span>
    </div>
  </div>

  <!-- Middle Layer: Subnet Tier Cards -->
  {#if subnets.length}
    <div class="tiers-grid">
      {#each subnets as sub (sub.id)}
        {const ports = $derived(portsBySubnet[sub.id] ?? [])}
        {const vmPorts = $derived(ports.filter(p => p.owner_type === 'vm'))}
        {const fipCount = $derived(ports.filter(p => Boolean(p.floating_ip || fipByPortID.get(p.id))).length)}
        {const tierClusters = $derived(clustersByNetwork.get(sub.id) ?? [])}
        {const visiblePorts = $derived(vmPorts.slice(0, 4))}
        {const hiddenCount = $derived(Math.max(0, vmPorts.length - visiblePorts.length))}
        <article class={['tier-card', `tone-${stateTone(sub.state)}`]}>
          <div class="tier-notch" aria-hidden="true"></div>
          <div class="tier-head">
            <div class="tier-title">
              <Network size={15} class="tier-icon"/>
              <a class="link tier-name" href={resourceHref('networks', sub.id, sub)}>{sub.name}</a>
            </div>
            <Badge value={sub.state}/>
          </div>

          <div class="tier-cidr mono">
            <span>{sub.ipv4_cidr}</span>
            <span class="muted">gw {sub.ipv4_gateway}</span>
            {#if sub.ipv6_prefix}
              <span class="muted">{sub.ipv6_prefix}</span>
            {/if}
          </div>

          <div class="tier-stats">
            <span class="stat-chip"><Server size={12}/> <span class="mono">{vmPorts.length}</span> VMs</span>
            <span class="stat-chip"><span class="mono">{ports.length}</span> Ports</span>
            {#if fipCount > 0}
              <span class="stat-chip accent"><span class="mono">{fipCount}</span> FIP</span>
            {/if}
            {#if tierClusters.length > 0}
              <span class="stat-chip"><Boxes size={12}/> <span class="mono">{tierClusters.length}</span> K8s</span>
            {/if}
          </div>

          <div class="tier-workloads">
            {#if portsLoading && !(sub.id in portsBySubnet)}
              <p class="text-xs muted">Loading attached workloads…</p>
            {:else if !vmPorts.length && !tierClusters.length}
              <p class="text-xs muted">No workloads attached yet.</p>
            {:else}
              {#each visiblePorts as port (port.id)}
                {const vm = $derived(vmByID.get(port.owner_id))}
                {const fip = $derived(port.floating_ip || fipByPortID.get(port.id)?.address)}
                <div class="workload-row">
                  <span class={['dot', `dot-${stateTone(vm?.state ?? port.state)}`]}></span>
                  <a class="link workload-name" href={resourceHref('vms', port.owner_id, vm)}>
                    {vm?.name ?? port.owner_id.slice(0, 8)}
                  </a>
                  <span class="mono text-xs muted">{port.ip_addresses?.[0] ?? '—'}</span>
                  {#if fip}
                    <span class="fip-tag mono">{fip}</span>
                  {/if}
                </div>
              {/each}
              {#if hiddenCount > 0}
                <a class="link text-xs" href={scopedHref('/ports', { ...catalog.scope, projectID: vpc.project_id, zoneID: vpc.zone_id, networkID: sub.id })}>
                  +{hiddenCount} more instance{hiddenCount === 1 ? '' : 's'}
                </a>
              {/if}
              {#each tierClusters as cl (cl.id)}
                <div class="workload-row">
                  <span class={['dot', `dot-${stateTone(cl.state)}`]}></span>
                  <a class="link workload-name" href={resourceHref('clusters', cl.id, cl)}>{cl.name}</a>
                  <span class="runtime-tag mono">{cl.runtime}</span>
                </div>
              {/each}
            {/if}
          </div>

          <div class="tier-foot">
            <a
              class="btn small primary"
              href={scopedHref('/vms/new', { ...catalog.scope, projectID: vpc.project_id, zoneID: vpc.zone_id, networkID: sub.id })}
            ><Plus size={12}/>Launch instance</a>
            <div class="row">
              <a class="btn small" href={scopedHref('/ports', { ...catalog.scope, projectID: vpc.project_id, zoneID: vpc.zone_id, networkID: sub.id })}>Ports</a>
              <a class="btn small" href={resourceHref('networks', sub.id, sub)}>Inspect</a>
            </div>
          </div>
        </article>
      {/each}
    </div>
  {:else}
    <div class="empty-tier">
      <p class="font-medium">No subnet tiers in this VPC yet</p>
      <p class="text-xs muted">Add a routed subnet within <span class="mono">{vpc.cidr}</span> to attach instances, Kubernetes clusters, and load balancer backends.</p>
      {#if onCreate}
        <button
          class="btn small primary"
          type="button"
          disabled={!!mutationBlocked}
          title={mutationBlocked}
          onclick={() => onCreate('networks', { zone_id: vpc.zone_id, vpc_id: vpc.id })}
        ><Plus size={13}/>Add first subnet tier</button>
      {/if}
    </div>
  {/if}

  <!-- Bottom Layer: Connected OVN Services (Load Balancers + Peerings & Static Routes) -->
  <div class="services-grid">
    <section class="service-card">
      <div class="service-head">
        <div class="row">
          <Share2 size={15} class="muted"/>
          <h4>OVN L4 Load Balancers</h4>
          <span class="count-badge mono">{loadBalancers.length}</span>
        </div>
        {#if onCreate}
          <button
            class="btn small"
            type="button"
            disabled={!!mutationBlocked}
            title={mutationBlocked}
            onclick={() => onCreate('load-balancers', { vpc_id: vpc.id })}
          ><Plus size={12}/>Add LB</button>
        {/if}
      </div>
      {#if loadBalancers.length}
        <div class="service-list">
          {#each loadBalancers as lb (lb.id)}
            <div class="service-item">
              <div class="row justify-between">
                <a class="link font-medium" href={resourceHref('load-balancers', lb.id, lb)}>{lb.name}</a>
                <Badge value={lb.state}/>
              </div>
              <div class="row flex-wrap text-xs">
                <span class="mono">{lb.protocol.toUpperCase()} {lb.vip}:{lb.vip_port}</span>
                <ArrowRight size={12} class="muted"/>
                <span class="mono muted">{lb.backends.length} backend{lb.backends.length === 1 ? '' : 's'}</span>
              </div>
              {#if lb.backends.length}
                <div class="backend-pills">
                  {#each lb.backends.slice(0, 4) as b, idx (`${b.ip}:${b.port}:${idx}`)}
                    <span class="backend-pill mono">{b.ip}:{b.port}</span>
                  {/each}
                  {#if lb.backends.length > 4}
                    <span class="backend-pill mono muted">+{lb.backends.length - 4}</span>
                  {/if}
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {:else}
        <p class="text-xs muted">No load balancers attached to this VPC router.</p>
      {/if}
    </section>

    <section class="service-card">
      <div class="service-head">
        <div class="row">
          <Route size={15} class="muted"/>
          <h4>Peerings &amp; Static Routes</h4>
        </div>
        <div class="row">
          <button class="btn small" type="button" onclick={() => onSelectTab('Routes')}>Manage routes</button>
        </div>
      </div>

      {#if peerings.length}
        <div class="service-list mb-3">
          {#each peerings as p (p.id)}
            {const peerID = $derived(peerVPCID(p))}
            {const peerVpc = $derived(vpcByID.get(peerID))}
            <div class="service-item">
              <div class="row justify-between">
                <a class="link font-medium" href={resourceHref('vpc-peerings', p.id, p)}>{p.name}</a>
                <Badge value={p.state}/>
              </div>
              <div class="row flex-wrap text-xs">
                <span class="muted">Peer:</span>
                <a class="link" href={resourceHref('vpcs', peerID, peerVpc)}>{peerVpc?.name ?? peerID.slice(0, 8)}</a>
                <span class="mono muted">({p.transit_cidr})</span>
              </div>
            </div>
          {/each}
        </div>
      {:else}
        <p class="text-xs muted mb-3">No VPC peerings attached.</p>
      {/if}

      <div class="routes-preview">
        <div class="row justify-between mb-2">
          <span class="text-xs muted font-medium">Static routes ({routes.length})</span>
          <button
            class="link text-xs"
            type="button"
            disabled={!!mutationBlocked}
            onclick={onAddRoute}
          >+ Add route</button>
        </div>
        {#if routes.length}
          <div class="route-list">
            {#each routes.slice(0, 4) as r (r.id)}
              <div class="route-row mono text-xs">
                <span>{r.destination_cidr}</span>
                <ArrowRight size={11} class="muted"/>
                <span class="muted">{r.next_hop}</span>
              </div>
            {/each}
            {#if routes.length > 4}
              <button class="link text-xs" type="button" onclick={() => onSelectTab('Routes')}>
                View all {routes.length} routes
              </button>
            {/if}
          </div>
        {:else}
          <p class="text-xs muted">Only connected subnet and default SNAT routes active.</p>
        {/if}
      </div>
    </section>
  </div>
</div>

<style>
  .vpc-topology { display: grid; gap: 16px; container: vpc-topo / inline-size; }

  .router-node {
    border: 1px solid var(--border-strong);
    border-radius: 12px;
    background: linear-gradient(180deg, color-mix(in srgb, var(--active) 48%, var(--panel)) 0%, var(--panel) 100%);
    padding: 16px 18px;
    display: grid;
    gap: 14px;
  }
  .router-head { display: flex; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
  .router-identity { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .router-icon {
    width: 38px; height: 38px; border-radius: 10px;
    background: var(--active); color: var(--accent);
    border: 1px solid color-mix(in srgb, var(--accent) 28%, transparent);
    display: grid; place-items: center; flex: none;
  }
  .router-titles { min-width: 0; display: grid; gap: 4px; }
  .router-eyebrow { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
  .router-name { font-size: 16px; font-weight: 620; margin: 0; overflow-wrap: anywhere; }
  .cidr-pill {
    font-size: 11.5px; padding: 2px 8px; border-radius: 999px;
    background: var(--raised); border: 1px solid var(--line); color: var(--soft);
  }
  .router-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }

  .router-meta {
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;
    padding-top: 12px; border-top: 1px solid var(--line);
  }
  .gateway-strip { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; font-size: 12.5px; }
  .snat-chip {
    font-size: 11.5px; padding: 2px 8px; border-radius: 6px;
    background: var(--raised); border: 1px solid var(--line); color: var(--fg);
  }
  .router-metrics { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
  .metric-pill {
    display: inline-flex; align-items: baseline; gap: 6px;
    padding: 5px 10px; border-radius: 8px;
    background: var(--raised); border: 1px solid var(--line);
    color: var(--soft); cursor: pointer;
    transition: border-color .14s ease, background .14s ease;
  }
  .metric-pill:hover { border-color: var(--border-strong); color: var(--fg); }
  .metric-num { font-size: 13px; font-weight: 650; color: var(--fg); }
  .metric-label { font-size: 11.5px; }

  .trunk { display: grid; justify-items: center; margin: -6px 0 -2px; }
  .trunk-stem { width: 2px; height: 14px; background: var(--border-strong); }
  .trunk-bar {
    width: 100%; display: flex; align-items: center; justify-content: center;
    border-top: 2px solid var(--border-strong); padding-top: 8px;
  }
  .trunk-label {
    display: inline-flex; align-items: center; gap: 6px;
    font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em;
    color: var(--muted);
  }

  .tiers-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px; }
  .tier-card {
    position: relative;
    border: 1px solid var(--line); border-top: 3px solid var(--accent);
    border-radius: 11px; background: var(--panel);
    padding: 14px 15px; display: grid; gap: 10px; align-content: start;
  }
  .tier-card.tone-pending { border-top-color: var(--warning); }
  .tier-card.tone-error { border-top-color: var(--danger); }
  .tier-notch {
    position: absolute; top: -11px; left: 50%; transform: translateX(-50%);
    width: 2px; height: 8px; background: var(--border-strong);
  }
  .tier-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .tier-title { display: flex; align-items: center; gap: 7px; min-width: 0; }
  .tier-title :global(.tier-icon) { color: var(--accent); flex: none; }
  .tier-name { font-weight: 600; overflow-wrap: anywhere; }
  .tier-cidr { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; font-size: 12px; }
  .tier-stats { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }
  .stat-chip {
    display: inline-flex; align-items: center; gap: 4px;
    font-size: 11.5px; padding: 2px 7px; border-radius: 6px;
    background: var(--raised); border: 1px solid var(--line); color: var(--soft);
  }
  .stat-chip.accent {
    color: var(--accent);
    border-color: color-mix(in srgb, var(--accent) 30%, transparent);
    background: color-mix(in srgb, var(--accent) 10%, transparent);
  }

  .tier-workloads {
    border-top: 1px solid var(--line); border-bottom: 1px solid var(--line);
    padding: 9px 0; display: grid; gap: 6px; min-height: 44px; align-content: center;
  }
  .workload-row { display: flex; align-items: center; gap: 7px; min-width: 0; font-size: 12.5px; }
  .workload-name { min-width: 0; flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .dot { width: 7px; height: 7px; border-radius: 999px; flex: none; background: var(--warning); }
  .dot.dot-ready { background: var(--success); }
  .dot.dot-error { background: var(--danger); }
  .fip-tag, .runtime-tag {
    font-size: 10.5px; padding: 1px 6px; border-radius: 999px;
    background: var(--raised); border: 1px solid var(--line); color: var(--soft); flex: none;
  }
  .fip-tag { color: var(--accent); border-color: color-mix(in srgb, var(--accent) 28%, transparent); }

  .tier-foot { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }

  .empty-tier {
    border: 1px dashed var(--border-strong); border-radius: 11px;
    padding: 24px 18px; text-align: center;
    display: grid; gap: 8px; justify-items: center; background: color-mix(in srgb, var(--raised) 35%, transparent);
  }

  .services-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; }
  .service-card {
    border: 1px solid var(--line); border-radius: 11px; background: var(--panel);
    padding: 14px 16px; display: grid; gap: 12px; align-content: start;
  }
  .service-head { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
  .service-head h4 { margin: 0; font-size: 13.5px; font-weight: 600; }
  .count-badge {
    font-size: 11px; padding: 1px 7px; border-radius: 999px;
    background: var(--raised); border: 1px solid var(--line); color: var(--muted);
  }
  .service-list { display: grid; gap: 8px; }
  .service-item {
    padding: 9px 11px; border-radius: 8px; background: var(--raised); border: 1px solid var(--line);
    display: grid; gap: 5px;
  }
  .backend-pills { display: flex; flex-wrap: wrap; gap: 5px; }
  .backend-pill {
    font-size: 11px; padding: 1px 6px; border-radius: 5px;
    background: var(--panel); border: 1px solid var(--line); color: var(--soft);
  }
  .routes-preview { border-top: 1px solid var(--line); padding-top: 10px; }
  .route-list { display: grid; gap: 4px; }
  .route-row { display: flex; align-items: center; gap: 6px; }

  @container vpc-topo (min-width: 44rem) {
    .services-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
</style>
