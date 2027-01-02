<script lang="ts">
  import {
    ArrowLeft, ArrowRight, Boxes, ChevronDown, ChevronRight, ChevronUp, Cloud, ExternalLink, Globe,
    List, Maximize2, Minimize2, Minus, Network, Plus, Scan, Server, Share2, Shield, Waypoints
  } from '@lucide/svelte';
  import VpcRouterPanel from './VpcRouterPanel.svelte';
  import { unwrap, type Client } from './api';
  import type { Catalog } from './catalog.svelte';
  import type { Kind, Row } from './model';
  import { scopedHref } from './scopeLinks';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type Port = components['schemas']['Port'];
  type VPCDetail = components['schemas']['VPCDetail'];
  type SecurityGroup = components['schemas']['SecurityGroup'];
  type SecurityGroupRule = components['schemas']['SecurityGroupRule'];
  type LoadBalancer = components['schemas']['LoadBalancer'];

  type Selection =
    | { type: 'vpc' }
    | { type: 'subnet'; id: string }
    | { type: 'lb'; id: string }
    | { type: 'sg'; id: string; subnetID?: string }
    | { type: 'vm'; id: string; portID: string; subnetID: string };

  type Edge = { key: string; d: string; kind: 'member' | 'backend' };

  let {
    detail, catalog, client, refreshTick = 0, mutationBlocked, flush = false,
    resourceHref, onRename, onAddRoute, onCreate, onSelectTab
  }: {
    detail: VPCDetail;
    catalog: Catalog;
    client: Client;
    refreshTick?: number;
    mutationBlocked?: string;
    flush?: boolean;
    resourceHref: (target: Kind, id: string, resource?: Row) => string;
    onRename: () => void;
    onAddRoute: () => void;
    onCreate?: (kind: Kind, prefill?: Record<string, string>) => void;
    onSelectTab: (tab: string) => void;
  } = $props();

  function onRowKeydown(e: KeyboardEvent, select: () => void) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      select();
    }
  }

  const vpc = $derived(detail.vpc);
  const subnets = $derived(detail.subnets ?? []);
  const routes = $derived(detail.routes ?? []);
  const peerings = $derived(detail.peerings ?? []);
  const loadBalancers = $derived(detail.load_balancers ?? []);

  const vmByID = $derived(new Map((catalog.data.vms ?? []).map(v => [v.id, v])));
  const vpcByID = $derived(new Map((catalog.data.vpcs ?? []).map(v => [v.id, v])));
  const hostByID = $derived(new Map((catalog.data.hosts ?? []).map(h => [h.id, h])));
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

  let viewMode = $state<'map' | 'list'>('map');
  let zoom = $state(1);
  let expandedSubnets = $state<Record<string, boolean>>({});
  let selection = $state<Selection>({ type: 'vpc' });
  let enlarged = $state(false);
  $effect(() => {
    vpc.id;
    selection = { type: 'vpc' };
  });
  const provider = $derived(providerNet && {
    name: providerNet.name,
    href: resourceHref('provider-networks', providerNet.id, providerNet)
  });

  let portsBySubnet = $state<Record<string, Port[]>>({});
  let sgDetails = $state<Record<string, SecurityGroup>>({});
  let portsLoading = $state(false);
  let fetchSeq = 0;

  let canvasEl = $state<HTMLDivElement | null>(null);
  let stageEl = $state<HTMLDivElement | null>(null);
  let stageWidth = $state(0);
  let stageHeight = $state(0);
  let edges = $state<Edge[]>([]);
  let layoutTick = $state(0);

  $effect(() => {
    refreshTick;
    const projectID = vpc.project_id;
    const subnetIDs = subnets.map(s => s.id);
    const sgIDs = subnetIDs.length ? (catalog.data['security-groups'] ?? [])
      .filter(s => s.project_id === projectID)
      .map(s => s.id) : [];

    const seq = ++fetchSeq;
    portsLoading = subnetIDs.length > 0;

    const portPromises = subnetIDs.map(async networkID => {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/networks/{networkID}/ports', {
        params: { path: { projectID, networkID } }
      }));
      return [networkID, res.ports ?? []] as const;
    });

    const sgPromises = sgIDs.map(async securityGroupID => {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/security-groups/{securityGroupID}', {
        params: { path: { projectID, securityGroupID } }
      }));
      return [securityGroupID, res.security_group] as const;
    });

    Promise.all([Promise.allSettled(portPromises), Promise.allSettled(sgPromises)]).then(([pResults, sgResults]) => {
      if (seq !== fetchSeq) return;
      const nextPorts: Record<string, Port[]> = {};
      for (const r of pResults) {
        if (r.status === 'fulfilled') nextPorts[r.value[0]] = r.value[1];
      }
      const nextSGs: Record<string, SecurityGroup> = {};
      for (const r of sgResults) {
        if (r.status === 'fulfilled') nextSGs[r.value[0]] = r.value[1];
      }
      portsBySubnet = nextPorts;
      sgDetails = nextSGs;
      portsLoading = false;
      layoutTick++;
    });
  });

  const vpcPorts = $derived.by(() => {
    const out: Port[] = [];
    for (const sub of subnets) {
      for (const p of portsBySubnet[sub.id] ?? []) out.push(p);
    }
    return out;
  });

  const vpcPortByID = $derived(new Map(vpcPorts.map(p => [p.id, p])));

  const sgByPortID = $derived.by(() => {
    const map = new Map<string, SecurityGroup[]>();
    for (const sg of Object.values(sgDetails)) {
      for (const pid of sg.port_ids ?? []) {
        const list = map.get(pid);
        if (list) list.push(sg);
        else map.set(pid, [sg]);
      }
    }
    return map;
  });

  const sgsBySubnetID = $derived.by(() => {
    const map = new Map<string, SecurityGroup[]>();
    for (const sub of subnets) {
      const seen = new Set<string>();
      const list: SecurityGroup[] = [];
      for (const port of portsBySubnet[sub.id] ?? []) {
        for (const sg of sgByPortID.get(port.id) ?? []) {
          if (!seen.has(sg.id)) {
            seen.add(sg.id);
            list.push(sg);
          }
        }
      }
      list.sort((a, b) => a.name.localeCompare(b.name));
      map.set(sub.id, list);
    }
    return map;
  });

  const vpcSGs = $derived.by(() => {
    const seen = new Set<string>();
    const list: SecurityGroup[] = [];
    for (const sub of subnets) {
      for (const sg of sgsBySubnetID.get(sub.id) ?? []) {
        if (!seen.has(sg.id)) {
          seen.add(sg.id);
          list.push(sg);
        }
      }
    }
    return list.sort((a, b) => a.name.localeCompare(b.name));
  });

  const vmPortByIP = $derived.by(() => {
    const map = new Map<string, { subnetID: string; port: Port; vm?: Row }>();
    for (const sub of subnets) {
      for (const port of portsBySubnet[sub.id] ?? []) {
        if (port.owner_type !== 'vm') continue;
        const vm = vmByID.get(port.owner_id);
        for (const ip of port.ip_addresses ?? []) {
          const clean = ip.split('/')[0];
          if (clean) map.set(clean, { subnetID: sub.id, port, vm });
        }
      }
    }
    return map;
  });

  function stateTone(state: string) {
    if (state === 'ready' || state === 'running' || state === 'enabled' || state === 'active') return 'ready';
    if (state === 'error' || state === 'failed' || state === 'unreachable') return 'error';
    return 'pending';
  }

  function ruleCounts(sg: SecurityGroup) {
    const rules = sg.rules ?? [];
    const ingress = rules.filter(r => r.direction === 'ingress').length;
    const egress = rules.filter(r => r.direction === 'egress').length;
    return { ingress, egress };
  }

  function formatRulePort(r: SecurityGroupRule) {
    const proto = (r.protocol || 'any').toUpperCase();
    if (proto === 'ALL' || proto === 'ANY') return 'ALL';
    if (r.port_start != null && r.port_end != null) {
      return r.port_start === r.port_end
        ? `${proto} ${r.port_start}`
        : `${proto} ${r.port_start}-${r.port_end}`;
    }
    if (r.port_start != null) return `${proto} ${r.port_start}`;
    return proto;
  }

  function peerVPCID(p: components['schemas']['VPCPeering']) {
    return p.vpc_a_id === vpc.id ? p.vpc_b_id : p.vpc_a_id;
  }

  function toggleExpand(subnetID: string) {
    expandedSubnets = { ...expandedSubnets, [subnetID]: !expandedSubnets[subnetID] };
    layoutTick++;
  }

  function zoomIn() { zoom = Math.min(1.4, Math.round((zoom + 0.1) * 10) / 10); }
  function zoomOut() { zoom = Math.max(0.1, Math.round((zoom - 0.1) * 10) / 10); }
  function fitZoom() {
    if (!canvasEl || !stageWidth) { zoom = 1; return; }
    const ratio = Math.min((canvasEl.clientWidth - 32) / stageWidth, (canvasEl.clientHeight - 32) / stageHeight);
    zoom = Math.min(1, Math.max(0.1, Math.floor(ratio * 100) / 100));
    canvasEl.scrollTo(0, 0);
  }

  function computeEdges() {
    if (viewMode !== 'map' || !stageEl) {
      edges = [];
      return;
    }
    const stageRect = stageEl.getBoundingClientRect();
    const scale = zoom || 1;
    stageWidth = stageEl.offsetWidth;
    stageHeight = stageEl.offsetHeight;

    const box = (key: string) => {
      const el = stageEl!.querySelector<HTMLElement>(`[data-node-key="${CSS.escape(key)}"]`);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return {
        left: (r.left - stageRect.left) / scale,
        right: (r.right - stageRect.left) / scale,
        top: (r.top - stageRect.top) / scale,
        bottom: (r.bottom - stageRect.top) / scale,
        cx: (r.left + r.width / 2 - stageRect.left) / scale,
        cy: (r.top + r.height / 2 - stageRect.top) / scale
      };
    };

    const nextEdges: Edge[] = [];
    const vpcBox = box('vpc');

    if (vpcBox) {
      // VPC -> Load Balancers (horizontal membership lines)
      for (const lb of loadBalancers) {
        const lbBox = box(`lb:${lb.id}`);
        if (!lbBox) continue;
        const midY = (vpcBox.cy + lbBox.cy) / 2;
        nextEdges.push({
          key: `vpc-lb-${lb.id}`,
          kind: 'member',
          d: `M ${vpcBox.right} ${midY} H ${lbBox.left}`
        });
      }

      // VPC -> Subnets (orthogonal trunk + bus + vertical drops)
      const subnetBoxes = subnets.map(s => ({ id: s.id, b: box(`subnet:${s.id}`) })).filter(x => x.b !== null) as { id: string; b: NonNullable<ReturnType<typeof box>> }[];
      if (subnetBoxes.length) {
        const busY = vpcBox.bottom + 24;
        nextEdges.push({
          key: 'vpc-stem',
          kind: 'member',
          d: `M ${vpcBox.cx} ${vpcBox.bottom} V ${busY}`
        });
        const minX = Math.min(vpcBox.cx, ...subnetBoxes.map(s => s.b.cx));
        const maxX = Math.max(vpcBox.cx, ...subnetBoxes.map(s => s.b.cx));
        nextEdges.push({
          key: 'vpc-bus',
          kind: 'member',
          d: `M ${minX} ${busY} H ${maxX}`
        });
        for (const s of subnetBoxes) {
          nextEdges.push({
            key: `bus-sub-${s.id}`,
            kind: 'member',
            d: `M ${s.b.cx} ${busY} V ${s.b.top}`
          });
        }
      }
    }

    // Load Balancers -> Backend VM ports (dashed blue accent lines routed through column gutters)
    for (let li = 0; li < loadBalancers.length; li++) {
      const lb = loadBalancers[li];
      const lbBox = box(`lb:${lb.id}`);
      if (!lbBox) continue;
      const seenTargets = new Set<string>();
      for (const backend of lb.backends ?? []) {
        const hit = vmPortByIP.get(backend.ip);
        if (!hit || seenTargets.has(hit.port.id)) continue;
        seenTargets.add(hit.port.id);
        const vmBox = box(`vm:${hit.port.id}`);
        if (!vmBox) continue;
        const gutterX = Math.max(8, vmBox.left - 18 - (li % 3) * 4);
        const topBusY = lbBox.bottom + 14 + (li % 2) * 5;
        nextEdges.push({
          key: `lb-${lb.id}-${hit.port.id}`,
          kind: 'backend',
          d: `M ${lbBox.cx} ${lbBox.bottom} V ${topBusY} H ${gutterX} V ${vmBox.cy} H ${vmBox.left}`
        });
      }
    }

    edges = nextEdges;
  }

  $effect(() => {
    viewMode;
    zoom;
    layoutTick;
    subnets.length;
    loadBalancers.length;
    Object.keys(expandedSubnets).length;
    const el = stageEl;
    if (!el || viewMode !== 'map') { edges = []; return; }

    let raf = requestAnimationFrame(() => computeEdges());
    const ro = new ResizeObserver(() => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => computeEdges());
    });
    ro.observe(el);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  });

  const selectedSG = $derived.by(() => {
    const sel = selection;
    return sel.type === 'sg' ? sgDetails[sel.id] : undefined;
  });
  const selectedLB = $derived.by(() => {
    const sel = selection;
    return sel.type === 'lb' ? loadBalancers.find(l => l.id === sel.id) : undefined;
  });
  const selectedSubnet = $derived.by(() => {
    const sel = selection;
    return sel.type === 'subnet' ? subnets.find(s => s.id === sel.id) : undefined;
  });
  const selectedVM = $derived.by(() => {
    const sel = selection;
    return sel.type === 'vm' ? vmByID.get(sel.id) : undefined;
  });
  const selectedPort = $derived.by(() => {
    const sel = selection;
    return sel.type === 'vm' ? vpcPortByID.get(sel.portID) : undefined;
  });

  function selectedSGPorts(sg: SecurityGroup) {
    return (sg.port_ids ?? [])
      .map(pid => vpcPortByID.get(pid))
      .filter((p): p is Port => Boolean(p));
  }

  function isSelected(s: Selection) {
    if (selection.type !== s.type) return false;
    if (s.type === 'vpc') return true;
    if (s.type === 'subnet' && selection.type === 'subnet') return selection.id === s.id;
    if (s.type === 'lb' && selection.type === 'lb') return selection.id === s.id;
    if (s.type === 'sg' && selection.type === 'sg') return selection.id === s.id && (!s.subnetID || !selection.subnetID || selection.subnetID === s.subnetID);
    if (s.type === 'vm' && selection.type === 'vm') return selection.portID === s.portID;
    return false;
  }

  const allVMNodes = $derived.by(() => {
    const out: { subnet: components['schemas']['Network']; port: Port; vm?: Row }[] = [];
    for (const sub of subnets) {
      for (const port of portsBySubnet[sub.id] ?? []) {
        if (port.owner_type === 'vm') {
          out.push({ subnet: sub, port, vm: vmByID.get(port.owner_id) });
        }
      }
    }
    return out;
  });
</script>

<svelte:window onkeydown={e => { if (e.key === 'Escape' && enlarged && !document.querySelector('[role=\"dialog\"]')) enlarged = false; }}/>
<div class={['topo-shell', { flush, enlarged }]}>
  <div class="topo-workspace">
  <div class="topo-toolbar">
    <div class="row flex-wrap gap-3">
      <div class="view-toggle" role="group" aria-label="Topology view mode">
        <button type="button" class={['toggle-btn', { active: viewMode === 'map' }]} aria-pressed={viewMode === 'map'} onclick={() => viewMode = 'map'}>
          <Waypoints size={14}/>Map
        </button>
        <button type="button" class={['toggle-btn', { active: viewMode === 'list' }]} aria-pressed={viewMode === 'list'} onclick={() => viewMode = 'list'}>
          <List size={14}/>List
        </button>
      </div>
      {#if viewMode === 'map' && (subnets.length || loadBalancers.length)}
        <div class="legend" aria-hidden="true">
          <span class="legend-item"><span class="line-solid"></span>Membership</span>
          {#if edges.some(edge => edge.kind === 'backend')}<span class="legend-item"><span class="line-dashed"></span>Backend</span>{/if}
        </div>
      {/if}
    </div>

    <div class="zoom-controls" role="group" aria-label="Topology controls">
      {#if viewMode === 'map'}
        <button class="icon small" type="button" aria-label="Zoom out" disabled={zoom <= 0.1} onclick={zoomOut}><Minus size={15}/></button>
        <button class="zoom-readout mono" type="button" aria-label="Reset zoom" title="Reset zoom" onclick={() => zoom=1}>{Math.round(zoom * 100)}%</button>
        <button class="icon small" type="button" aria-label="Zoom in" disabled={zoom >= 1.4} onclick={zoomIn}><Plus size={15}/></button>
        <span class="divider"></span>
        <button class="icon small" type="button" aria-label="Fit to view" title="Fit to view" onclick={fitZoom}><Scan size={16}/></button>
      {/if}
      <button class="icon small" type="button" aria-label={enlarged?'Restore topology':'Expand topology'} title={enlarged?'Restore topology':'Expand topology'} onclick={() => enlarged=!enlarged}>
        {#if enlarged}<Minimize2 size={16}/>{:else}<Maximize2 size={16}/>{/if}
      </button>
    </div>
  </div>
    {#if viewMode === 'map'}
      <div class="map-viewport" bind:this={canvasEl}>
        <div
          class="map-scaler"
          style:width={stageWidth ? `${stageWidth * zoom}px` : undefined}
          style:height={stageHeight ? `${stageHeight * zoom}px` : undefined}
        >
          <div class="map-stage" bind:this={stageEl} style:transform={`scale(${zoom})`}>
            <!-- SVG Connector Overlay -->
            <svg class="edge-layer" width={stageWidth || 1} height={stageHeight || 1} aria-hidden="true">
              {#each edges as edge (edge.key)}
                <path
                  d={edge.d}
                  class={edge.kind === 'backend' ? 'edge-backend' : 'edge-member'}
                />
              {/each}
            </svg>

            <!-- Top Row: VPC Root + Load Balancers -->
            <div class="top-row">
              <div class="router-column">
                {#if vpc.external_provider_network_id}
                  {#snippet providerNode()}
                    <span class="node-icon uplink"><Globe size={21}/></span>
                    <span class="node-text">
                      <span class="node-title">{provider?.name ?? 'Provider network'}</span>
                      <span class="node-sub">{provider ? 'Provider network' : 'External uplink'}</span>
                    </span>
                  {/snippet}
                  {#if provider}
                    <a href={provider.href} class="topo-node provider-node">{@render providerNode()}<ExternalLink size={14} class="muted"/></a>
                  {:else}
                    <div class="topo-node provider-node">{@render providerNode()}</div>
                  {/if}
                  <div class="uplink-wire">
                    <span>SNAT <span class="mono">{vpc.snat_ip || 'Pending'}</span></span>
                  </div>
                {/if}
                <button
                  type="button"
                  data-node-key="vpc"
                  class={['topo-node vpc-node', { selected: isSelected({ type: 'vpc' }) }]}
                  onclick={() => selection = { type: 'vpc' }}
                >
                  <span class="node-icon blue"><Cloud size={21}/></span>
                  <span class="node-text">
                    <span class="node-title" title={vpc.name}>{vpc.name}</span>
                    <span class="node-sub mono">{vpc.cidr}</span>
                  </span>
                  <span class="node-type-tag">VPC</span>
                  <span class={['state-dot', `dot-${stateTone(vpc.state)}`]} title={vpc.state}></span>
                </button>
              </div>

              {#each loadBalancers as lb (lb.id)}
                <button
                  type="button"
                  data-node-key={`lb:${lb.id}`}
                  class={['topo-node lb-node', { selected: isSelected({ type: 'lb', id: lb.id }) }]}
                  onclick={() => selection = { type: 'lb', id: lb.id }}
                >
                  <span class="node-icon indigo"><Share2 size={16}/></span>
                  <span class="node-text">
                    <span class="node-title">{lb.name}</span>
                    <span class="node-sub mono">{lb.vip}:{lb.vip_port}</span>
                    <span class="node-type-tag">Load Balancer</span>
                  </span>
                  <span class={['state-dot', `dot-${stateTone(lb.state)}`]} title={lb.state}></span>
                </button>
              {/each}
            </div>

            <!-- Subnet Columns -->
            {#if subnets.length}
              <div class="subnet-row">
                {#each subnets as sub (sub.id)}
                  {const ports = $derived(portsBySubnet[sub.id] ?? [])}
                  {const vmPorts = $derived(ports.filter(p => p.owner_type === 'vm'))}
                  {const tierSGs = $derived(sgsBySubnetID.get(sub.id) ?? [])}
                  {const tierClusters = $derived(clustersByNetwork.get(sub.id) ?? [])}
                  {const expanded = $derived(!!expandedSubnets[sub.id])}
                  {const visiblePorts = $derived(expanded ? vmPorts : vmPorts.slice(0, 4))}
                  {const hiddenCount = $derived(Math.max(0, vmPorts.length - 4))}
                  <div class="subnet-col">
                    <button
                      type="button"
                      data-node-key={`subnet:${sub.id}`}
                      class={['topo-node subnet-node', { selected: isSelected({ type: 'subnet', id: sub.id }) }]}
                      onclick={() => selection = { type: 'subnet', id: sub.id }}
                    >
                      <span class="node-icon sky"><Network size={16}/></span>
                      <span class="node-text">
                        <span class="node-title">{sub.name}</span>
                        <span class="node-sub mono">{sub.ipv4_cidr || sub.ipv6_prefix || '—'}</span>
                      </span>
                      <span class={['state-dot', `dot-${stateTone(sub.state)}`]} title={sub.state}></span>
                    </button>

                    <div class="tree-children">
                      {#each tierSGs as sg (sg.id)}
                        {const counts = $derived(ruleCounts(sg))}
                        <button
                          type="button"
                          data-node-key={`sg:${sub.id}:${sg.id}`}
                          class={['topo-node child-node sg-node', { selected: isSelected({ type: 'sg', id: sg.id, subnetID: sub.id }) }]}
                          onclick={() => selection = { type: 'sg', id: sg.id, subnetID: sub.id }}
                        >
                          <span class="node-icon amber"><Shield size={15}/></span>
                          <span class="node-text">
                            <span class="node-title">{sg.name}</span>
                            <span class="node-sub">{counts.ingress} ingress · {counts.egress} egress</span>
                          </span>
                        </button>
                      {/each}

                      {#if portsLoading && !(sub.id in portsBySubnet)}
                        <div class="tree-empty text-xs muted">Loading attached ports…</div>
                      {:else}
                        {#each visiblePorts as port (port.id)}
                          {const vm = $derived(vmByID.get(port.owner_id))}
                          <button
                            type="button"
                            data-node-key={`vm:${port.id}`}
                            class={['topo-node child-node vm-node', { selected: isSelected({ type: 'vm', id: port.owner_id, portID: port.id, subnetID: sub.id }) }]}
                            onclick={() => selection = { type: 'vm', id: port.owner_id, portID: port.id, subnetID: sub.id }}
                          >
                            <span class="node-icon slate"><Server size={14}/></span>
                            <span class="node-text">
                              <span class="node-title">{vm?.name ?? port.owner_id.slice(0, 8)}</span>
                              <span class="node-sub mono">{port.ip_addresses?.[0]?.split('/')[0] ?? '—'}</span>
                            </span>
                            <span class={['state-dot', `dot-${stateTone(vm?.state ?? port.state)}`]} title={vm?.state ?? port.state}></span>
                          </button>
                        {/each}

                        {#if hiddenCount > 0}
                          <button type="button" class="expand-btn" onclick={() => toggleExpand(sub.id)}>
                            {#if expanded}
                              <ChevronUp size={13}/>Show fewer instances
                            {:else}
                              <ChevronDown size={13}/>{hiddenCount} more instance{hiddenCount === 1 ? '' : 's'}
                            {/if}
                          </button>
                        {/if}

                        {#if !vmPorts.length && tierClusters.length}
                          {#each tierClusters as cl (cl.id)}
                            <a class="topo-node child-node cluster-node" href={resourceHref('clusters', cl.id, cl)}>
                              <span class="node-icon slate"><Boxes size={14}/></span>
                              <span class="node-text">
                                <span class="node-title">{cl.name}</span>
                                <span class="node-sub mono">{cl.runtime} · K3s</span>
                              </span>
                              <span class={['state-dot', `dot-${stateTone(cl.state)}`]} title={cl.state}></span>
                            </a>
                          {/each}
                        {:else if !vmPorts.length && !tierSGs.length}
                          <div class="tree-empty text-xs muted">No workloads attached</div>
                        {/if}
                      {/if}
                    </div>
                  </div>
                {/each}
              </div>
            {:else}
              <div class="empty-map">
                <h3>Add your first subnet</h3>
                <p>Choose a range within <span class="mono">{vpc.cidr}</span> to connect instances and load balancers to this VPC.</p>
                {#if onCreate}
                  <button
                    class="btn primary"
                    type="button"
                    disabled={!!mutationBlocked}
                    title={mutationBlocked}
                    onclick={() => onCreate('networks', { zone_id: vpc.zone_id, vpc_id: vpc.id })}
                  ><Plus size={16}/>Add subnet</button>
                {/if}
              </div>
            {/if}
          </div>
        </div>
      </div>
    {:else}
      <!-- List View -->
      <div class="list-pane">
        <section class="list-section">
          <div class="list-head">
            <h4>Subnets <span class="count-pill mono">{subnets.length}</span></h4>
            {#if onCreate}
              <button class="btn small" type="button" disabled={!!mutationBlocked} onclick={() => onCreate('networks', { zone_id: vpc.zone_id, vpc_id: vpc.id })}><Plus size={12}/>Add subnet</button>
            {/if}
          </div>
          {#if subnets.length}
            <table class="sub-table">
              <thead><tr><th>Name</th><th>CIDR</th><th>Ports</th><th>State</th></tr></thead>
              <tbody>
                {#each subnets as sub (sub.id)}
                  <tr class={['selectable-row', { selected: isSelected({ type: 'subnet', id: sub.id }) }]} tabindex="0" aria-selected={isSelected({ type: 'subnet', id: sub.id })} onclick={() => selection = { type: 'subnet', id: sub.id }} onkeydown={(e) => onRowKeydown(e, () => selection = { type: 'subnet', id: sub.id })}>
                    <td class="font-medium">{sub.name}</td>
                    <td class="mono">{sub.ipv4_cidr || sub.ipv6_prefix || '—'}</td>
                    <td class="mono">{(portsBySubnet[sub.id] ?? []).length}</td>
                    <td><Badge value={sub.state}/></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}<p class="text-xs muted">No subnets attached to this VPC.</p>{/if}
        </section>

        <section class="list-section">
          <div class="list-head">
            <h4>Security groups <span class="count-pill mono">{vpcSGs.length}</span></h4>
          </div>
          {#if vpcSGs.length}
            <table class="sub-table">
              <thead><tr><th>Name</th><th>Ingress</th><th>Egress</th><th>Ports in VPC</th><th>State</th></tr></thead>
              <tbody>
                {#each vpcSGs as sg (sg.id)}
                  {const counts = $derived(ruleCounts(sg))}
                  <tr class={['selectable-row', { selected: isSelected({ type: 'sg', id: sg.id }) }]} tabindex="0" aria-selected={isSelected({ type: 'sg', id: sg.id })} onclick={() => selection = { type: 'sg', id: sg.id }} onkeydown={(e) => onRowKeydown(e, () => selection = { type: 'sg', id: sg.id })}>
                    <td class="font-medium">{sg.name}</td>
                    <td class="mono">{counts.ingress}</td>
                    <td class="mono">{counts.egress}</td>
                    <td class="mono">{selectedSGPorts(sg).length}</td>
                    <td><Badge value={sg.state}/></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}<p class="text-xs muted">No security groups attached to ports in this VPC.</p>{/if}
        </section>

        <section class="list-section">
          <div class="list-head">
            <h4>Instances <span class="count-pill mono">{allVMNodes.length}</span></h4>
          </div>
          {#if allVMNodes.length}
            <table class="sub-table">
              <thead><tr><th>Instance</th><th>Subnet</th><th>IP address</th><th>State</th></tr></thead>
              <tbody>
                {#each allVMNodes as entry (entry.port.id)}
                  <tr class={['selectable-row', { selected: isSelected({ type: 'vm', id: entry.port.owner_id, portID: entry.port.id, subnetID: entry.subnet.id }) }]} tabindex="0" aria-selected={isSelected({ type: 'vm', id: entry.port.owner_id, portID: entry.port.id, subnetID: entry.subnet.id })} onclick={() => selection = { type: 'vm', id: entry.port.owner_id, portID: entry.port.id, subnetID: entry.subnet.id }} onkeydown={(e) => onRowKeydown(e, () => selection = { type: 'vm', id: entry.port.owner_id, portID: entry.port.id, subnetID: entry.subnet.id })}>
                    <td class="font-medium">{entry.vm?.name ?? entry.port.owner_id.slice(0, 8)}</td>
                    <td>{entry.subnet.name}</td>
                    <td class="mono">{entry.port.ip_addresses?.[0] ?? '—'}</td>
                    <td><Badge value={entry.vm?.state ?? entry.port.state}/></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}<p class="text-xs muted">No VM instances attached to this VPC.</p>{/if}
        </section>

        <section class="list-section">
          <div class="list-head">
            <h4>Load balancers <span class="count-pill mono">{loadBalancers.length}</span></h4>
            {#if onCreate}
              <button class="btn small" type="button" disabled={!!mutationBlocked} onclick={() => onCreate('load-balancers', { vpc_id: vpc.id })}><Plus size={12}/>Add LB</button>
            {/if}
          </div>
          {#if loadBalancers.length}
            <table class="sub-table">
              <thead><tr><th>Name</th><th>VIP</th><th>Backends</th><th>State</th></tr></thead>
              <tbody>
                {#each loadBalancers as lb (lb.id)}
                  <tr class={['selectable-row', { selected: isSelected({ type: 'lb', id: lb.id }) }]} tabindex="0" aria-selected={isSelected({ type: 'lb', id: lb.id })} onclick={() => selection = { type: 'lb', id: lb.id }} onkeydown={(e) => onRowKeydown(e, () => selection = { type: 'lb', id: lb.id })}>
                    <td class="font-medium">{lb.name}</td>
                    <td class="mono">{lb.protocol.toUpperCase()} {lb.vip}:{lb.vip_port}</td>
                    <td class="mono">{lb.backends.length}</td>
                    <td><Badge value={lb.state}/></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}<p class="text-xs muted">No load balancers attached to this VPC router.</p>{/if}
        </section>
      </div>
    {/if}

    <!-- Right-side Inspector Panel -->
    <aside class="inspector" aria-label="Topology inspector">
      {#if selection.type !== 'vpc'}
        <button type="button" class="link return-router" onclick={() => selection = { type: 'vpc' }}><ArrowLeft size={14}/>VPC router</button>
      {/if}
      {#if selection.type === 'sg' && selectedSG}
        {const ingressRules = $derived((selectedSG.rules ?? []).filter(r => r.direction === 'ingress').sort((a, b) => a.priority - b.priority))}
        {const egressRules = $derived((selectedSG.rules ?? []).filter(r => r.direction === 'egress').sort((a, b) => a.priority - b.priority))}
        {const portsInVPC = $derived(selectedSGPorts(selectedSG))}
        <div class="inspector-head">
          <div class="row justify-between gap-2">
            <span class="inspector-eyebrow">Security group</span>
            <Badge value={selectedSG.state}/>
          </div>
          <h3><a class="link" href={resourceHref('security-groups', selectedSG.id, selectedSG)}>{selectedSG.name}</a></h3>
          {#if selectedSG.description}<p class="text-xs muted">{selectedSG.description}</p>{/if}
        </div>

        <div class="inspector-section">
          <div class="section-title">Ingress <span class="count-pill mono">{ingressRules.length}</span></div>
          {#if ingressRules.length}
            <div class="rule-stack">
              {#each ingressRules as r (r.id)}
                <div class="rule-card">
                  <div class="row gap-2">
                    <span class={['rule-action', r.action === 'allow' ? 'allow' : 'deny']}>{r.action === 'allow' ? 'Allow' : 'Deny'}</span>
                    <span class="rule-proto mono">{formatRulePort(r)}</span>
                  </div>
                  <div class="text-xs muted">From <span class="mono">{r.remote_cidr}</span> · Priority {r.priority}</div>
                </div>
              {/each}
            </div>
          {:else}<p class="text-xs muted">No ingress rules defined.</p>{/if}
        </div>

        <div class="inspector-section">
          <div class="section-title">Egress <span class="count-pill mono">{egressRules.length}</span></div>
          {#if egressRules.length}
            <div class="rule-stack">
              {#each egressRules as r (r.id)}
                <div class="rule-card">
                  <div class="row gap-2">
                    <span class={['rule-action', r.action === 'allow' ? 'allow' : 'deny']}>{r.action === 'allow' ? 'Allow' : 'Deny'}</span>
                    <span class="rule-proto mono">{formatRulePort(r)}</span>
                  </div>
                  <div class="text-xs muted">To <span class="mono">{r.remote_cidr}</span> · Priority {r.priority}</div>
                </div>
              {/each}
            </div>
          {:else}<p class="text-xs muted">No egress rules defined.</p>{/if}
        </div>

        <div class="inspector-section">
          <div class="section-title">Ports in this VPC <span class="count-pill mono">{portsInVPC.length}</span></div>
          {#if portsInVPC.length}
            <div class="port-stack">
              {#each portsInVPC as p (p.id)}
                {const vm = $derived(p.owner_type === 'vm' ? vmByID.get(p.owner_id) : undefined)}
                <button
                  type="button"
                  class="inspector-port-row"
                  onclick={() => {
                    if (p.owner_type === 'vm') {
                      selection = { type: 'vm', id: p.owner_id, portID: p.id, subnetID: p.network_id };
                    }
                  }}
                >
                  <span class="node-icon slate small"><Server size={13}/></span>
                  <span class="node-text">
                    <span class="node-title">{vm?.name ?? p.mac_address}</span>
                    <span class="node-sub mono">{p.ip_addresses?.[0]?.split('/')[0] ?? p.mac_address}</span>
                  </span>
                  <ChevronRight size={14} class="muted"/>
                </button>
              {/each}
            </div>
          {:else}<p class="text-xs muted">No ports in this VPC attached.</p>{/if}
        </div>

      {:else if selection.type === 'lb' && selectedLB}
        <div class="inspector-head">
          <div class="row justify-between gap-2">
            <span class="inspector-eyebrow">Load balancer</span>
            <Badge value={selectedLB.state}/>
          </div>
          <h3><a class="link" href={resourceHref('load-balancers', selectedLB.id, selectedLB)}>{selectedLB.name}</a></h3>
          <p class="mono text-xs muted">{selectedLB.protocol.toUpperCase()} {selectedLB.vip}:{selectedLB.vip_port}</p>
        </div>

        <div class="inspector-section">
          <div class="section-title">Backends <span class="count-pill mono">{selectedLB.backends.length}</span></div>
          {#if selectedLB.backends.length}
            <div class="port-stack">
              {#each selectedLB.backends as b, idx (`${b.ip}:${b.port}:${idx}`)}
                {const hit = $derived(vmPortByIP.get(b.ip))}
                <button
                  type="button"
                  class="inspector-port-row"
                  disabled={!hit}
                  onclick={() => {
                    if (hit) selection = { type: 'vm', id: hit.port.owner_id, portID: hit.port.id, subnetID: hit.subnetID };
                  }}
                >
                  <span class="node-icon slate small"><Server size={13}/></span>
                  <span class="node-text">
                    <span class="node-title">{hit?.vm?.name ?? b.ip}</span>
                    <span class="node-sub mono">{b.ip}:{b.port}</span>
                  </span>
                  {#if hit}<ChevronRight size={14} class="muted"/>{/if}
                </button>
              {/each}
            </div>
          {:else}<p class="text-xs muted">No backends configured.</p>{/if}
        </div>
        <div class="inspector-section">
          <a class="btn small w-full justify-center" href={resourceHref('load-balancers', selectedLB.id, selectedLB)}>Inspect load balancer <ArrowRight size={13}/></a>
        </div>

      {:else if selection.type === 'subnet' && selectedSubnet}
        {const subPorts = $derived(portsBySubnet[selectedSubnet.id] ?? [])}
        {const subSGs = $derived(sgsBySubnetID.get(selectedSubnet.id) ?? [])}
        {const subClusters = $derived(clustersByNetwork.get(selectedSubnet.id) ?? [])}
        <div class="inspector-head">
          <div class="row justify-between gap-2">
            <span class="inspector-eyebrow">Subnet</span>
            <Badge value={selectedSubnet.state}/>
          </div>
          <h3><a class="link" href={resourceHref('networks', selectedSubnet.id, selectedSubnet)}>{selectedSubnet.name}</a></h3>
        </div>
        <div class="inspector-section kv-list">
          <div class="kv-row"><span class="muted">IPv4 CIDR</span><span class="mono">{selectedSubnet.ipv4_cidr || '—'}</span></div>
          <div class="kv-row"><span class="muted">IPv4 gateway</span><span class="mono">{selectedSubnet.ipv4_gateway || '—'}</span></div>
          {#if selectedSubnet.ipv6_prefix}
            <div class="kv-row"><span class="muted">IPv6 prefix</span><span class="mono">{selectedSubnet.ipv6_prefix}</span></div>
          {/if}
          <div class="kv-row"><span class="muted">Ports</span><span class="mono">{subPorts.length}</span></div>
          <div class="kv-row"><span class="muted">Security groups</span><span class="mono">{subSGs.length}</span></div>
          {#if subClusters.length}
            <div class="kv-row"><span class="muted">K3s clusters</span><span class="mono">{subClusters.length}</span></div>
          {/if}
        </div>
        <div class="inspector-section stack-tight">
          <a class="btn small primary justify-center" href={scopedHref('/vms/new', { ...catalog.scope, projectID: vpc.project_id, zoneID: vpc.zone_id, networkID: selectedSubnet.id })}><Plus size={13}/>Launch instance</a>
          <div class="row gap-2">
            <a class="btn small flex-1 justify-center" href={scopedHref('/networks/' + encodeURIComponent(selectedSubnet.id), { ...catalog.scope, projectID: vpc.project_id, zoneID: vpc.zone_id }, 'Ports')}>Ports</a>
            <a class="btn small flex-1 justify-center" href={resourceHref('networks', selectedSubnet.id, selectedSubnet)}>Inspect</a>
          </div>
        </div>

      {:else if selection.type === 'vm' && selectedPort}
        {const attachedSGs = $derived(sgByPortID.get(selectedPort.id) ?? [])}
        {const fip = $derived(selectedPort.floating_ip || fipByPortID.get(selectedPort.id)?.address)}
        {const host = $derived(selectedVM?.host_id ? hostByID.get(selectedVM.host_id) : undefined)}
        {const vmState = $derived(selectedVM?.state ?? selectedPort.state)}
        <div class="inspector-head">
          <div class="row justify-between gap-2">
            <span class="inspector-eyebrow">Instance</span>
            <Badge value={vmState}/>
          </div>
          <h3><a class="link" href={resourceHref('vms', selectedPort.owner_id, selectedVM)}>{selectedVM?.name ?? selectedPort.owner_id.slice(0, 8)}</a></h3>
          {#if selectedVM?.runtime}
            <span class="runtime-chip">{selectedVM.runtime === 'firecracker' ? 'Firecracker microVM' : 'KVM / libvirt'}</span>
          {/if}
        </div>
        <div class="inspector-section kv-list">
          <div class="kv-row"><span class="muted">IP address</span><span class="mono">{selectedPort.ip_addresses?.join(', ') || '—'}</span></div>
          {#if fip}<div class="kv-row"><span class="muted">Floating IP</span><span class="mono">{fip}</span></div>{/if}
          <div class="kv-row"><span class="muted">MAC</span><span class="mono">{selectedPort.mac_address}</span></div>
          {#if host}<div class="kv-row"><span class="muted">Host</span><span>{host.name}</span></div>{/if}
        </div>
        <div class="inspector-section">
          <div class="section-title">Security groups <span class="count-pill mono">{attachedSGs.length}</span></div>
          {#if attachedSGs.length}
            <div class="chip-list">
              {#each attachedSGs as sg (sg.id)}
                <button type="button" class="sg-chip" onclick={() => selection = { type: 'sg', id: sg.id, subnetID: selectedPort.network_id }}>
                  <Shield size={12}/>{sg.name}
                </button>
              {/each}
            </div>
          {:else}<p class="text-xs muted">No security groups attached to this port.</p>{/if}
        </div>
        <div class="inspector-section row gap-2">
          <a class="btn small primary flex-1 justify-center" href={resourceHref('vms', selectedPort.owner_id, selectedVM)}>Inspect instance</a>
          {#if selectedVM?.state === 'running'}
            <a class="btn small justify-center" href={scopedHref(`/vms/${encodeURIComponent(selectedPort.owner_id)}`, { ...catalog.scope, projectID: vpc.project_id, zoneID: vpc.zone_id, networkID: selectedPort.network_id }, 'Console')}>Console</a>
          {/if}
        </div>

      {:else}
        <VpcRouterPanel {detail} {provider} {onRename} {onAddRoute} {onCreate} blocked={mutationBlocked}
          showAddSubnet={viewMode === 'map' && subnets.length > 0}/>

        {#if routes.length}
          <div class="inspector-section">
            <div class="row justify-between mb-1.5">
              <span class="section-title">Routes <span class="count-pill mono">{routes.length}</span></span>
              <button class="link text-xs" type="button" onclick={() => onSelectTab('Routes')}>Manage</button>
            </div>
            <div class="route-stack">
              {#each routes.slice(0, 4) as r (r.id)}
                <div class="mono text-xs muted">{r.destination_cidr} → {r.next_hop}</div>
              {/each}
            </div>
          </div>
        {/if}

        {#if peerings.length}
          <div class="inspector-section">
            <div class="row justify-between mb-1.5">
              <span class="section-title">Peerings <span class="count-pill mono">{peerings.length}</span></span>
              <button class="link text-xs" type="button" onclick={() => onSelectTab('Peerings')}>Manage</button>
            </div>
            <div class="route-stack">
              {#each peerings.slice(0, 4) as p (p.id)}
                {const peerID = $derived(peerVPCID(p))}
                {const peerVpc = $derived(vpcByID.get(peerID))}
                <div class="text-xs row justify-between">
                  <a class="link" href={resourceHref('vpc-peerings', p.id, p)}>{p.name}</a>
                  <span class="muted">{peerVpc?.name ?? peerID.slice(0, 8)}</span>
                </div>
              {/each}
            </div>
          </div>
        {/if}
      {/if}
    </aside>
  </div>
</div>

<style>
  .topo-shell { border:1px solid var(--line); border-radius:6px; background:var(--panel); overflow:hidden; }
  .topo-shell.flush { border:0; border-radius:0; }
  .topo-shell.enlarged { position:fixed; inset:12px; z-index:55; border-radius:6px; box-shadow:0 0 0 100vmax #0305099c; }
  :global(body:has(.topo-shell.enlarged)) { overflow:hidden; }
  .topo-toolbar {
    display:flex; align-items:center; justify-content:space-between; gap:8px; min-width:0;
    padding:0 16px; border-bottom:1px solid var(--line); background:var(--panel);
  }
  .view-toggle { display:inline-flex; border:1px solid var(--border-strong); border-radius:4px; overflow:hidden; }
  .toggle-btn {
    display:inline-flex; align-items:center; gap:6px; padding:0 11px;
    height:27px; font-size:12px; font-weight:500; color:var(--soft);
  }
  .toggle-btn + .toggle-btn { border-left:1px solid var(--line); }
  .toggle-btn:hover { color:var(--fg); }
  .toggle-btn.active { background:var(--active); color:var(--accent); }
  .legend { display: flex; align-items: center; gap: 14px; font-size: 12px; color: var(--muted); }
  .legend-item { display: inline-flex; align-items: center; gap: 6px; }
  .line-solid { width: 18px; height: 0; border-top: 1.5px solid var(--border-strong); }
  .line-dashed { width: 18px; height: 0; border-top: 1.5px dashed var(--primary); }

  .zoom-controls { display:inline-flex; align-items:center; gap:2px; }
  .zoom-controls .icon { color:var(--soft); }
  .divider { height:20px; border-left:1px solid var(--line); margin:0 5px; }
  .zoom-readout { font-size:12px; min-width:39px; color:var(--soft); }
  .topo-workspace {
    display:grid;
    grid-template-columns:minmax(0,1fr) clamp(300px,25%,342px);
    grid-template-rows:48px minmax(0,1fr);
    height:clamp(540px,calc(100dvh - 250px),900px);
  }
  .enlarged .topo-workspace { height:100%; }
  .map-viewport {
    display:flex; overflow:auto; padding:16px; position:relative;
    background-color:color-mix(in srgb,var(--primary) 1.4%,var(--panel));
    background-image:radial-gradient(color-mix(in srgb,var(--primary) 17%,var(--line)) .8px,transparent .95px);
    background-size:17px 17px;
  }
  .map-scaler { flex:none; margin:auto; overflow:clip; }
  .map-stage {
    width:max-content; position:relative; display:grid; justify-items:center;
    gap:46px; padding:5px; transform-origin:top left;
  }
  .edge-layer {
    position: absolute;
    inset: 0;
    pointer-events: none;
    overflow: visible;
  }
  .edge-member {
    fill: none;
    stroke: var(--border-strong);
    stroke-width: 1.5;
  }
  .edge-backend {
    fill: none;
    stroke: var(--primary);
    stroke-width: 1.5;
    stroke-dasharray: 5 4;
  }

  .top-row {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: flex-end;
    justify-content: center;
    flex-wrap: nowrap;
    gap: 28px;
  }

  .subnet-row {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: flex-start;
    gap: 32px;
  }

  .subnet-col {
    display: grid;
    gap: 10px;
    width: 214px;
    flex: none;
  }

  .tree-children {
    position: relative;
    display: grid;
    gap: 8px;
    padding-left: 16px;
    margin-left: 12px;
    border-left: 1.5px solid var(--border-strong);
  }

  .topo-node {
    display: flex;
    align-items: center;
    gap: 10px;
    text-align: left;
    padding: 9px 11px;
    border-radius: 6px;
    border: 1px solid var(--line);
    background: var(--panel);
    color: var(--fg);
    box-shadow: 0 1px 2px rgba(0, 0, 0, .04);
    transition: border-color .14s ease, box-shadow .14s ease, background .14s ease;
    cursor: pointer;
    min-width: 0;
    text-decoration: none;
  }
  .topo-node:hover {
    border-color: var(--border-strong);
    box-shadow: 0 2px 8px rgba(0, 0, 0, .06);
  }
  .topo-node.selected {
    border-color: var(--primary);
    background: color-mix(in srgb, var(--active) 65%, var(--panel));
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--primary) 22%, transparent);
  }
  .lb-node { width:212px; border-top:3px solid #6366f1; }
  .router-column { display:grid; width:264px; }
  .router-column .topo-node { padding:13px 15px; min-height:68px; gap:12px; }
  .router-column .node-icon { height:36px; width:36px; border-radius:6px; }
  .router-column .node-icon.uplink { background:var(--active); color:var(--drawing); }
  .router-column .node-title { font-size:14px; }
  .router-column .node-sub { color:var(--soft); font-size:12px; }
  .router-column .node-type-tag { margin:0; color:var(--accent); background:var(--panel); border-color:var(--facet); font-size:11px; }
  .provider-node { border-color:var(--border-strong); }
  div.provider-node { cursor:default; }
  .uplink-wire { height:68px; display:grid; place-items:center; position:relative; color:var(--soft); }
  .uplink-wire::before,.empty-map::before { content:''; position:absolute; left:50%; top:0; height:100%; border-left:1.5px solid color-mix(in srgb,var(--soft) 40%,var(--facet)); }
  .uplink-wire::after,.empty-map::after { content:''; position:absolute; left:calc(50% - 3px); top:-3px; width:7px; height:7px; border:1px solid var(--muted); border-radius:50%; background:var(--panel); }
  .uplink-wire>span { position:relative; padding:3px 9px; border:1px solid var(--line); background:var(--panel); border-radius:4px; font-size:11px; }
  .uplink-wire .mono { margin-left:5px; color:var(--fg); font-size:11.5px; }
  .subnet-node { width: 100%; border-top: 3px solid var(--primary); padding-top: 8px; }
  .node-type-tag {
    justify-self: start;
    margin-top: 3px;
    font-size: 10px;
    font-weight: 550;
    padding: 0 6px;
    line-height: 16px;
    border-radius: 4px;
    background: var(--raised);
    border: 1px solid var(--line);
    color: var(--muted);
  }
  .child-node {
    position: relative;
    width: 100%;
    padding: 8px 10px;
  }
  .child-node::before {
    content: '';
    position: absolute;
    left: -17px;
    top: 50%;
    width: 16px;
    height: 1.5px;
    background: var(--border-strong);
  }

  .node-icon {
    width: 30px;
    height: 30px;
    border-radius: 8px;
    display: grid;
    place-items: center;
    flex: none;
  }
  .node-icon.small { width: 26px; height: 26px; border-radius: 7px; }
  .node-icon.blue { background: var(--primary); color: #fff; }
  .node-icon.indigo { background: color-mix(in srgb, #6366f1 14%, var(--panel)); color: #6366f1; }
  .node-icon.sky { background: color-mix(in srgb, var(--primary) 13%, var(--panel)); color: var(--primary); }
  .node-icon.amber { background: color-mix(in srgb, #f59e0b 16%, var(--panel)); color: #d97706; }
  .node-icon.slate { background: var(--raised); color: var(--soft); border: 1px solid var(--line); }

  .node-text { display: grid; min-width: 0; flex: 1; gap: 1px; }
  .node-title { font-size: 12.5px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .node-sub { font-size: 11px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .state-dot { width: 7px; height: 7px; border-radius: 999px; flex: none; background: var(--warning); }
  .state-dot.dot-ready { background: var(--success); }
  .state-dot.dot-error { background: var(--danger); }

  .expand-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    width: 100%;
    padding: 6px 8px;
    border-radius: 8px;
    border: 1px dashed var(--border-strong);
    background: color-mix(in srgb, var(--panel) 78%, transparent);
    color: var(--accent);
    font-size: 11.5px;
    font-weight: 500;
  }
  .expand-btn:hover { background: var(--panel); border-color: var(--accent); }

  .tree-empty {
    padding: 8px 10px;
    border-radius: 8px;
    background: color-mix(in srgb, var(--panel) 65%, transparent);
    border: 1px dashed var(--line);
  }

  .empty-map {
    width:min(382px,calc(100vw - 90px)); position:relative; padding:20px;
    border:1px dashed color-mix(in srgb,var(--accent) 50%,var(--panel)); border-radius:6px;
    background:var(--panel); text-align:center; display:grid; gap:5px; justify-items:center;
  }
  .empty-map::before { top:-47px; height:46px; border-color:var(--accent); border-left-style:dashed; }
  .empty-map::after { top:-51px; border-color:var(--accent); }
  .empty-map h3 { font-weight:600; font-size:15px; }
  .empty-map p { color:var(--soft); font-size:12.5px; line-height:1.65; }
  .empty-map .mono { font-size:12px; }
  .empty-map button { margin-top:9px; }

  .list-pane {
    padding: 16px;
    display: grid;
    gap: 18px;
    align-content: start;
    overflow: auto;
  }
  .list-section { display: grid; gap: 8px; }
  .list-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .list-head h4 { margin: 0; font-size: 13px; font-weight: 600; display: inline-flex; align-items: center; gap: 6px; }
  .selectable-row { cursor: pointer; }
  .selectable-row:hover { background: var(--hover); }
  .selectable-row:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .selectable-row.selected { background: color-mix(in srgb, var(--active) 70%, transparent); }

  .return-router { padding:12px 16px; border-bottom:1px solid var(--line); }
  .inspector {
    grid-column:2; grid-row:1 / 3; grid-template-columns:minmax(0,1fr);
    border-left: 1px solid var(--line);
    background: var(--panel);
    display: grid;
    align-content: start;
    overflow-y: auto;
  }
  .inspector-head {
    padding: 16px;
    border-bottom: 1px solid var(--line);
    display: grid;
    gap: 6px;
  }
  .inspector-head h3 { margin: 0; font-size: 16px; font-weight: 650; overflow-wrap: anywhere; }
  .inspector-eyebrow { font-size: 11.5px; color: var(--muted); font-weight: 500; }
  .runtime-chip {
    justify-self: start;
    font-size: 11px;
    font-weight: 550;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--raised);
    border: 1px solid var(--line);
    color: var(--soft);
  }
  .inspector-section {
    padding: 14px 16px;
    border-bottom: 1px solid var(--line);
    display: grid;
    gap: 9px;
  }
  .inspector-section:last-child { border-bottom: 0; }
  .section-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    font-weight: 600;
  }
  .count-pill {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 6px;
    background: var(--raised);
    border: 1px solid var(--line);
    color: var(--muted);
  }
  .rule-stack, .port-stack, .route-stack { display: grid; gap: 7px; }
  .rule-card {
    padding: 9px 10px;
    border-radius: 8px;
    border: 1px solid var(--line);
    background: color-mix(in srgb, var(--raised) 55%, var(--panel));
    display: grid;
    gap: 4px;
  }
  .rule-action {
    font-size: 11px;
    font-weight: 600;
    padding: 1px 7px;
    border-radius: 5px;
  }
  .rule-action.allow {
    color: var(--success);
    background: color-mix(in srgb, var(--success) 13%, transparent);
  }
  .rule-action.deny {
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 13%, transparent);
  }
  .rule-proto { font-size: 12px; font-weight: 600; }

  .inspector-port-row {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 7px 9px;
    border-radius: 8px;
    border: 1px solid var(--line);
    background: var(--panel);
    color: var(--fg);
    text-align: left;
    cursor: pointer;
    width: 100%;
  }
  .inspector-port-row:hover:not(:disabled) { border-color: var(--border-strong); background: var(--hover); }
  .inspector-port-row:disabled { cursor: default; opacity: .85; }

  .kv-list { gap: 7px; }
  .kv-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 12.5px; }
  .stack-tight { display: grid; gap: 7px; }
  .chip-list { display: flex; flex-wrap: wrap; gap: 6px; }
  .sg-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    font-weight: 500;
    padding: 3px 8px;
    border-radius: 6px;
    border: 1px solid color-mix(in srgb, #f59e0b 35%, transparent);
    background: color-mix(in srgb, #f59e0b 10%, var(--panel));
    color: var(--fg);
    cursor: pointer;
  }
  .sg-chip:hover { border-color: #d97706; }

  @container detail-panel (width < 1020px) {
    .legend {display:none}
  }
  @container detail-panel (width < 850px) {
    .topo-workspace { height:auto; grid-template-columns:minmax(0,1fr); grid-template-rows:48px minmax(420px,60dvh) auto; }
    .inspector { grid-column:1; grid-row:3; border-left:0; border-top:1px solid var(--line); overflow:visible; }
    .enlarged { overflow:auto; }
    .enlarged .topo-workspace { height:auto; }
    .map-viewport { padding:10px; }
  }
  @container detail-panel (width < 440px) {
    .topo-toolbar {padding:0 7px;gap:4px}
    .toggle-btn {padding:0 7px;gap:4px}
    .zoom-controls .icon {width:25px}
    .zoom-controls .divider {display:none}
    .zoom-readout {min-width:34px;font-size:11px}
    .router-column {width:min(264px,calc(100vw - 80px))}
    .empty-map {padding:14px}
  }
</style>
