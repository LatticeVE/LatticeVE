<script lang="ts">
  import {
    ArrowLeft, ArrowRight, Boxes, Check, ChevronRight, CircleCheck, Cpu, Disc3,
    Flame, KeyRound, LoaderCircle, Network, Server, Shield, TriangleAlert
  } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { bytes, type Scope } from './model';
  import { scopedHref } from './scopeLinks';
  import type { components } from './schema';
  import Copy from './Copy.svelte';
  import SSHKeyQuickCreate from './SSHKeyQuickCreate.svelte';

  type Template = components['schemas']['Template'];
  type VMOffer = components['schemas']['VMOffering'];
  type Net = components['schemas']['Network'];
  type SSHKey = components['schemas']['SSHKey'];
  type VPC = components['schemas']['VPC'];
  type StoragePool = components['schemas']['StoragePool'];

  let { catalog, client, scope, back, notify }: {
    catalog: Catalog;
    client: Client;
    scope: Scope;
    back: () => void;
    notify: (msg: string) => void;
  } = $props();

  const networks = $derived((catalog.data.networks as Net[]).filter(n => n.state === 'ready'));
  const templates = $derived((catalog.data.templates as Template[]).filter(t => t.state === 'ready'));
  function compareVersions(a: string, b: string): number {
    const parse = (v: string) => v.replace(/^v/, '').split('+')[0].split('.').map(Number);
    const pa = parse(a), pb = parse(b);
    for (let i = 0; i < 3; i++) {
      if ((pa[i] || 0) !== (pb[i] || 0)) return (pb[i] || 0) - (pa[i] || 0);
    }
    return b.localeCompare(a);
  }
  const offerings = $derived((catalog.data['vm-offerings'] as VMOffer[]).filter(o => o.state === 'enabled'));
  const sshKeys = $derived(catalog.data['ssh-keys'] as SSHKey[]);
  const vpcMap = $derived(new Map((catalog.data.vpcs as VPC[]).map(v => [v.id, v.name])));
  const storagePools = $derived((catalog.data['storage-pools'] as StoragePool[]).filter(p => p.state === 'enabled' && (!scope.zoneID || p.zone_id === scope.zoneID)));

  let name = $state('');
  let k3sVersion = $state('v1.32.2+k3s1');
  let runtime = $state<'firecracker' | 'libvirt'>('firecracker');
  let cni = $state<'cilium' | 'flannel'>('cilium');
  let networkID = $state('');
  let storagePoolID = $state('');
  let templateID = $state('');
  let cpCount = $state<1 | 3 | 5>(1);
  let cpOfferingID = $state('');
  let workerCount = $state(1);
  let workerOfferingID = $state('');
  let autoscaleEnabled = $state(false);
  let minWorkers = $state(1);
  let maxWorkers = $state(5);
  let scaleUpCPU = $state(80);
  let scaleDownCPU = $state(25);
  let cooldownSeconds = $state(300);
  let autoUpgradeEnabled = $state(false);
  let upgradeChannel = $state<'stable' | 'latest' | 'patch'>('stable');
  let selectedKeys = $state<string[]>([]);
  let extraKeys = $state('');
  let busy = $state(false);
  let error = $state('');
  let receipt = $state<{ clusterID: string; clusterName: string; joinToken: string }>();
  let officialInitialized = $state(false);

  const compatibleTemplates = $derived(templates.filter(t =>
    runtime === 'firecracker' ? t.format === 'firecracker_ext4' : t.format !== 'firecracker_ext4'
  ));
  const officialTemplates = $derived(compatibleTemplates.filter(t => t.official_k3s && t.k3s_version));
  const officialVersions = $derived(
    [...new Set(officialTemplates.map(t => t.k3s_version).filter((v): v is string => !!v))].sort(compareVersions)
  );
  const versionSuggestions = $derived(
    officialVersions.length ? officialVersions : ['v1.32.2+k3s1', 'v1.31.6+k3s1']
  );
  const officialTemplate = $derived(officialTemplates.find(t => t.k3s_version === k3sVersion));

  function incompatibleReason(o: VMOffer, t: Template | undefined): string | undefined {
    if (!t) return undefined;
    if (o.cpus < t.minimum_cpus) return `Needs ${t.minimum_cpus} vCPU`;
    if (o.memory_bytes < t.minimum_memory_bytes) return `Needs ${bytes(t.minimum_memory_bytes)} RAM`;
    const rawSize = t.raw_size_bytes ?? 0;
    if (o.root_disk_bytes < rawSize) return `Needs ${bytes(rawSize)} disk`;
    if (o.root_disk_bytes % 512 !== 0) return 'Disk not 512B-aligned';
    return undefined;
  }

  const selectedNetwork = $derived(networks.find(n => n.id === networkID));
  const selectedTemplate = $derived(templates.find(t => t.id === templateID));
  const selectedCPOffering = $derived(offerings.find(o => o.id === cpOfferingID));
  const selectedWorkerOffering = $derived(offerings.find(o => o.id === workerOfferingID));

  $effect(() => {
    if (!networkID && networks.length) networkID = networks[0].id;
  });

  $effect(() => {
    if (!templateID && templates.length) {
      const preferred = officialTemplates[0] ?? templates.find(t => runtime === 'firecracker' ? t.format === 'firecracker_ext4' : t.format !== 'firecracker_ext4');
      templateID = preferred?.id ?? templates[0].id;
    }
  });

  $effect(() => {
    if (!officialTemplates.length) return;
    const match = officialTemplates.find(t => t.k3s_version === k3sVersion);
    if (match) {
      if (!templateID || selectedTemplate?.official_k3s) templateID = match.id;
      officialInitialized = true;
      return;
    }
    if (!officialInitialized) {
      const latest = officialVersions[0];
      if (latest) k3sVersion = latest;
      const latestTemplate = officialTemplates.find(t => t.k3s_version === latest);
      if (latestTemplate && (!templateID || selectedTemplate?.official_k3s)) templateID = latestTemplate.id;
      officialInitialized = true;
    }
  });

  $effect(() => {
    const t = selectedTemplate;
    const compat = offerings.find(o => !incompatibleReason(o, t));
    if (!selectedCPOffering || incompatibleReason(selectedCPOffering, t)) {
      cpOfferingID = compat?.id ?? '';
    }
    if (!selectedWorkerOffering || incompatibleReason(selectedWorkerOffering, t)) {
      workerOfferingID = compat?.id ?? '';
    }
  });

  const totals = $derived.by(() => {
    const cp = selectedCPOffering;
    const wk = workerCount > 0 ? selectedWorkerOffering : undefined;
    const nodes = cpCount + workerCount;
    const cpus = (cp ? cp.cpus * cpCount : 0) + (wk ? wk.cpus * workerCount : 0);
    const memory = (cp ? cp.memory_bytes * cpCount : 0) + (wk ? wk.memory_bytes * workerCount : 0);
    const disk = (cp ? cp.root_disk_bytes * cpCount : 0) + (wk ? wk.root_disk_bytes * workerCount : 0);
    return { nodes, cpus, memory, disk };
  });

  const quotaImpact = $derived.by(() => {
    if (catalog.quota.status !== 'ready' || !selectedCPOffering) return [];
    const deltaMap: Record<string, number> = {
      instances: totals.nodes,
      vcpus: totals.cpus,
      memory_bytes: totals.memory,
      storage_bytes: totals.disk,
      public_ipv4: 0
    };
    const labels: Record<string, string> = {
      instances: 'Instances', vcpus: 'vCPUs', memory_bytes: 'Memory', storage_bytes: 'Storage', public_ipv4: 'Public IPv4'
    };
    return catalog.quota.rows
      .filter(q => deltaMap[q.resource] > 0)
      .map(q => {
        const delta = deltaMap[q.resource];
        const next = q.used + delta;
        const over = q.limit !== undefined && next > q.limit;
        const pct = q.limit ? Math.min(100, Math.round((next / q.limit) * 100)) : 0;
        const fmt = (n: number) => q.resource.endsWith('_bytes') ? bytes(n) : String(n);
        return { resource: q.resource, label: labels[q.resource] ?? q.resource, used: q.used, delta, next, limit: q.limit, over, pct, fmt };
      });
  });

  const canSubmit = $derived(
    !!scope.projectID && !!name.trim() && !!k3sVersion.trim() &&
    !!selectedNetwork && !!selectedTemplate && !!selectedCPOffering &&
    (workerCount === 0 || !!selectedWorkerOffering) && !busy
  );

  function toggleKey(id: string) {
    selectedKeys = selectedKeys.includes(id) ? selectedKeys.filter(k => k !== id) : [...selectedKeys, id];
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!canSubmit || !selectedNetwork || !selectedTemplate || !selectedCPOffering) return;
    busy = true;
    error = '';
    const extraList = extraKeys.split('\n').map(s => s.trim()).filter(Boolean);
    try {
      const body = {
        name: name.trim(),
        network_id: selectedNetwork.id,
        ...(storagePoolID ? { storage_pool_id: storagePoolID } : {}),
        runtime,
        cni,
        k3s_version: k3sVersion.trim(),
        template_id: selectedTemplate.id,
        control_plane_offering_id: selectedCPOffering.id,
        control_plane_count: cpCount,
        worker_offering_id: selectedWorkerOffering?.id ?? selectedCPOffering.id,
        worker_count: workerCount,
        ...(autoscaleEnabled ? {
          autoscale_enabled: true,
          min_workers: minWorkers,
          max_workers: Math.max(minWorkers, maxWorkers),
          scale_up_cpu_percent: scaleUpCPU,
          scale_down_cpu_percent: scaleDownCPU,
          cooldown_seconds: cooldownSeconds
        } : {}),
        auto_upgrade_enabled: autoUpgradeEnabled,
        upgrade_channel: upgradeChannel,
        ...(runtime === 'libvirt' && selectedKeys.length ? { ssh_key_ids: selectedKeys } : {}),
        ...(runtime === 'libvirt' && extraList.length ? { ssh_authorized_keys: extraList } : {})
      };
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters', {
        params: { path: { projectID: scope.projectID } },
        body
      }));
      notify(`Kubernetes cluster ${res.cluster.name} created`);
      receipt = { clusterID: res.cluster.id, clusterName: res.cluster.name, joinToken: res.join_token };
      void catalog.refresh();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="wizard-page">
  <div class="wizard-header">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <a href={scopedHref('/', scope)}>Overview</a>
      <ChevronRight size={13}/><span>Compute</span>
      <ChevronRight size={13}/><a href={scopedHref('/clusters', scope)}>Kubernetes</a>
      <ChevronRight size={13}/><strong>Create cluster</strong>
    </nav>
    <button class="btn" type="button" onclick={back}><ArrowLeft size={14}/>Back to Kubernetes</button>
  </div>

  {#if receipt}
    <section class="panel p-7 max-w-2xl grid gap-5">
      <div class="row gap-3">
        <span class="receipt-icon"><CircleCheck size={22}/></span>
        <div>
          <h2>Kubernetes cluster created</h2>
          <p class="text-xs muted">Save the one-time join token below. It cannot be retrieved again.</p>
        </div>
      </div>
      <div class="panel p-4 bg-(--raised) grid gap-3">
        <div>
          <span class="text-xs muted">Join token (one-time)</span>
          <div class="row mt-1"><code class="mono text-xs flex-1 break-all">{receipt.joinToken}</code><Copy value={receipt.joinToken}/></div>
        </div>
        <div>
          <span class="text-xs muted">Cluster ID</span>
          <div class="row mt-1"><code class="mono text-xs flex-1 break-all">{receipt.clusterID}</code><Copy value={receipt.clusterID}/></div>
        </div>
      </div>
      <div class="row flex-wrap gap-2">
        <a class="btn primary" href={scopedHref(`/clusters/${encodeURIComponent(receipt.clusterID)}`, scope)}>Open cluster <ArrowRight size={14}/></a>
        <button class="btn" type="button" onclick={back}>Back to Kubernetes</button>
      </div>
    </section>
  {:else}
    <form class="wizard-layout" onsubmit={submit}>
      <div class="wizard-steps">
        <!-- 1. Identity, Runtime & CNI -->
        <section class="panel p-5 grid gap-4">
          <div class="row gap-2.5">
            <span class="step-num">1</span>
            <div><h2>Cluster identity, runtime &amp; CNI</h2><p class="text-xs muted">Choose microVM or KVM runtime and pod networking</p></div>
          </div>
          <div class="grid sm:grid-cols-2 gap-4">
            <label class="grid gap-1.5">
              <span class="label">Cluster name</span>
              <input class="input" bind:value={name} required maxlength="128" placeholder="prod-k3s"/>
            </label>
            <div class="grid gap-1.5">
              <span class="label">K3s version</span>
              <input class="input mono" bind:value={k3sVersion} required minlength="8" maxlength="64"/>
              <div class="row flex-wrap gap-1.5">
                {#each versionSuggestions as ver}
                  <button type="button" class={['btn small mono', { primary: k3sVersion === ver }]} onclick={() => k3sVersion = ver}>{ver}</button>
                {/each}
              </div>
              {#if officialVersions.length}
                <span class="text-xs muted">Published official images are available for the versions above.</span>
              {/if}
            </div>
          </div>

          <div class="grid sm:grid-cols-2 gap-4">
            <div class="grid gap-2">
              <span class="label">Node runtime</span>
              <div class="grid gap-2">
                <button type="button" class={['pick-card', { selected: runtime === 'firecracker' }]} onclick={() => runtime = 'firecracker'}>
                  <div class="row justify-between"><span class="row font-medium"><Flame size={15} class="muted"/>Firecracker microVMs</span>{#if runtime === 'firecracker'}<Check size={15} color="var(--accent)"/>{/if}</div>
                  <span class="text-xs muted">Jailed lightweight microVMs · Fast boot</span>
                </button>
                <button type="button" class={['pick-card', { selected: runtime === 'libvirt' }]} onclick={() => runtime = 'libvirt'}>
                  <div class="row justify-between"><span class="row font-medium"><Server size={15} class="muted"/>KVM / libvirt</span>{#if runtime === 'libvirt'}<Check size={15} color="var(--accent)"/>{/if}</div>
                  <span class="text-xs muted">Full KVM instances with noVNC console</span>
                </button>
              </div>
            </div>
            <div class="grid gap-2">
              <span class="label">CNI plugin</span>
              <div class="grid gap-2">
                <button type="button" class={['pick-card', { selected: cni === 'cilium' }]} onclick={() => cni = 'cilium'}>
                  <div class="row justify-between"><span class="row font-medium"><Shield size={15} class="muted"/>Cilium (Recommended)</span>{#if cni === 'cilium'}<Check size={15} color="var(--accent)"/>{/if}</div>
                  <span class="text-xs muted">eBPF dataplane &amp; kube-proxy replacement</span>
                </button>
                <button type="button" class={['pick-card', { selected: cni === 'flannel' }]} onclick={() => cni = 'flannel'}>
                  <div class="row justify-between"><span class="row font-medium"><Network size={15} class="muted"/>Flannel</span>{#if cni === 'flannel'}<Check size={15} color="var(--accent)"/>{/if}</div>
                  <span class="text-xs muted">Simple VXLAN overlay networking</span>
                </button>
              </div>
            </div>
          </div>
        </section>

        <!-- 2. Network & Node Image -->
        <section class="panel p-5 grid gap-4">
          <div class="row gap-2.5">
            <span class="step-num">2</span>
            <div><h2>Network &amp; node image</h2><p class="text-xs muted">Select the project network and base OS image</p></div>
          </div>
          <div class="grid gap-2">
            <span class="label">Project network</span>
            {#if !networks.length}
              <div class="panel p-4 bg-(--raised) row flex-wrap justify-between gap-2">
                <span class="text-sm muted">No ready networks in this project.</span>
                <a class="btn small" href={scopedHref('/networks', scope)}>View networks <ArrowRight size={13}/></a>
              </div>
            {:else}
              <div class="card-grid">
                {#each networks as n (n.id)}
                  {const selected = $derived(networkID === n.id)}
                  {const vpcName = $derived(n.vpc_id ? vpcMap.get(n.vpc_id) : undefined)}
                  <button type="button" class={['pick-card', { selected }]} onclick={() => networkID = n.id}>
                    <div class="row justify-between gap-2"><span class="row font-medium truncate"><Network size={14} class="muted"/>{n.name}</span>{#if selected}<Check size={15} color="var(--accent)"/>{/if}</div>
                    <span class="mono text-xs muted mt-1">{n.ipv4_cidr || 'Dual-stack'}</span>
                    <span class="text-xs muted">{vpcName ? `VPC: ${vpcName}` : 'Standalone'}</span>
                  </button>
                {/each}
              </div>
            {/if}
          </div>
          <div class="grid gap-2">
            <span class="label">Node template</span>
            {#if officialTemplate}
              <div class="panel p-3 bg-(--raised) row flex-wrap items-center gap-2 text-xs muted">
                <span class="pill">Official</span>
                <span>Using the published image for <span class="mono">{officialTemplate.k3s_version}</span> automatically.</span>
                {#if officialTemplate.kernel_version}<span>Kernel <span class="mono">{officialTemplate.kernel_version}</span></span>{/if}
              </div>
            {/if}
            {#if !templates.length}
              <div class="panel p-4 bg-(--raised) row flex-wrap justify-between gap-2">
                <span class="text-sm muted">No ready templates in this project.</span>
                <a class="btn small" href={scopedHref('/templates', scope)}>Manage templates <ArrowRight size={13}/></a>
              </div>
            {:else}
              <div class="card-grid">
                {#each templates as t (t.id)}
                  {const selected = $derived(templateID === t.id)}
                  <button type="button" class={['pick-card', { selected }]} onclick={() => templateID = t.id}>
                    <div class="row justify-between gap-2"><span class="row font-medium truncate"><Disc3 size={14} class="muted"/>{t.name}</span>{#if selected}<Check size={15} color="var(--accent)"/>{/if}</div>
                    <div class="row gap-1.5 text-xs muted mt-1">
                      <span class="pill mono">{t.format}</span>
                      {#if t.official_k3s}<span class="pill">Official</span>{/if}
                      {#if t.k3s_version}<span class="mono">{t.k3s_version}</span>{/if}
                      <span>{t.os_type}</span>
                      <span class="mono">{t.raw_size_bytes ? bytes(t.raw_size_bytes) : '—'}</span>
                    </div>
                  </button>
                {/each}
              </div>
            {/if}

            {#if storagePools.length}
              <label class="grid gap-1.5 max-w-md pt-2">
                <span class="label">Storage pool (optional)</span>
                <select class="input" bind:value={storagePoolID}>
                  <option value="">Auto (most free space)</option>
                  {#each storagePools as sp (sp.id)}
                    <option value={sp.id}>{sp.name} · {sp.backend} ({bytes(sp.available_bytes)} free)</option>
                  {/each}
                </select>
              </label>
            {/if}

            <div class="grid gap-3 pt-2 border-t border-border">
              <label class="row gap-2 text-sm font-medium">
                <input type="checkbox" bind:checked={autoscaleEnabled}/>
                <span>Enable worker autoscaling (Pending pods &amp; worker CPU)</span>
              </label>
              {#if autoscaleEnabled}
                <div class="grid sm:grid-cols-3 gap-3">
                  <label class="grid gap-1"><span class="label">Min workers</span><input class="input mono" type="number" min="0" max="100" bind:value={minWorkers}/></label>
                  <label class="grid gap-1"><span class="label">Max workers</span><input class="input mono" type="number" min={minWorkers} max="100" bind:value={maxWorkers}/></label>
                  <label class="grid gap-1"><span class="label">Cooldown (s)</span><input class="input mono" type="number" min="0" bind:value={cooldownSeconds}/></label>
                  <label class="grid gap-1"><span class="label">Scale up CPU %</span><input class="input mono" type="number" min="1" max="100" bind:value={scaleUpCPU}/></label>
                  <label class="grid gap-1"><span class="label">Scale down CPU %</span><input class="input mono" type="number" min="0" max="99" bind:value={scaleDownCPU}/></label>
                </div>
              {/if}
            </div>

            <div class="grid gap-3 pt-2 border-t border-border">
              <label class="row gap-2 text-sm font-medium">
                <input type="checkbox" bind:checked={autoUpgradeEnabled}/>
                <span>Enable automatic K3s upgrades (GKE-style release channel)</span>
              </label>
              {#if autoUpgradeEnabled}
                <label class="grid gap-1.5 max-w-md">
                  <span class="label">Release channel</span>
                  <select class="input" bind:value={upgradeChannel}>
                    <option value="stable">stable — Recommended (steps +1 minor at a time)</option>
                    <option value="patch">patch — Patch &amp; security fixes within current minor</option>
                    <option value="latest">latest — Rapid (newest minor release, +1 minor per rollout)</option>
                  </select>
                </label>
              {/if}
            </div>
          </div>
        </section>

        <!-- 3. Topology & Offerings -->
        <section class="panel p-5 grid gap-4">
          <div class="row gap-2.5">
            <span class="step-num">3</span>
            <div><h2>Node topology &amp; offerings</h2><p class="text-xs muted">Size control plane and worker node pools</p></div>
          </div>

          <div class="grid gap-3">
            <div class="row flex-wrap justify-between gap-2">
              <span class="label">Control plane nodes</span>
              <div class="row gap-1.5">
                {#each [[1, '1 (Single)'], [3, '3 (HA)'], [5, '5 (HA)']] as const as [n, lbl]}
                  <button type="button" class={['btn small', { primary: cpCount === n }]} onclick={() => cpCount = n}>{lbl}</button>
                {/each}
              </div>
            </div>
            <div class="card-grid">
              {#each offerings as o (o.id)}
                {const selected = $derived(cpOfferingID === o.id)}
                {const bad = $derived(incompatibleReason(o, selectedTemplate))}
                <button type="button" class={['pick-card', { selected, disabled: !!bad }]} disabled={!!bad} onclick={() => cpOfferingID = o.id}>
                  <div class="row justify-between"><span class="row font-medium truncate"><Cpu size={14} class="muted"/>{o.name}</span>{#if selected}<Check size={15} color="var(--accent)"/>{/if}</div>
                  <span class="mono text-xs mt-1">{o.cpus} vCPU · {bytes(o.memory_bytes)} · {bytes(o.root_disk_bytes)}</span>
                  {#if bad}<span class="text-xs text-error mt-1">{bad}</span>{/if}
                </button>
              {/each}
            </div>
          </div>

          <div class="grid gap-3 pt-2 border-t border-border">
            <div class="row flex-wrap justify-between gap-2">
              <span class="label">Worker nodes</span>
              <div class="row gap-2">
                <button type="button" class="btn small" disabled={workerCount <= 0} onclick={() => workerCount = Math.max(0, workerCount - 1)}>−</button>
                <span class="mono w-8 text-center">{workerCount}</span>
                <button type="button" class="btn small" disabled={workerCount >= 20} onclick={() => workerCount = Math.min(20, workerCount + 1)}>+</button>
              </div>
            </div>
            {#if workerCount > 0}
              <div class="card-grid">
                {#each offerings as o (o.id)}
                  {const selected = $derived(workerOfferingID === o.id)}
                  {const bad = $derived(incompatibleReason(o, selectedTemplate))}
                  <button type="button" class={['pick-card', { selected, disabled: !!bad }]} disabled={!!bad} onclick={() => workerOfferingID = o.id}>
                    <div class="row justify-between"><span class="row font-medium truncate"><Cpu size={14} class="muted"/>{o.name}</span>{#if selected}<Check size={15} color="var(--accent)"/>{/if}</div>
                    <span class="mono text-xs mt-1">{o.cpus} vCPU · {bytes(o.memory_bytes)} · {bytes(o.root_disk_bytes)}</span>
                    {#if bad}<span class="text-xs text-error mt-1">{bad}</span>{/if}
                  </button>
                {/each}
              </div>
            {/if}

            {#if storagePools.length}
              <label class="grid gap-1.5 max-w-md pt-2">
                <span class="label">Storage pool (optional)</span>
                <select class="input" bind:value={storagePoolID}>
                  <option value="">Auto (most free space)</option>
                  {#each storagePools as sp (sp.id)}
                    <option value={sp.id}>{sp.name} · {sp.backend} ({bytes(sp.available_bytes)} free)</option>
                  {/each}
                </select>
              </label>
            {/if}

            <div class="grid gap-3 pt-2 border-t border-border">
              <label class="row gap-2 text-sm font-medium">
                <input type="checkbox" bind:checked={autoscaleEnabled}/>
                <span>Enable worker autoscaling (Pending pods &amp; worker CPU)</span>
              </label>
              {#if autoscaleEnabled}
                <div class="grid sm:grid-cols-3 gap-3">
                  <label class="grid gap-1"><span class="label">Min workers</span><input class="input mono" type="number" min="0" max="100" bind:value={minWorkers}/></label>
                  <label class="grid gap-1"><span class="label">Max workers</span><input class="input mono" type="number" min={minWorkers} max="100" bind:value={maxWorkers}/></label>
                  <label class="grid gap-1"><span class="label">Cooldown (s)</span><input class="input mono" type="number" min="0" bind:value={cooldownSeconds}/></label>
                  <label class="grid gap-1"><span class="label">Scale up CPU %</span><input class="input mono" type="number" min="1" max="100" bind:value={scaleUpCPU}/></label>
                  <label class="grid gap-1"><span class="label">Scale down CPU %</span><input class="input mono" type="number" min="0" max="99" bind:value={scaleDownCPU}/></label>
                </div>
              {/if}
            </div>

            <div class="grid gap-3 pt-2 border-t border-border">
              <label class="row gap-2 text-sm font-medium">
                <input type="checkbox" bind:checked={autoUpgradeEnabled}/>
                <span>Enable automatic K3s upgrades (GKE-style release channel)</span>
              </label>
              {#if autoUpgradeEnabled}
                <label class="grid gap-1.5 max-w-md">
                  <span class="label">Release channel</span>
                  <select class="input" bind:value={upgradeChannel}>
                    <option value="stable">stable — Recommended (steps +1 minor at a time)</option>
                    <option value="patch">patch — Patch &amp; security fixes within current minor</option>
                    <option value="latest">latest — Rapid (newest minor release, +1 minor per rollout)</option>
                  </select>
                </label>
              {/if}
            </div>
          </div>
        </section>

        <!-- 4. SSH Access (libvirt only) -->
        {#if runtime === 'libvirt'}
          <section class="panel p-5 grid gap-4">
            <div class="row justify-between gap-2 flex-wrap">
              <div class="row gap-2.5">
                <span class="step-num">4</span>
                <div><h2>SSH access</h2><p class="text-xs muted">Optional SSH keys installed on all cluster nodes</p></div>
              </div>
              <a class="link" href={scopedHref('/ssh-keys', scope)}>Manage SSH keys <ArrowRight size={13}/></a>
            </div>
            {#if sshKeys.length}
              <div class="card-grid">
                {#each sshKeys as k (k.id)}
                  {const active = $derived(selectedKeys.includes(k.id))}
                  <button type="button" class={['pick-card', { selected: active }]} onclick={() => toggleKey(k.id)}>
                    <div class="row justify-between"><span class="row font-medium truncate"><KeyRound size={14} class="muted"/>{k.name}</span>{#if active}<Check size={15} color="var(--accent)"/>{/if}</div>
                    <span class="mono text-xs muted truncate mt-1">{k.fingerprint}</span>
                  </button>
                {/each}
              </div>
            {/if}
            {#if scope.projectID}
              <SSHKeyQuickCreate {client} projectID={scope.projectID} {notify} onCreated={key => {
                if (!selectedKeys.includes(key.id)) selectedKeys = [...selectedKeys, key.id];
                void catalog.refresh();
              }}/>
            {/if}
            <label class="grid gap-1.5">
              <span class="label">Additional SSH public keys (one per line, optional)</span>
              <textarea class="input mono text-xs" rows="3" bind:value={extraKeys} placeholder="ssh-ed25519 AAAA..."></textarea>
            </label>
          </section>
        {:else}
          <section class="panel p-5 grid gap-2">
            <div class="row gap-2.5">
              <span class="step-num">4</span>
              <div><h2>Node access</h2><p class="text-xs muted">Firecracker microVMs do not require SSH — managed via MMDS, kubeconfig, and the serial console.</p></div>
            </div>
          </section>
        {/if}
      </div>

      <!-- Sticky Summary -->
      <aside class="panel summary-card p-5 grid gap-4">
        <div class="row gap-2.5">
          <span class="summary-icon"><Boxes size={17}/></span>
          <div>
            <h2>Cluster summary</h2>
            <p class="text-xs muted">{catalog.project?.name ?? 'No project selected'}</p>
          </div>
        </div>

        <dl class="summary-list">
          <div><dt>Name</dt><dd class="mono">{name.trim() || '—'}</dd></div>
          <div><dt>K3s version</dt><dd class="mono">{k3sVersion}</dd></div>
          <div><dt>Auto-upgrade</dt><dd class="mono">{autoUpgradeEnabled ? upgradeChannel : 'Off'}</dd></div>
          <div><dt>Runtime / CNI</dt><dd class="mono">{runtime} / {cni}</dd></div>
          <div><dt>Network</dt><dd>{selectedNetwork?.name ?? '—'}</dd></div>
          <div><dt>Template</dt><dd>{selectedTemplate?.name ?? '—'}</dd></div>
          <div><dt>Control plane</dt><dd>{cpCount} × {selectedCPOffering?.name ?? '—'}</dd></div>
          <div><dt>Workers</dt><dd>{workerCount === 0 ? '0 (control-plane only)' : `${workerCount} × ${selectedWorkerOffering?.name ?? '—'}`}</dd></div>
          <div><dt>Total footprint</dt><dd class="mono">{totals.nodes} nodes · {totals.cpus}c · {bytes(totals.memory)}</dd></div>
        </dl>

        {#if quotaImpact.length}
          <div class="grid gap-2.5 pt-2 border-t border-border">
            <span class="text-xs font-medium muted uppercase tracking-wider">Quota impact</span>
            {#each quotaImpact as q (q.resource)}
              <div class="grid gap-1 text-xs">
                <div class="row justify-between">
                  <span>{q.label}</span>
                  <span class={['mono', { 'text-error': q.over }]}>
                    {q.fmt(q.used)} + {q.fmt(q.delta)}{#if q.limit !== undefined} / {q.fmt(q.limit)}{/if}
                  </span>
                </div>
                {#if q.limit !== undefined}
                  <div class="h-1.5 rounded bg-border overflow-hidden">
                    <div class={['h-full', q.over ? 'bg-error' : 'bg-primary']} style:width={q.pct + '%'}></div>
                  </div>
                {/if}
              </div>
            {/each}
            {#if quotaImpact.some(q => q.over)}
              <p class="text-xs text-error row gap-1.5"><TriangleAlert size={13}/>This cluster exceeds a project quota.</p>
            {/if}
          </div>
        {/if}

        {#if error}<div class="error text-xs" role="alert">{error}</div>{/if}

        <div class="grid gap-2 pt-2">
          <button class="btn primary w-full" type="submit" disabled={!canSubmit}>
            {#if busy}<LoaderCircle size={15} class="animate-spin"/>Creating cluster…{:else}Create Kubernetes cluster{/if}
          </button>
          <button class="btn w-full" type="button" disabled={busy} onclick={back}>Cancel</button>
        </div>
      </aside>
    </form>
  {/if}
</div>

<style>
  .wizard-page { display: grid; gap: 18px; }
  .wizard-header { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
  .breadcrumb { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; font-size: 13px; color: var(--muted); }
  .breadcrumb a { color: var(--soft); text-decoration: underline; text-underline-offset: 3px; }
  .breadcrumb strong { color: var(--fg); font-weight: 590; }
  .wizard-layout { display: grid; grid-template-columns: minmax(0, 1fr) minmax(290px, 340px); gap: 18px; align-items: start; }
  .wizard-steps { display: grid; gap: 16px; min-width: 0; }
  .step-num { width: 26px; height: 26px; border-radius: 50%; background: var(--active); color: var(--accent); display: grid; place-items: center; font-size: 12px; font-weight: 650; flex: none; }
  .card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 10px; }
  .pick-card { text-align: left; padding: 12px 13px; border-radius: 8px; border: 1px solid var(--line); background: var(--raised); transition: border-color .13s, background .13s; display: grid; gap: 2px; align-content: start; }
  .pick-card:hover:not(:disabled) { border-color: var(--border-strong); background: var(--hover); }
  .pick-card.selected { border-color: var(--accent); background: color-mix(in srgb, var(--active) 65%, var(--panel)); }
  .pick-card.disabled { opacity: .52; cursor: not-allowed; }
  .pill { padding: 1px 6px; border-radius: 4px; background: var(--panel); border: 1px solid var(--line); }
  .summary-card { position: sticky; top: 80px; }
  .summary-icon, .receipt-icon { width: 34px; height: 34px; border-radius: 9px; display: grid; place-items: center; background: var(--active); color: var(--accent); flex: none; }
  .receipt-icon { color: var(--success); background: color-mix(in srgb, var(--success) 14%, transparent); }
  .summary-list { display: grid; gap: 8px; font-size: 12.5px; }
  .summary-list div { display: flex; justify-content: space-between; gap: 10px; padding-bottom: 7px; border-bottom: 1px solid var(--line); }
  .summary-list div:last-child { border-bottom: none; padding-bottom: 0; }
  .summary-list dt { color: var(--muted); }
  .summary-list dd { text-align: right; font-weight: 510; overflow-wrap: anywhere; }
  @media (max-width: 1040px) {
    .wizard-layout { grid-template-columns: minmax(0, 1fr); }
    .summary-card { position: static; }
  }
</style>
