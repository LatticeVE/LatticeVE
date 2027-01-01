<script lang="ts">
  import {
    ArrowLeft, ArrowRight, Check, ChevronDown, ChevronLeft, ChevronRight, CircleCheck,
    Cpu, Disc, Disc3, HardDrive, KeyRound, LoaderCircle, Monitor, Network, Plus, RotateCcw, Search, Trash2, TriangleAlert
  } from '@lucide/svelte';
  import type { Snippet } from 'svelte';
  import { unwrap, type Client } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { bytes, type Scope } from './model';
  import { scopedHref } from './scopeLinks';
  import { GiB, effectiveRootDisk, isCustomRootDisk, rootDiskDefaults } from './rootDisk';
  import type { components } from './schema';
  import Badge from './Badge.svelte';
  import CloudInitEditor from './CloudInitEditor.svelte';
  import Copy from './Copy.svelte';
  import SSHKeyQuickCreate from './SSHKeyQuickCreate.svelte';

  type Template = components['schemas']['Template'];
  type ISO = components['schemas']['ISO'];
  type VMOffer = components['schemas']['InstanceType'];
  type Net = components['schemas']['Network'];
  type SSHKey = components['schemas']['SSHKey'];
  type VPC = components['schemas']['VPC'];
  type StoragePool = components['schemas']['StoragePool'];

  let { catalog, client, scope, back, track, notify }: {
    catalog: Catalog;
    client: Client;
    scope: Scope;
    back: () => void;
    track: (jobID: string) => void;
    notify: (msg: string) => void;
  } = $props();

  const templates = $derived((catalog.data.templates as Template[]).filter(t => t.state === 'ready'));
  const readyISOs = $derived((catalog.data.isos as ISO[]).filter(i => i.state === 'ready' && i.bootable && i.stored));
  const offerings = $derived((catalog.data['instance-types'] as VMOffer[]).filter(o => o.state === 'enabled'));
  const networks = $derived((catalog.data.networks as Net[]).filter(n => n.state === 'ready'));
  const sshKeys = $derived(catalog.data['ssh-keys'] as SSHKey[]);
  const vpcMap = $derived(new Map((catalog.data.vpcs as VPC[]).map(v => [v.id, v.name])));
  const storagePools = $derived((catalog.data['storage-pools'] as StoragePool[]).filter(p => p.state === 'enabled' && (!scope.zoneID || p.zone_id === scope.zoneID)));

  const cardsPerPage = 5;
  type DataDiskDraft = { id: number; name: string; sizeGiB: number; format: 'raw' | 'qcow2' };
  let nextDiskDraftID = 1;
  let name = $state('');
  let bootSource = $state<'template' | 'iso'>('template');
  let templateID = $state('');
  let isoID = $state('');
  let offeringID = $state('');
  let customRootDiskGiB = $state(0);
  let diskCustomized = $state(false);
  let dataDisks = $state<DataDiskDraft[]>([]);
  // undefined allows an initial default; an empty string is an explicit isolated launch.
  let networkID = $state<string>();
  let additionalNetworkIDs = $state<string[]>([]);
  let firmware = $state<'bios' | 'uefi' | 'uefi_secure'>('bios');
  let tpmEnabled = $state(false);
  let lastBootSourceKey = '';
  let storagePoolID = $state('');
  let selectedKeys = $state<string[]>([]);
  let showCloudInit = $state(false);
  let cloudInit = $state('');
  let busy = $state(false);
  let error = $state('');
  let receipt = $state<{ jobID: string; vmName: string }>();
  let idempotencyKey = $state(newKey());

  function newKey() {
    return crypto.getRandomValues(new Uint32Array(4)).join('-');
  }

  function incompatibleReason(o: VMOffer, t: Template | undefined): string | undefined {
    if (o.root_disk_bytes % 512 !== 0) return 'Disk not 512B-aligned';
    if (!t) return undefined;
    if (o.cpus < t.minimum_cpus) return `Needs ${t.minimum_cpus} vCPU`;
    if (o.memory_bytes < t.minimum_memory_bytes) return `Needs ${bytes(t.minimum_memory_bytes)} RAM`;
    return undefined;
  }

  function cardPicker<T>(getItems: () => T[], matches: (item: T, query: string) => boolean) {
    let search = $state('');
    let pageIndex = $state(0);
    const filtered = $derived.by(() => {
      const query = search.trim().toLowerCase();
      const items = getItems();
      return query ? items.filter(item => matches(item, query)) : items;
    });
    const page = $derived.by(() => {
      const total = filtered.length;
      const count = Math.max(1, Math.ceil(total / cardsPerPage));
      const index = Math.min(pageIndex, count - 1);
      const offset = index * cardsPerPage;
      return { index, count, offset, total, rows: filtered.slice(offset, offset + cardsPerPage) };
    });
    return {
      get search() { return search; },
      get page() { return page; },
      setSearch(value: string) {
        search = value;
        pageIndex = 0;
      },
      movePage(step: -1 | 1) {
        pageIndex = page.index + step;
      }
    };
  }

  type CardPicker = ReturnType<typeof cardPicker<unknown>>;
  const bootImages = cardPicker(() => templates, (t, query) =>
    t.name.toLowerCase().includes(query) || t.os_type.toLowerCase().includes(query) ||
    t.format.includes(query) || (t.architecture ?? 'amd64').includes(query));
  const bootISOs = cardPicker(() => readyISOs, (i, query) =>
    i.name.toLowerCase().includes(query) || i.os_type.toLowerCase().includes(query) ||
    (i.architecture ?? 'amd64').includes(query));
  const instanceTypes = cardPicker(() => offerings, (o, query) =>
    o.name.toLowerCase().includes(query) || `${o.cpus} vcpu`.includes(query) || bytes(o.memory_bytes).toLowerCase().includes(query));
  const networkPicker = cardPicker(() => networks, (n, query) =>
    n.name.toLowerCase().includes(query) || (n.ipv4_cidr ?? '').toLowerCase().includes(query) ||
    (n.vpc_id ? (vpcMap.get(n.vpc_id) ?? '').toLowerCase().includes(query) : false));
  const keypairs = cardPicker(() => sshKeys, (k, query) =>
    k.name.toLowerCase().includes(query) || k.fingerprint.toLowerCase().includes(query));

  const selectedTemplate = $derived(bootSource === 'template' ? templates.find(t => t.id === templateID) : undefined);
  const selectedISO = $derived(bootSource === 'iso' ? readyISOs.find(i => i.id === isoID) : undefined);
  const isFirecracker = $derived(bootSource === 'template' && selectedTemplate?.format === 'firecracker_ext4');
  const selectedOffering = $derived(offerings.find(o => o.id === offeringID));
  const selectedNetwork = $derived(networkID ? networks.find(n => n.id === networkID) : undefined);
  const networkUnavailable = $derived(!!networkID && !selectedNetwork);
  const minRootDiskGiB = $derived(
    selectedTemplate?.raw_size_bytes ? Math.max(1, Math.ceil(selectedTemplate.raw_size_bytes / GiB)) : 1
  );
  const diskDefaults = $derived(rootDiskDefaults(selectedOffering?.root_disk_bytes, minRootDiskGiB));
  const defaultRootDiskBytes = $derived(diskDefaults.defaultBytes);
  const defaultRootDiskGiB = $derived(diskDefaults.inputGiB);
  const rootDiskValid = $derived(
    Number.isInteger(customRootDiskGiB) && customRootDiskGiB >= minRootDiskGiB && customRootDiskGiB <= 16384
  );
  const effectiveRootDiskBytes = $derived(
    effectiveRootDisk(defaultRootDiskBytes, diskCustomized, customRootDiskGiB, rootDiskValid)
  );
  const rootDiskIsCustom = $derived(
    isCustomRootDisk(effectiveRootDiskBytes, selectedOffering?.root_disk_bytes)
  );
  const dataDisksValid = $derived(
    dataDisks.every(d => Number.isInteger(d.sizeGiB) && d.sizeGiB >= 1 && d.sizeGiB <= 16384 && d.name.trim().length <= 128)
  );
  const additionalDiskBytes = $derived(
    dataDisks.reduce((sum, d) => sum + (Number.isInteger(d.sizeGiB) && d.sizeGiB >= 1 ? d.sizeGiB * GiB : 0), 0)
  );

  // Firecracker data volumes require raw format and BIOS without vTPM.
  $effect(() => {
    if (isFirecracker && dataDisks.some(d => d.format !== 'raw')) {
      dataDisks = dataDisks.map(d => d.format === 'raw' ? d : { ...d, format: 'raw' });
    }
    const key = bootSource === 'template' ? `t:${selectedTemplate?.id ?? ''}` : `i:${selectedISO?.id ?? ''}`;
    if (key !== lastBootSourceKey) {
      lastBootSourceKey = key;
      if (isFirecracker) {
        firmware = 'bios';
        tpmEnabled = false;
      } else {
        const src = bootSource === 'template' ? selectedTemplate : selectedISO;
        const srcFW = src?.firmware;
        firmware = srcFW === 'uefi' || srcFW === 'uefi_secure' ? srcFW : 'bios';
        tpmEnabled = !!src?.tpm_enabled;
      }
    }
  });

  const extraNetworkCandidates = $derived(
    selectedNetwork
      ? networks.filter(n => n.id !== selectedNetwork.id && n.zone_id === selectedNetwork.zone_id)
      : []
  );

  $effect(() => {
    if (!selectedNetwork) {
      if (additionalNetworkIDs.length) additionalNetworkIDs = [];
      return;
    }
    const validIDs = new Set(extraNetworkCandidates.map(n => n.id));
    if (additionalNetworkIDs.some(id => !validIDs.has(id))) {
      additionalNetworkIDs = additionalNetworkIDs.filter(id => validIDs.has(id));
    }
  });

  function toggleAdditionalNetwork(id: string) {
    if (additionalNetworkIDs.includes(id)) {
      additionalNetworkIDs = additionalNetworkIDs.filter(n => n !== id);
    } else if (additionalNetworkIDs.length < 7) {
      additionalNetworkIDs = [...additionalNetworkIDs, id];
    }
    idempotencyKey = newKey();
  }

  function addDataDisk() {
    if (dataDisks.length >= 8) return;
    dataDisks = [...dataDisks, { id: nextDiskDraftID++, name: '', sizeGiB: 20, format: isFirecracker ? 'raw' : 'qcow2' }];
    idempotencyKey = newKey();
  }

  function removeDataDisk(id: number) {
    dataDisks = dataDisks.filter(d => d.id !== id);
    idempotencyKey = newKey();
  }

  function updateDataDisk(id: number, patch: Partial<DataDiskDraft>) {
    dataDisks = dataDisks.map(d => d.id === id ? { ...d, ...patch } : d);
    idempotencyKey = newKey();
  }

  // Auto-select first ready template/ISO & compatible offering when catalog loads
  $effect(() => {
    if (!templateID && templates.length) {
      templateID = templates[0].id;
    }
  });

  $effect(() => {
    if (!isoID && readyISOs.length) {
      isoID = readyISOs[0].id;
    }
  });

  $effect(() => {
    const t = selectedTemplate;
    const current = offerings.find(o => o.id === offeringID);
    if (!current || incompatibleReason(current, t)) {
      const compat = offerings.find(o => !incompatibleReason(o, t));
      offeringID = compat?.id ?? '';
    }
  });

  $effect(() => {
    if (!diskCustomized || customRootDiskGiB === 0) {
      customRootDiskGiB = defaultRootDiskGiB;
    } else if (customRootDiskGiB < minRootDiskGiB) {
      customRootDiskGiB = minRootDiskGiB;
    }
  });

  $effect(() => {
    if (networkID === undefined && networks.length) {
      networkID = networks.find(n => n.id === scope.networkID)?.id ?? networks[0].id;
    }
  });

  const quotaImpact = $derived.by(() => {
    if (catalog.quota.status !== 'ready' || !selectedOffering) return [];
    const deltaMap: Record<string, number> = {
      instances: 1,
      vcpus: selectedOffering.cpus,
      memory_bytes: selectedOffering.memory_bytes,
      storage_bytes: effectiveRootDiskBytes + additionalDiskBytes,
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

  const quotaExceeded = $derived(quotaImpact.some(q => q.over));
  const cloudInitBytes = $derived(new TextEncoder().encode(cloudInit).length);
  const hasBootSource = $derived(bootSource === 'template' ? !!selectedTemplate : !!selectedISO);
  const canSubmit = $derived(
    !!scope.projectID && !!name.trim() && name.trim().length <= 128 &&
    hasBootSource && !!selectedOffering && !incompatibleReason(selectedOffering, selectedTemplate) &&
    rootDiskValid && dataDisksValid && !networkUnavailable && cloudInitBytes <= 32768 && !busy
  );

  function toggleKey(id: string) {
    selectedKeys = selectedKeys.includes(id) ? selectedKeys.filter(k => k !== id) : [...selectedKeys, id];
    idempotencyKey = newKey();
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!canSubmit || !selectedOffering) return;
    if (bootSource === 'template' && !selectedTemplate) return;
    if (bootSource === 'iso' && !selectedISO) return;
    busy = true;
    error = '';
    try {
      const body = {
        name: name.trim(),
        ...(bootSource === 'template' && selectedTemplate ? { template_id: selectedTemplate.id } : {}),
        ...(bootSource === 'iso' && selectedISO ? { iso_id: selectedISO.id } : {}),
        offering_id: selectedOffering.id,
        ...(rootDiskIsCustom ? { root_disk_bytes: effectiveRootDiskBytes } : {}),
        ...(dataDisks.length ? {
          data_disks: dataDisks.map(d => ({
            ...(d.name.trim() ? { name: d.name.trim() } : {}),
            size_bytes: d.sizeGiB * GiB,
            format: (isFirecracker ? 'raw' : d.format) as 'raw' | 'qcow2'
          }))
        } : {}),
        ...(selectedNetwork ? { network_id: selectedNetwork.id } : {}),
        ...(selectedNetwork && additionalNetworkIDs.length ? { additional_network_ids: additionalNetworkIDs } : {}),
        ...(!isFirecracker ? { firmware, tpm_enabled: tpmEnabled } : {}),
        ...(storagePoolID ? { storage_pool_id: storagePoolID } : {}),
        ...(selectedKeys.length ? { ssh_key_ids: selectedKeys } : {}),
        ...(cloudInit.trim() ? { cloud_init_user_data: cloudInit } : {})
      };
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/vms', {
        params: { path: { projectID: scope.projectID }, header: { 'Idempotency-Key': idempotencyKey } },
        body
      }));
      track(res.job_id);
      notify(`Instance ${name.trim()} queued`);
      receipt = { jobID: res.job_id, vmName: name.trim() };
      void catalog.refresh();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  function resetAnother() {
    name = '';
    cloudInit = '';
    dataDisks = [];
    receipt = undefined;
    error = '';
    idempotencyKey = newKey();
  }
</script>

{#snippet cardHeading(Icon: typeof Cpu, label: string, selected: boolean, compact = false)}
  <span class="card-heading font-medium">
    <Icon size={15} class="muted" aria-hidden="true"/>
    <span class={compact ? 'line-clamp-2' : undefined} title={compact ? label : undefined}>{label}</span>
    {#if selected}<Check size={15} color="var(--accent)" aria-hidden="true"/>{/if}
  </span>
{/snippet}

{#snippet pickerSearch(picker: CardPicker, item: string)}
  <div class="search-box">
    <Search size={14}/>
    <input class="input search-input" type="search" aria-label={`Search ${item}s`} placeholder={`Search ${item}s…`}
      bind:value={() => picker.search, picker.setSearch}
      onkeydown={event => { if (event.key === 'Enter' && !event.isComposing) event.preventDefault(); }}/>
  </div>
{/snippet}

{#snippet pickerCards(picker: CardPicker, item: string, cards: Snippet)}
  {const page = $derived(picker.page)}
  {#if !page.total}
    <div class="panel p-4 bg-(--raised) row flex-wrap justify-between gap-3">
      <p class="text-sm muted" role="status">No {item}s match your search.</p>
      <button type="button" class="btn small" onclick={() => picker.setSearch('')}>Clear search</button>
    </div>
  {:else}
    <div class="card-grid">
      {@render cards()}
    </div>
    <div class="row flex-wrap justify-between gap-2">
      <p class="text-xs muted" role="status">
        Showing {page.offset + 1}–{page.offset + page.rows.length} of {page.total} {item}{page.total === 1 ? '' : 's'}
      </p>
      {#if page.count > 1}
        <div class="row">
          <button type="button" class="btn small" aria-label={`Previous ${item} page`} disabled={page.index === 0} onclick={() => picker.movePage(-1)}>
            <ChevronLeft size={14}/>Previous
          </button>
          <button type="button" class="btn small" aria-label={`Next ${item} page`} disabled={page.index === page.count - 1} onclick={() => picker.movePage(1)}>
            Next<ChevronRight size={14}/>
          </button>
        </div>
      {/if}
    </div>
  {/if}
{/snippet}

<div class="wizard-page">
  <div class="wizard-header">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <a href={scopedHref('/', scope)}>Overview</a>
      <ChevronRight size={13}/><span>Compute</span>
      <ChevronRight size={13}/><a href={scopedHref('/vms', scope)}>Instances</a>
      <ChevronRight size={13}/><strong>Launch instance</strong>
    </nav>
    <button class="btn" type="button" onclick={back}><ArrowLeft size={14}/>Back to Instances</button>
  </div>

  {#if receipt}
    <section class="panel p-7 max-w-xl grid gap-5">
      <div class="row gap-3">
        <span class="receipt-icon"><CircleCheck size={22}/></span>
        <div>
          <h2>Instance creation queued</h2>
          <p class="text-xs muted">Instance <strong class="text-ink">{receipt.vmName}</strong> has been submitted to the controller scheduler.</p>
        </div>
      </div>
      <div class="panel p-4 bg-(--raised) grid gap-2">
        <span class="text-xs muted">Job ID</span>
        <div class="row"><code class="mono text-sm flex-1 break-all">{receipt.jobID}</code><Copy value={receipt.jobID}/></div>
      </div>
      <div class="row flex-wrap gap-2">
        <a class="btn primary" href={scopedHref(`/jobs/${encodeURIComponent(receipt.jobID)}`, scope)}>View job <ArrowRight size={14}/></a>
        <button class="btn" type="button" onclick={resetAnother}><Plus size={14}/>Launch another</button>
        <button class="btn" type="button" onclick={back}>Back to Instances</button>
      </div>
    </section>
  {:else}
    <form class="wizard-layout" onsubmit={submit}>
      <div class="wizard-steps">
        <!-- 1. Boot Source -->
        <section class="panel p-5 grid gap-4">
          <div class="row gap-2.5">
            <span class="step-num">1</span>
            <div>
              <h2>Boot source</h2>
              <p class="text-xs muted">
                {bootSource === 'template'
                  ? 'Clone a ready OS template onto the root disk'
                  : 'Boot an installer ISO on KVM / libvirt with a blank root disk'}
              </p>
            </div>
          </div>
          <div class="source-bar">
            <div class="mode-switch" role="group" aria-label="Boot source mode">
              <button type="button" class={['mode-btn', { active: bootSource === 'template' }]} aria-pressed={bootSource === 'template'}
                onclick={() => { bootSource = 'template'; idempotencyKey = newKey(); }}>
                <Disc3 size={14}/>Template
              </button>
              <button type="button" class={['mode-btn', { active: bootSource === 'iso' }]} aria-pressed={bootSource === 'iso'}
                onclick={() => { bootSource = 'iso'; idempotencyKey = newKey(); }}>
                <Disc size={14}/>Install from ISO (KVM)
              </button>
            </div>
            {#if bootSource === 'template' && templates.length > cardsPerPage}{@render pickerSearch(bootImages, 'boot image')}{/if}
            {#if bootSource === 'iso' && readyISOs.length > cardsPerPage}{@render pickerSearch(bootISOs, 'ISO')}{/if}
          </div>
          {#if bootSource === 'template'}
            {#if !templates.length}
              <div class="panel p-4 bg-(--raised) row flex-wrap justify-between gap-3">
                <span class="text-sm muted">No ready templates available in this project.</span>
                <a class="btn small" href={scopedHref('/templates', scope)}>Manage templates <ArrowRight size={13}/></a>
              </div>
            {:else}
              {#snippet imageCards()}
                {#each bootImages.page.rows as t (t.id)}
                  {const selected = $derived(templateID === t.id)}
                  <button type="button" class={['pick-card', { selected }]} aria-pressed={selected} onclick={() => { templateID = t.id; idempotencyKey = newKey(); }}>
                    {@render cardHeading(Disc3, t.name, selected, true)}
                    <span class="text-xs muted mt-1">{t.os_type} · <span class="mono">{t.architecture ?? 'amd64'}</span> · {t.project_id ? 'Project' : 'Global'}</span>
                    <span class="text-xs muted"><span class="mono">{t.format}</span>{#if t.raw_size_bytes} · {bytes(t.raw_size_bytes)} image{/if}</span>
                    <span class="text-xs muted">Min {t.minimum_cpus} vCPU · {bytes(t.minimum_memory_bytes)} RAM</span>
                  </button>
                {/each}
              {/snippet}
              {@render pickerCards(bootImages, 'boot image', imageCards)}
            {/if}
          {:else}
            <div class="panel p-3.5 bg-(--raised) text-xs muted">
              Provisions a blank <code class="mono">qcow2</code> root disk on KVM / libvirt with the ISO attached as a virtual CD-ROM. Open <strong>VNC Console</strong> after launch to complete the OS installation, then click <strong>Eject ISO</strong> (and optionally <strong>Create template</strong> once stopped to reuse it like an AMI).
            </div>
            {#if !readyISOs.length}
              <div class="panel p-4 bg-(--raised) row flex-wrap justify-between gap-3">
                <span class="text-sm muted">No ready bootable ISOs stored in Secondary Storage for this project.</span>
                <a class="btn small" href={scopedHref('/isos', scope)}>Manage ISOs <ArrowRight size={13}/></a>
              </div>
            {:else}
              {#snippet isoCards()}
                {#each bootISOs.page.rows as iso (iso.id)}
                  {const selected = $derived(isoID === iso.id)}
                  <button type="button" class={['pick-card', { selected }]} aria-pressed={selected} onclick={() => { isoID = iso.id; idempotencyKey = newKey(); }}>
                    {@render cardHeading(Disc, iso.name, selected, true)}
                    <span class="text-xs muted mt-1">{iso.os_type} · <span class="mono">{iso.architecture ?? 'amd64'}</span> · KVM</span>
                    <span class="text-xs muted">{iso.size_bytes ? bytes(iso.size_bytes) : 'Stored in Secondary Storage'}</span>
                  </button>
                {/each}
              {/snippet}
              {@render pickerCards(bootISOs, 'ISO', isoCards)}
            {/if}
          {/if}
        </section>

        <!-- 2. Instance Type -->
        <section class="panel p-5 grid gap-4">
          <div class="row flex-wrap justify-between gap-2">
            <div class="row gap-2.5">
              <span class="step-num">2</span>
              <div><h2>Instance type</h2><p class="text-xs muted">Choose vCPU and memory sizing</p></div>
            </div>
            {#if offerings.length > cardsPerPage}{@render pickerSearch(instanceTypes, 'instance type')}{/if}
          </div>
          {#if !offerings.length}
            <div class="panel p-4 bg-(--raised) row flex-wrap justify-between gap-3">
              <span class="text-sm muted">No enabled instance types found.</span>
              <a class="btn small" href={scopedHref('/instance-types', scope)}>View instance types <ArrowRight size={13}/></a>
            </div>
          {:else}
            {#snippet offeringCards()}
              {#each instanceTypes.page.rows as o (o.id)}
                {const selected = $derived(offeringID === o.id)}
                {const bad = $derived(incompatibleReason(o, selectedTemplate))}
                <button type="button" class={['pick-card', { selected, disabled: !!bad }]} aria-pressed={selected} disabled={!!bad} onclick={() => { offeringID = o.id; idempotencyKey = newKey(); }}>
                  {@render cardHeading(Cpu, o.name, selected)}
                  <span class="mono text-sm mt-1">{o.cpus} vCPU · {bytes(o.memory_bytes)} RAM</span>
                  <span class="text-xs muted">Default disk: <span class="mono">{bytes(o.root_disk_bytes)}</span></span>
                  {#if bad}<span class="text-xs text-error mt-1">{bad}</span>{/if}
                </button>
              {/each}
            {/snippet}
            {@render pickerCards(instanceTypes, 'instance type', offeringCards)}
          {/if}
        </section>

        <!-- 3. Storage -->
        <section class="panel p-5 grid gap-4">
          <div class="row gap-2.5">
            <span class="step-num">3</span>
            <div><h2>Storage</h2><p class="text-xs muted">Configure root disk size, storage pool, and optional additional data disks</p></div>
          </div>
          {#if storagePools.length}
            <label class="grid gap-1.5 max-w-md">
              <span class="label">Storage pool (optional)</span>
              <select class="input" bind:value={storagePoolID} onchange={() => idempotencyKey = newKey()}>
                <option value="">Auto (most free space)</option>
                {#each storagePools as sp (sp.id)}
                  <option value={sp.id}>{sp.name} · {sp.backend} ({bytes(sp.available_bytes)} free)</option>
                {/each}
              </select>
            </label>
          {/if}
          {#if !selectedOffering}
            <p class="text-xs muted">Select an instance type above to configure root and data disks.</p>
          {:else}
            <div class="panel p-4 bg-(--raised) grid gap-2.5">
              <div class="row flex-wrap justify-between gap-2">
                <label class="row gap-2 text-xs font-medium" for="custom-root-disk-gib">
                  <HardDrive size={14} class="muted"/>
                  <span>Root disk size (GiB)</span>
                </label>
                {#if diskCustomized}
                  <button type="button" class="btn small" onclick={() => { diskCustomized = false; customRootDiskGiB = defaultRootDiskGiB; idempotencyKey = newKey(); }}>
                    <RotateCcw size={12}/>Reset to {defaultRootDiskGiB} GiB default
                  </button>
                {/if}
              </div>
              <div class="row flex-wrap gap-3">
                <input id="custom-root-disk-gib" class="input mono w-36" type="number" min={minRootDiskGiB} max={16384} step={1}
                  value={customRootDiskGiB}
                  oninput={e => {
                    const val = Number(e.currentTarget.value);
                    customRootDiskGiB = Number.isFinite(val) ? val : 0;
                    diskCustomized = true;
                    idempotencyKey = newKey();
                  }}/>
                <span class="text-xs muted">
                  {#if rootDiskValid}
                    {bytes(effectiveRootDiskBytes)}{#if rootDiskIsCustom} (customized from {bytes(selectedOffering.root_disk_bytes)} default){:else} (instance type default){/if}
                  {:else}
                    <span class="text-error">Enter a whole number between {minRootDiskGiB} and 16384 GiB.</span>
                  {/if}
                </span>
              </div>
              {#if minRootDiskGiB > 1}
                <p class="text-xs muted">Minimum {minRootDiskGiB} GiB required for the selected template image.</p>
              {/if}
            </div>

            <!-- Additional data disks -->
            <div class="panel p-4 bg-(--raised) grid gap-3">
              <div class="row flex-wrap justify-between gap-2">
                <div class="row gap-2">
                  <HardDrive size={14} class="muted"/>
                  <div>
                    <span class="text-xs font-medium">Additional disks (optional)</span>
                    <p class="text-xs muted">Provisioned as attached project volumes (<span class="mono">vdb</span>–<span class="mono">vdi</span>) on initial launch</p>
                  </div>
                </div>
                <button type="button" class="btn small" disabled={dataDisks.length >= 8} onclick={addDataDisk}>
                  <Plus size={13}/>Add disk
                </button>
              </div>
              {#if dataDisks.length}
                <div class="grid gap-2">
                  {#each dataDisks as disk, idx (disk.id)}
                    {const dev = $derived(`vd${String.fromCharCode(98 + idx)}`)}
                    {const sizeOk = $derived(Number.isInteger(disk.sizeGiB) && disk.sizeGiB >= 1 && disk.sizeGiB <= 16384)}
                    <div class="disk-row">
                      <span class="pill mono text-xs">{dev}</span>
                      <input class="input disk-name" type="text" maxlength="128"
                        aria-label={`Disk ${idx + 1} name`}
                        placeholder={`${name.trim() || 'instance'}-disk-${idx + 1}`}
                        value={disk.name}
                        oninput={e => updateDataDisk(disk.id, { name: e.currentTarget.value })}/>
                      <label class="row gap-1.5 text-xs muted shrink-0">
                        <input class={['input mono w-24', { 'border-error': !sizeOk }]} type="number" min="1" max="16384" step="1"
                          aria-label={`Disk ${idx + 1} size in GiB`}
                          value={disk.sizeGiB}
                          oninput={e => {
                            const val = Number(e.currentTarget.value);
                            updateDataDisk(disk.id, { sizeGiB: Number.isFinite(val) ? val : 0 });
                          }}/>
                        <span>GiB</span>
                      </label>
                      <select class="input mono w-24" aria-label={`Disk ${idx + 1} format`}
                        value={isFirecracker ? 'raw' : disk.format}
                        disabled={isFirecracker}
                        onchange={e => updateDataDisk(disk.id, { format: e.currentTarget.value as 'raw' | 'qcow2' })}>
                        <option value="qcow2">qcow2</option>
                        <option value="raw">raw</option>
                      </select>
                      <button type="button" class="icon danger-icon" aria-label={`Remove disk ${dev}`} title={`Remove disk ${dev}`} onclick={() => removeDataDisk(disk.id)}>
                        <Trash2 size={14}/>
                      </button>
                    </div>
                  {/each}
                </div>
                {#if !dataDisksValid}
                  <p class="text-xs text-error">Each additional disk size must be a whole number between 1 and 16384 GiB.</p>
                {/if}
                {#if isFirecracker}
                  <p class="text-xs muted">Firecracker microVMs require <code class="mono">raw</code> format for additional disks.</p>
                {/if}
              {/if}
            </div>
          {/if}
        </section>

        <!-- 4. Network -->
        <section class="panel p-5 grid gap-4">
          <div class="row flex-wrap justify-between gap-2">
            <div class="row gap-2.5">
              <span class="step-num">4</span>
              <div><h2>Network</h2><p class="text-xs muted">Attach an OVN subnet or launch isolated</p></div>
            </div>
            {#if networks.length > cardsPerPage}{@render pickerSearch(networkPicker, 'network')}{/if}
          </div>
          {#if !networks.length}
            <div class="card-grid">
              <button type="button" class={['pick-card', { selected: !networkID }]} aria-pressed={!networkID} onclick={() => { networkID = ''; idempotencyKey = newKey(); }}>
                {@render cardHeading(Network, 'No network (isolated)', !networkID)}
                <span class="text-xs muted mt-1">Launch without a network interface</span>
              </button>
            </div>
          {:else}
            {#snippet netCards()}
              {#if !networkPicker.search.trim() && networkPicker.page.index === 0}
                <button type="button" class={['pick-card', { selected: !networkID }]} aria-pressed={!networkID} onclick={() => { networkID = ''; idempotencyKey = newKey(); }}>
                  {@render cardHeading(Network, 'No network (isolated)', !networkID)}
                  <span class="text-xs muted mt-1">Launch without a network interface</span>
                </button>
              {/if}
              {#each networkPicker.page.rows as n (n.id)}
                {const selected = $derived(networkID === n.id)}
                {const vpcName = $derived(n.vpc_id ? vpcMap.get(n.vpc_id) : undefined)}
                <button type="button" class={['pick-card', { selected }]} aria-pressed={selected} onclick={() => { networkID = n.id; idempotencyKey = newKey(); }}>
                  {@render cardHeading(Network, n.name, selected)}
                  <span class="mono text-xs muted mt-1">{n.ipv4_cidr || 'L2 / Dual-stack'}</span>
                  <span class="text-xs muted">{vpcName ? `VPC: ${vpcName}` : 'Standalone network'}</span>
                  {#if n.snat_ip}<span class="text-xs muted">SNAT <span class="mono">{n.snat_ip}</span></span>{/if}
                </button>
              {/each}
            {/snippet}
            {@render pickerCards(networkPicker, 'network', netCards)}
          {/if}
          {#if networkUnavailable}
            <p class="error text-xs" role="alert">The selected network is no longer ready in this project. Select another network or launch without one.</p>
          {/if}
          {#if selectedNetwork && extraNetworkCandidates.length}
            <div class="panel p-4 bg-(--raised) grid gap-2.5">
              <div>
                <span class="text-xs font-medium">Additional networks (optional · Multi-NIC)</span>
                <p class="text-xs muted">Attach up to 7 secondary interfaces (<span class="mono">eth1</span>–<span class="mono">eth7</span>) in the same zone.</p>
              </div>
              <div class="flex flex-wrap gap-2">
                {#each extraNetworkCandidates as n (n.id)}
                  {const active = $derived(additionalNetworkIDs.includes(n.id))}
                  <button
                    type="button"
                    class={['btn small', { primary: active }]}
                    disabled={!active && additionalNetworkIDs.length >= 7}
                    aria-pressed={active}
                    onclick={() => toggleAdditionalNetwork(n.id)}
                  >
                    {#if active}<Check size={12}/>{/if}
                    {n.name}{n.ipv4_cidr ? ` (${n.ipv4_cidr})` : ''}
                  </button>
                {/each}
              </div>
            </div>
          {/if}
        </section>

        <!-- 5. SSH Keypairs -->
        <section class="panel p-5 grid gap-4">
          <div class="row flex-wrap justify-between gap-2">
            <div class="row gap-2.5">
              <span class="step-num">5</span>
              <div>
                <h2>SSH keypairs</h2>
                <p class="text-xs muted">Optional keys injected via cloud-init{#if selectedKeys.length} · {selectedKeys.length} selected{/if}</p>
              </div>
            </div>
            {#if sshKeys.length > cardsPerPage}{@render pickerSearch(keypairs, 'SSH keypair')}{/if}
          </div>
          {#if !sshKeys.length}
            <p class="text-xs muted">No SSH keypairs in this project yet.</p>
          {:else}
            {#snippet keyCards()}
              {#each keypairs.page.rows as k (k.id)}
                {const active = $derived(selectedKeys.includes(k.id))}
                <button type="button" class={['pick-card', { selected: active }]} aria-pressed={active} onclick={() => toggleKey(k.id)}>
                  {@render cardHeading(KeyRound, k.name, active, true)}
                </button>
              {/each}
            {/snippet}
            {@render pickerCards(keypairs, 'SSH keypair', keyCards)}
          {/if}
          {#if scope.projectID}
            <SSHKeyQuickCreate {client} projectID={scope.projectID} {notify} onCreated={key => {
              if (!selectedKeys.includes(key.id)) selectedKeys = [...selectedKeys, key.id];
              idempotencyKey = newKey();
              void catalog.refresh();
            }}/>
          {/if}
        </section>

        <!-- 6. Instance Details -->
        <section class="panel p-5 grid gap-4">
          <div class="row gap-2.5">
            <span class="step-num">6</span>
            <div><h2>Instance details</h2><p class="text-xs muted">Name and optional cloud-init user data</p></div>
          </div>
          <label class="grid gap-1.5 max-w-md">
            <span class="label">Instance name</span>
            <input class="input" bind:value={name} required maxlength="128" placeholder="web-01" oninput={() => idempotencyKey = newKey()}/>
          </label>
          {#if !isFirecracker}
            <div class="panel p-4 bg-(--raised) grid sm:grid-cols-2 gap-4">
              <label class="grid gap-1.5 text-xs">
                <span class="font-medium">Boot firmware (KVM)</span>
                <select class="input" bind:value={firmware} onchange={() => idempotencyKey = newKey()}>
                  <option value="bios">BIOS (legacy)</option>
                  <option value="uefi">UEFI (OVMF)</option>
                  <option value="uefi_secure">UEFI + Secure Boot</option>
                </select>
                <span class="muted">Select UEFI + Secure Boot for Windows 11 and modern signed images.</span>
              </label>
              <label class="flex items-start gap-2.5 text-xs pt-5 cursor-pointer">
                <input type="checkbox" class="mt-0.5" bind:checked={tpmEnabled} onchange={() => idempotencyKey = newKey()}/>
                <span class="grid gap-0.5">
                  <span class="font-medium">Enable virtual TPM 2.0 (vTPM)</span>
                  <span class="muted">Requires <code class="mono">swtpm</code> on the target compute host.</span>
                </span>
              </label>
            </div>
          {/if}
          <div class="grid gap-2">
            <div class="row gap-3">
              <button type="button" class="link" onclick={() => showCloudInit = !showCloudInit}>
                {#if showCloudInit}<ChevronDown size={14}/>{:else}<ChevronRight size={14}/>{/if}
                Cloud-init user data (optional)
              </button>
            </div>
            {#if bootSource === 'iso' && showCloudInit}
              <p class="text-xs muted">Attaches a second NoCloud <code class="mono">cidata</code> CD-ROM for cloud-init-aware installers (for example Ubuntu autoinstall). Leave blank for Windows or OPNsense installers.</p>
            {/if}
            {#if showCloudInit}
              <CloudInitEditor value={cloudInit} onchange={v => { cloudInit = v; idempotencyKey = newKey(); }} />
            {/if}
          </div>
        </section>
      </div>

      <!-- Sticky Summary Card -->
      <aside class="panel summary-card p-5 grid gap-4">
        <div class="row gap-2.5">
          <span class="summary-icon"><Monitor size={17}/></span>
          <div>
            <h2>Launch summary</h2>
            <p class="text-xs muted">{catalog.project?.name ?? 'No project selected'}</p>
          </div>
        </div>

        <dl class="summary-list">
          <div><dt>Name</dt><dd class="mono">{name.trim() || '—'}</dd></div>
          {#if bootSource === 'template'}
            <div><dt>Template</dt><dd>{selectedTemplate?.name ?? '—'}</dd></div>
          {:else}
            <div><dt>Boot ISO</dt><dd>{selectedISO?.name ?? '—'} (KVM)</dd></div>
          {/if}
          <div><dt>Instance type</dt><dd>{selectedOffering ? `${selectedOffering.name} (${selectedOffering.cpus}c / ${bytes(selectedOffering.memory_bytes)})` : '—'}</dd></div>
          <div><dt>Root disk</dt><dd class="mono">{selectedOffering ? `${bytes(effectiveRootDiskBytes)}${rootDiskIsCustom ? ' (custom)' : ''}` : '—'}</dd></div>
          {#if dataDisks.length}
            <div><dt>Additional disks</dt><dd class="mono">{dataDisks.length} ({bytes(additionalDiskBytes)})</dd></div>
          {/if}
          <div><dt>Network</dt><dd>{selectedNetwork?.name ?? (networkUnavailable ? 'Selection unavailable' : 'Isolated (no NIC)')}{#if additionalNetworkIDs.length} + {additionalNetworkIDs.length} extra NIC{additionalNetworkIDs.length === 1 ? '' : 's'}{/if}</dd></div>
          {#if !isFirecracker}
            <div><dt>Firmware</dt><dd>{firmware === 'uefi_secure' ? 'UEFI + Secure Boot' : firmware === 'uefi' ? 'UEFI' : 'BIOS'}{tpmEnabled ? ' · vTPM 2.0' : ''}</dd></div>
          {/if}
          <div><dt>SSH keys</dt><dd>{selectedKeys.length ? `${selectedKeys.length} selected` : 'None'}</dd></div>
          <div><dt>Cloud-init</dt><dd>{cloudInit.trim() ? `Provided (${bytes(cloudInitBytes)})` : 'None'}</dd></div>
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
            {#if quotaExceeded}
              <p class="text-xs text-error row gap-1.5"><TriangleAlert size={13}/>This launch exceeds a project quota.</p>
            {/if}
          </div>
        {/if}

        {#if error}<div class="error text-xs" role="alert">{error}</div>{/if}

        <div class="grid gap-2 pt-2">
          <button class="btn primary w-full" type="submit" disabled={!canSubmit}>
            {#if busy}<LoaderCircle size={15} class="animate-spin"/>Launching…{:else}Launch instance{/if}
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
  .source-bar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; }
  .mode-switch { display: inline-flex; align-items: center; height: 34px; padding: 2px; border: 1px solid var(--line); border-radius: 8px; background: var(--raised); gap: 2px; }
  .mode-btn { display: inline-flex; align-items: center; gap: 6px; height: 28px; padding: 0 11px; border-radius: 6px; font-size: 12px; font-weight: 520; white-space: nowrap; color: var(--muted); transition: background .12s, color .12s; }
  .mode-btn:hover { color: var(--fg); }
  .mode-btn.active { background: var(--panel); color: var(--accent); box-shadow: 0 1px 2px rgb(0 0 0 / .08); }
  .search-box { position: relative; color: var(--muted); width: min(240px, 100%); flex-shrink: 0; }
  .search-box :global(svg) { position: absolute; left: 10px; top: 50%; transform: translateY(-50%); pointer-events: none; }
  .search-input { width: 100%; padding-left: 30px; height: 34px; font-size: 12.5px; }
  .disk-row { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
  .disk-name { flex: 1 1 160px; min-width: 140px; }
  .card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 210px), 1fr)); gap: 10px; }
  .pick-card {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    align-content: start;
    gap: 2px;
    min-width: 0;
    padding: 12px 13px;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: var(--raised);
    text-align: left;
    overflow-wrap: anywhere;
    transition: border-color .13s, background .13s;
  }
  .card-heading { display: grid; grid-template-columns: 15px minmax(0, 1fr) 15px; align-items: start; gap: 8px; }
  .card-heading :global(svg) { margin-top: 2px; }
  .pick-card:hover:not(:disabled) { border-color: var(--border-strong); background: var(--hover); }
  .pick-card.selected { border-color: var(--accent); background: color-mix(in srgb, var(--active) 65%, var(--panel)); }
  .pick-card.disabled { opacity: .52; cursor: not-allowed; }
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
