<script lang="ts">
  import {
    ArrowLeft, ArrowRight, Check, CircleCheck, Cpu, Disc3,
    HardDrive, LoaderCircle, Network, Plus, RefreshCw, ShieldCheck, Sparkles
  } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { bytes, type Scope } from './model';
  import { scopedHref } from './scopeLinks';
  import type { components } from './schema';
  import Badge from './Badge.svelte';
  import Copy from './Copy.svelte';

  type Account = components['schemas']['Account'];
  type Project = components['schemas']['Project'];
  type Zone = components['schemas']['Zone'];
  type Host = components['schemas']['Host'];
  type StoragePool = components['schemas']['StoragePool'];
  type ProviderNetwork = components['schemas']['ProviderNetwork'];
  type NetworkOffering = components['schemas']['NetworkOffering'];
  type Net = components['schemas']['Network'];
  type Template = components['schemas']['Template'];

  let { catalog, client, upload, scope, back, notify }: {
    catalog: Catalog;
    client: Client;
    upload: (path: string, file: File, onProgress?: (loaded: number, total: number) => void) => Promise<Record<string, unknown>>;
    scope: Scope;
    back: () => void;
    notify: (msg: string) => void;
  } = $props();

  const steps = [
    { id: 1, title: 'Workspace & Auth', icon: ShieldCheck },
    { id: 2, title: 'Zone & Host', icon: Cpu },
    { id: 3, title: 'Storage Pool', icon: HardDrive },
    { id: 4, title: 'Networking', icon: Network },
    { id: 5, title: 'Boot Image', icon: Disc3 },
  ];

  const accounts = $derived(catalog.data.accounts as Account[]);
  const projects = $derived(catalog.data.projects as Project[]);
  const zones = $derived(catalog.data.zones as Zone[]);
  const hosts = $derived(catalog.data.hosts as Host[]);
  const storagePools = $derived(catalog.data['storage-pools'] as StoragePool[]);
  const providerNetworks = $derived(catalog.data['provider-networks'] as ProviderNetwork[]);
  const networkOfferings = $derived((catalog.data['network-offerings'] as NetworkOffering[]).filter(o => o.state === 'enabled'));
  const networks = $derived(catalog.data.networks as Net[]);
  const templates = $derived(catalog.data.templates as Template[]);

  const activeZoneID = $derived(scope.zoneID || zones[0]?.id || '');
  const zoneHosts = $derived(hosts.filter(h => !activeZoneID || h.zone_id === activeZoneID));
  const zonePools = $derived(storagePools.filter(p => !activeZoneID || p.zone_id === activeZoneID));
  const zoneProviderNets = $derived(providerNetworks.filter(p => !activeZoneID || p.zone_id === activeZoneID));

  const workspaceDone = $derived(Boolean(scope.accountID && scope.projectID));
  const hostDone = $derived(zoneHosts.some(h => h.state === 'enabled'));
  const storageDone = $derived(zonePools.some(p => p.state === 'enabled'));
  const networkDone = $derived(networks.some(n => n.state === 'ready') || networks.length > 0);
  const templateDone = $derived(templates.some(t => t.state === 'ready'));

  let step = $state(1);
  let busy = $state(false);
  let error = $state('');

  // Step 1: Workspace
  let newAccountName = $state('');
  let newProjectName = $state('default');

  // Step 2: Zone & Host
  let newZoneName = $state('zone-1');
  let newZoneDesc = $state('Primary compute zone');
  let hostName = $state('node-1');
  let hostMgmtAddr = $state('');
  let issuedToken = $state('');
  let issuedHostName = $state('');
  let polling = $state(false);

  // Step 3: Storage Pool
  let poolName = $state('local-ssd');
  let poolBackend = $state<'directory' | 'nfs' | 'lvm' | 'ceph'>('directory');
  let poolShared = $state(false);
  let poolCapacityGB = $state(100);
  let poolMountPath = $state('/var/lib/latticeve/pools/local-ssd');

  // Step 4: Networking
  let provNetName = $state('physnet1');
  let provPhysNet = $state('physnet1');
  let provBridge = $state('br-ex');
  let provVlan = $state(0);
  let provMtu = $state(1500);
  let provCidr = $state('');
  let provGateway = $state('');
  let netName = $state('default-net');
  let netOfferingID = $state('');
  let netCidr = $state('10.20.0.0/24');
  let netGateway = $state('10.20.0.1');

  // Step 5: Template
  let tplName = $state('almalinux-10');
  let tplImageRef = $state('local://almalinux-10.raw');
  let tplOsType = $state('linux');
  let tplFormat = $state<'raw' | 'firecracker_ext4'>('raw');
  let tplMinCpus = $state(1);
  let tplMinMemMB = $state(512);
  let tplFile = $state<File | null>(null);
  let uploadProgress = $state<{ loaded: number; total: number } | null>(null);

  $effect(() => {
    if (!netOfferingID && networkOfferings.length > 0) {
      const routed = networkOfferings.find(o => o.topology === 'routed');
      netOfferingID = (routed ?? networkOfferings[0]).id;
    }
  });

  // Poll host/storage status every 5 seconds while waiting on Step 2 or Step 3.
  $effect(() => {
    if (step !== 2 && step !== 3) {
      polling = false;
      return;
    }
    polling = true;
    const id = setInterval(() => {
      catalog.refresh().catch(() => {});
    }, 5000);
    return () => {
      clearInterval(id);
      polling = false;
    };
  });

  function stepComplete(id: number): boolean {
    if (id === 1) return workspaceDone;
    if (id === 2) return hostDone;
    if (id === 3) return storageDone;
    if (id === 4) return networkDone;
    return templateDone;
  }

  async function createAccount() {
    if (!newAccountName.trim()) return;
    busy = true;
    error = '';
    try {
      const { account: created } = await unwrap(client.POST('/api/v1/accounts', {
        body: { name: newAccountName.trim() }
      }));
      newAccountName = '';
      await catalog.selectScope({ accountID: created.id });
      notify(`Account ${created.name} created`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function createProject() {
    const accountID = scope.accountID || accounts[0]?.id;
    if (!accountID || !newProjectName.trim()) return;
    busy = true;
    error = '';
    try {
      const { project: created } = await unwrap(client.POST('/api/v1/accounts/{accountID}/projects', {
        params: { path: { accountID } },
        body: { name: newProjectName.trim() }
      }));
      newProjectName = '';
      await catalog.selectScope({ accountID, projectID: created.id });
      notify(`Project ${created.name} created`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function createZone() {
    if (!newZoneName.trim()) return;
    busy = true;
    error = '';
    try {
      const { zone: created } = await unwrap(client.POST('/api/v1/zones', {
        body: { name: newZoneName.trim(), description: newZoneDesc.trim() }
      }));
      await catalog.selectScope({ zoneID: created.id });
      notify(`Zone ${created.name} created`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function joinHost() {
    if (!activeZoneID || !hostName.trim() || !hostMgmtAddr.trim()) return;
    busy = true;
    error = '';
    try {
      const res = await unwrap(client.POST('/api/v1/zones/{zoneID}/hosts/join', {
        params: { path: { zoneID: activeZoneID } },
        body: { name: hostName.trim(), management_address: hostMgmtAddr.trim() }
      }));
      issuedToken = res.enrollment_token;
      issuedHostName = res.host.name;
      await catalog.refresh();
      notify(`Host ${res.host.name} registered with enrollment token`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function registerPool() {
    if (!activeZoneID || !poolName.trim()) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/zones/{zoneID}/storage-pools', {
        params: { path: { zoneID: activeZoneID } },
        body: {
          name: poolName.trim(),
          backend: poolBackend,
          shared: poolShared,
          capacity_bytes: Math.max(1, poolCapacityGB) * 1024 * 1024 * 1024
        }
      }));
      await catalog.refresh();
      notify(`Storage pool ${poolName.trim()} registered`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function registerProviderNet() {
    if (!activeZoneID || !provNetName.trim() || !provPhysNet.trim()) return;
    busy = true;
    error = '';
    try {
      const { provider_network: created } = await unwrap(client.POST('/api/v1/zones/{zoneID}/provider-networks', {
        params: { path: { zoneID: activeZoneID } },
        body: {
          name: provNetName.trim(),
          physical_network: provPhysNet.trim(),
          vlan_id: provVlan,
          mtu: provMtu,
          ...(provCidr.trim() ? { ipv4_cidr: provCidr.trim() } : {}),
          ...(provGateway.trim() ? { ipv4_gateway: provGateway.trim() } : {})
        }
      }));
      await unwrap(client.POST('/api/v1/zones/{zoneID}/provider-networks/{providerNetworkID}/state', {
        params: { path: { zoneID: activeZoneID, providerNetworkID: created.id } },
        body: { state: 'enabled' }
      }));
      await catalog.refresh();
      notify(`Provider network ${created.name} enabled`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function createNetwork() {
    if (!scope.projectID || !activeZoneID || !netOfferingID || !netName.trim()) return;
    busy = true;
    error = '';
    try {
      const offering = networkOfferings.find(o => o.id === netOfferingID);
      await unwrap(client.POST('/api/v1/projects/{projectID}/networks', {
        params: { path: { projectID: scope.projectID } },
        body: {
          zone_id: activeZoneID,
          offering_id: netOfferingID,
          name: netName.trim(),
          ...(offering?.topology === 'routed' && netCidr.trim() ? { ipv4_cidr: netCidr.trim() } : {}),
          ...(offering?.topology === 'routed' && netGateway.trim() ? { ipv4_gateway: netGateway.trim() } : {})
        }
      }));
      await catalog.refresh();
      notify(`Network ${netName.trim()} created`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function registerAndUploadTemplate() {
    if (!tplName.trim() || !tplImageRef.trim()) return;
    busy = true;
    error = '';
    uploadProgress = null;
    try {
      const { template: created } = await unwrap(client.POST('/api/v1/templates', {
        body: {
          name: tplName.trim(),
          image_ref: tplImageRef.trim(),
          os_type: tplOsType.trim() || 'linux',
          format: tplFormat,
          minimum_cpus: Math.max(1, tplMinCpus),
          minimum_memory_bytes: Math.max(128, tplMinMemMB) * 1024 * 1024
        }
      }));
      if (tplFile) {
        await upload(`/api/v1/templates/${encodeURIComponent(created.id)}/import`, tplFile, (loaded, total) => {
          uploadProgress = { loaded, total };
        });
        notify(`Template ${created.name} uploaded and marked ready`);
      } else {
        notify(`Template ${created.name} registered (upload image to mark ready)`);
      }
      tplFile = null;
      await catalog.refresh();
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  const enrollSnippet = $derived(
    `latticeve-agent enroll \\\n` +
    `  --controller ${typeof window !== 'undefined' ? window.location.origin : 'https://<controller>:8443'} \\\n` +
    `  --token ${issuedToken || '<ENROLLMENT_TOKEN>'}`
  );

  const storageSnippet = $derived(
    `LATTICEVE_AGENT_STORAGE_POOLS=${poolName.trim() || 'local-ssd'}=${poolMountPath.trim() || '/var/lib/latticeve/pools/local-ssd'}`
  );

  const bridgeSnippet = $derived(
    `ovs-vsctl set Open_vSwitch . external_ids:ovn-bridge-mappings=${provPhysNet.trim() || 'physnet1'}:${provBridge.trim() || 'br-ex'}`
  );
</script>

<div class="wizard">
  <header class="wizard-header">
    <div>
      <button type="button" class="back-btn" onclick={back}><ArrowLeft size={14}/> Back to Overview</button>
      <h1>Initial Setup Wizard</h1>
      <p class="subtitle">Configure your workspace, compute host, storage, networking, and first boot image.</p>
    </div>
    <button type="button" class="refresh-btn" onclick={() => catalog.refresh().catch(e => notify(message(e)))}>
      <RefreshCw size={14}/> Refresh status
    </button>
  </header>

  <nav class="stepper" aria-label="Setup steps">
    {#each steps as s}
      <button
        type="button"
        class={['step-tab', { active: step === s.id, done: stepComplete(s.id) }]}
        onclick={() => { step = s.id; error = ''; }}
      >
        <span class="step-num">
          {#if stepComplete(s.id)}<Check size={13}/>{:else}{s.id}{/if}
        </span>
        <s.icon size={15}/>
        <span>{s.title}</span>
      </button>
    {/each}
  </nav>

  {#if error}
    <div class="error-banner" role="alert">{error}</div>
  {/if}

  <section class="step-card">
    {#if step === 1}
      <h2>1. Workspace &amp; Authentication</h2>
      <p class="hint">Confirm your active account and project. Everything you deploy lives inside a project.</p>

      <div class="status-grid">
        <div class="status-box">
          <span class="label">Accounts ({accounts.length})</span>
          <strong>{accounts.find(a => a.id === scope.accountID)?.name ?? 'None selected'}</strong>
        </div>
        <div class="status-box">
          <span class="label">Projects ({projects.length})</span>
          <strong>{projects.find(p => p.id === scope.projectID)?.name ?? 'None selected'}</strong>
        </div>
      </div>

      <div class="two-col">
        <div class="subcard">
          <h3>Create Account</h3>
          <label>Account name
            <input type="text" bind:value={newAccountName} placeholder="acme-cloud"/>
          </label>
          <button type="button" class="primary" disabled={busy || !newAccountName.trim()} onclick={createAccount}>
            <Plus size={14}/> Create Account
          </button>
        </div>

        <div class="subcard">
          <h3>Create Project</h3>
          <label>Project name
            <input type="text" bind:value={newProjectName} placeholder="default"/>
          </label>
          <button type="button" class="primary" disabled={busy || !newProjectName.trim() || !(scope.accountID || accounts[0]?.id)} onclick={createProject}>
            <Plus size={14}/> Create Project
          </button>
        </div>
      </div>

      <div class="callout">
        <div>
          <strong>Single Sign-On (OIDC)</strong>
          <p class="hint">Optional: configure Klock.id or another OIDC provider for team logins.</p>
        </div>
        <a class="secondary" href={scopedHref('/oidc-providers', scope)}>Configure SSO / OIDC</a>
      </div>

    {:else if step === 2}
      <div class="step-title-row">
        <h2>2. Zone &amp; Compute Host</h2>
        {#if polling}<span class="poll-pill"><LoaderCircle size={13}/> Polling hosts every 5s</span>{/if}
      </div>
      <p class="hint">Create a zone, register a compute host to get a one-time enrollment token, and run <code>latticeve-agent enroll</code> on the host.</p>

      <div class="subcard">
        <h3>Zone ({zones.length} available)</h3>
        {#if zones.length > 0}
          <div class="chip-row">
            {#each zones as z}
              <button
                type="button"
                class={['chip', { selected: activeZoneID === z.id }]}
                onclick={() => catalog.selectScope({ zoneID: z.id })}
              >{z.name}</button>
            {/each}
          </div>
        {/if}
        <div class="inline-form">
          <input type="text" bind:value={newZoneName} placeholder="zone-1" aria-label="Zone name"/>
          <input type="text" bind:value={newZoneDesc} placeholder="Description" aria-label="Zone description"/>
          <button type="button" class="primary" disabled={busy || !newZoneName.trim()} onclick={createZone}>
            <Plus size={14}/> Create Zone
          </button>
        </div>
      </div>

      <div class="subcard">
        <h3>Register &amp; Enroll Host</h3>
        <div class="inline-form">
          <input type="text" bind:value={hostName} placeholder="node-1" aria-label="Host name"/>
          <input type="text" bind:value={hostMgmtAddr} placeholder="10.88.0.11" aria-label="Management IP address"/>
          <button type="button" class="primary" disabled={busy || !activeZoneID || !hostName.trim() || !hostMgmtAddr.trim()} onclick={joinHost}>
            <Plus size={14}/> Issue Enrollment Token
          </button>
        </div>

        {#if issuedToken}
          <div class="snippet-box">
            <div class="snippet-head">
              <strong>Run on {issuedHostName} (token expires in 15 min)</strong>
              <Copy value={enrollSnippet}/>
            </div>
            <pre>{enrollSnippet}</pre>
          </div>
        {/if}

        {#if zoneHosts.length > 0}
          <table class="mini-table">
            <thead><tr><th>Host</th><th>Address</th><th>State</th><th>Capacity</th></tr></thead>
            <tbody>
              {#each zoneHosts as h}
                <tr>
                  <td>{h.name}</td>
                  <td><code>{h.management_address}</code></td>
                  <td><Badge value={h.state}/></td>
                  <td>{h.cpus} vCPU · {bytes(h.memory_bytes)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>

    {:else if step === 3}
      <div class="step-title-row">
        <h2>3. Storage Pool</h2>
        {#if polling}<span class="poll-pill"><LoaderCircle size={13}/> Polling pools every 5s</span>{/if}
      </div>
      <p class="hint">Register a storage pool in the zone and export <code>LATTICEVE_AGENT_STORAGE_POOLS</code> on the host agent so capacity becomes ready.</p>

      <div class="subcard">
        <div class="form-grid">
          <label>Pool name
            <input type="text" bind:value={poolName} placeholder="local-ssd"/>
          </label>
          <label>Backend
            <select bind:value={poolBackend}>
              <option value="directory">directory (local disk)</option>
              <option value="nfs">nfs (shared NFSv4)</option>
              <option value="lvm">lvm</option>
              <option value="ceph">ceph</option>
            </select>
          </label>
          <label>Declared capacity (GiB)
            <input type="number" min="1" bind:value={poolCapacityGB}/>
          </label>
          <label>Host mount path (for agent env)
            <input type="text" bind:value={poolMountPath}/>
          </label>
        </div>
        <label class="checkbox-row">
          <input type="checkbox" bind:checked={poolShared}/> Shared across hosts in this zone
        </label>
        <div class="actions-row">
          <button type="button" class="primary" disabled={busy || !activeZoneID || !poolName.trim()} onclick={registerPool}>
            <Plus size={14}/> Register Storage Pool
          </button>
        </div>

        <div class="snippet-box">
          <div class="snippet-head">
            <strong>Add to host agent environment</strong>
            <Copy value={storageSnippet}/>
          </div>
          <pre>{storageSnippet}</pre>
        </div>

        {#if zonePools.length > 0}
          <table class="mini-table">
            <thead><tr><th>Pool</th><th>Backend</th><th>State</th><th>Capacity</th></tr></thead>
            <tbody>
              {#each zonePools as p}
                <tr>
                  <td>{p.name}</td>
                  <td>{p.backend}{p.shared ? ' (shared)' : ''}</td>
                  <td><Badge value={p.state}/></td>
                  <td>{bytes(p.capacity_bytes)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>

    {:else if step === 4}
      <h2>4. Networking</h2>
      <p class="hint">Optionally register an OVS provider network for external/VLAN traffic, then create your first project network.</p>

      <div class="two-col">
        <div class="subcard">
          <h3>Provider Network (Optional)</h3>
          <div class="form-grid">
            <label>Name <input type="text" bind:value={provNetName}/></label>
            <label>Physical network <input type="text" bind:value={provPhysNet}/></label>
            <label>OVS bridge (for host snippet) <input type="text" bind:value={provBridge}/></label>
            <label>VLAN ID (0 = flat) <input type="number" min="0" max="4094" bind:value={provVlan}/></label>
            <label>MTU <input type="number" min="576" max="9216" bind:value={provMtu}/></label>
            <label>IPv4 CIDR (optional) <input type="text" bind:value={provCidr} placeholder="192.168.1.0/24"/></label>
            <label>IPv4 Gateway (optional) <input type="text" bind:value={provGateway} placeholder="192.168.1.1"/></label>
          </div>
          <button type="button" class="primary" disabled={busy || !activeZoneID || !provNetName.trim()} onclick={registerProviderNet}>
            <Plus size={14}/> Register &amp; Enable Provider Network
          </button>
          <div class="snippet-box">
            <div class="snippet-head">
              <strong>Run on each OVN host</strong>
              <Copy value={bridgeSnippet}/>
            </div>
            <pre>{bridgeSnippet}</pre>
          </div>
          {#if zoneProviderNets.length > 0}
            <p class="hint">Active provider networks: {zoneProviderNets.map(p => `${p.name} (${p.state})`).join(', ')}</p>
          {/if}
        </div>

        <div class="subcard">
          <h3>Project Network</h3>
          <div class="form-grid">
            <label>Network name <input type="text" bind:value={netName}/></label>
            <label>Network offering
              <select bind:value={netOfferingID}>
                {#each networkOfferings as o}
                  <option value={o.id}>{o.name} ({o.topology})</option>
                {/each}
              </select>
            </label>
            <label>IPv4 CIDR (routed) <input type="text" bind:value={netCidr}/></label>
            <label>IPv4 Gateway (routed) <input type="text" bind:value={netGateway}/></label>
          </div>
          <button type="button" class="primary" disabled={busy || !scope.projectID || !activeZoneID || !netOfferingID || !netName.trim()} onclick={createNetwork}>
            <Plus size={14}/> Create Project Network
          </button>
          {#if networks.length > 0}
            <table class="mini-table">
              <thead><tr><th>Network</th><th>CIDR</th><th>State</th></tr></thead>
              <tbody>
                {#each networks as n}
                  <tr>
                    <td>{n.name}</td>
                    <td><code>{n.ipv4_cidr ?? 'L2'}</code></td>
                    <td><Badge value={n.state}/></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/if}
        </div>
      </div>

    {:else}
      <h2>5. Boot Image &amp; Launch</h2>
      <p class="hint">Register and upload a raw VM image (or Firecracker ext4 rootfs) to mark your first template ready.</p>

      <div class="subcard">
        <div class="form-grid">
          <label>Template name <input type="text" bind:value={tplName}/></label>
          <label>Image ref <input type="text" bind:value={tplImageRef}/></label>
          <label>OS type <input type="text" bind:value={tplOsType}/></label>
          <label>Format
            <select bind:value={tplFormat}>
              <option value="raw">raw (Cloud / KVM)</option>
              <option value="firecracker_ext4">firecracker_ext4</option>
            </select>
          </label>
          <label>Min vCPUs <input type="number" min="1" bind:value={tplMinCpus}/></label>
          <label>Min memory (MiB) <input type="number" min="128" step="128" bind:value={tplMinMemMB}/></label>
        </div>

        <label class="file-label">Image file (optional immediate upload)
          <input type="file" onchange={(e) => { tplFile = e.currentTarget.files?.[0] ?? null; }}/>
        </label>

        {#if uploadProgress}
          <p class="hint">Uploading: {bytes(uploadProgress.loaded)} / {bytes(uploadProgress.total)}</p>
        {/if}

        <button type="button" class="primary" disabled={busy || !tplName.trim() || !tplImageRef.trim()} onclick={registerAndUploadTemplate}>
          <Plus size={14}/> {tplFile ? 'Register & Upload Template' : 'Register Template'}
        </button>

        {#if templates.length > 0}
          <table class="mini-table">
            <thead><tr><th>Template</th><th>Format</th><th>State</th></tr></thead>
            <tbody>
              {#each templates as t}
                <tr>
                  <td>{t.name}</td>
                  <td>{t.format}</td>
                  <td><Badge value={t.state}/></td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>

      <div class="launch-ready-box">
        <div class="launch-summary">
          <Sparkles size={18}/>
          <div>
            <strong>Readiness Summary</strong>
            <p class="hint">
              Workspace: {workspaceDone ? 'ready' : 'pending'} ·
              Host: {hostDone ? 'ready' : 'pending'} ·
              Storage: {storageDone ? 'ready' : 'pending'} ·
              Network: {networkDone ? 'ready' : 'pending'} ·
              Template: {templateDone ? 'ready' : 'pending'}
            </p>
          </div>
        </div>
        <div class="launch-actions">
          <a class="primary-link" href={scopedHref('/vms/new', scope)}><CircleCheck size={15}/> Deploy Instance</a>
          <a class="secondary" href={scopedHref('/clusters/new', scope)}>Deploy Kubernetes Cluster</a>
        </div>
      </div>
    {/if}
  </section>

  <footer class="wizard-footer">
    <button type="button" class="secondary" disabled={step === 1} onclick={() => { step -= 1; error = ''; }}>
      <ArrowLeft size={14}/> Previous
    </button>
    {#if step < steps.length}
      <button type="button" class="primary" onclick={() => { step += 1; error = ''; }}>
        Next <ArrowRight size={14}/>
      </button>
    {:else}
      <button type="button" class="primary" onclick={back}>
        Finish &amp; Return to Overview
      </button>
    {/if}
  </footer>
</div>

<style>
  .wizard { max-width: 980px; margin: 0 auto; display: flex; flex-direction: column; gap: 1rem; }
  .wizard-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; flex-wrap: wrap; }
  .wizard-header h1 { margin: 0.35rem 0 0.25rem; font-size: 1.35rem; }
  .subtitle, .hint { margin: 0; color: var(--muted); font-size: 0.875rem; }
  .back-btn, .refresh-btn, .secondary {
    display: inline-flex; align-items: center; gap: 0.4rem;
    padding: 0.45rem 0.75rem; border: 1px solid var(--border); border-radius: 6px;
    background: var(--surface); color: var(--text); text-decoration: none; cursor: pointer; font-size: 0.85rem;
  }
  .primary, .primary-link {
    display: inline-flex; align-items: center; gap: 0.4rem;
    padding: 0.5rem 0.9rem; border: 1px solid transparent; border-radius: 6px;
    background: var(--accent, #2563eb); color: #fff; text-decoration: none; cursor: pointer; font-size: 0.85rem; font-weight: 500;
  }
  .primary:disabled, .secondary:disabled { opacity: 0.5; cursor: not-allowed; }
  .stepper { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.5rem; }
  .step-tab {
    display: flex; align-items: center; gap: 0.45rem; padding: 0.6rem 0.75rem;
    border: 1px solid var(--border); border-radius: 8px; background: var(--surface);
    color: var(--muted); cursor: pointer; font-size: 0.82rem; text-align: left;
  }
  .step-tab.active { border-color: var(--accent, #2563eb); color: var(--text); font-weight: 600; }
  .step-tab.done .step-num { background: #16a34a; color: #fff; border-color: #16a34a; }
  .step-num {
    width: 20px; height: 20px; border-radius: 999px; border: 1px solid var(--border);
    display: inline-flex; align-items: center; justify-content: center; font-size: 0.75rem; flex-shrink: 0;
  }
  .error-banner {
    padding: 0.75rem 1rem; border-radius: 8px; border: 1px solid #dc2626;
    background: color-mix(in srgb, #dc2626 10%, transparent); color: #dc2626; font-size: 0.875rem;
  }
  .step-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 1.25rem; display: flex; flex-direction: column; gap: 1rem;
  }
  .step-card h2 { margin: 0; font-size: 1.1rem; }
  .step-title-row { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; flex-wrap: wrap; }
  .poll-pill {
    display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.78rem;
    padding: 0.25rem 0.6rem; border-radius: 999px; border: 1px solid var(--border); color: var(--muted);
  }
  .status-grid, .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 0.85rem; }
  .status-box, .subcard {
    border: 1px solid var(--border); border-radius: 8px; padding: 0.9rem;
    display: flex; flex-direction: column; gap: 0.6rem;
  }
  .subcard h3 { margin: 0; font-size: 0.95rem; }
  .label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
  .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 0.65rem; }
  label { display: flex; flex-direction: column; gap: 0.3rem; font-size: 0.82rem; color: var(--muted); }
  input, select {
    padding: 0.45rem 0.6rem; border: 1px solid var(--border); border-radius: 6px;
    background: var(--bg); color: var(--text); font-size: 0.875rem;
  }
  .checkbox-row { flex-direction: row; align-items: center; gap: 0.5rem; color: var(--text); }
  .inline-form { display: flex; gap: 0.5rem; flex-wrap: wrap; }
  .inline-form input { flex: 1; min-width: 150px; }
  .chip-row { display: flex; gap: 0.4rem; flex-wrap: wrap; }
  .chip {
    padding: 0.3rem 0.65rem; border-radius: 999px; border: 1px solid var(--border);
    background: var(--bg); color: var(--text); cursor: pointer; font-size: 0.8rem;
  }
  .chip.selected { border-color: var(--accent, #2563eb); color: var(--accent, #2563eb); font-weight: 600; }
  .snippet-box {
    border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem; background: var(--bg);
  }
  .snippet-head { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; font-size: 0.82rem; }
  pre { margin: 0; overflow-x: auto; font-size: 0.8rem; line-height: 1.45; }
  .mini-table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  .mini-table th, .mini-table td { text-align: left; padding: 0.45rem 0.5rem; border-bottom: 1px solid var(--border); }
  .callout, .launch-ready-box {
    display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap;
    border: 1px solid var(--border); border-radius: 8px; padding: 0.9rem;
  }
  .launch-summary { display: flex; align-items: center; gap: 0.75rem; }
  .launch-actions, .actions-row { display: flex; gap: 0.6rem; flex-wrap: wrap; align-items: center; }
  .file-label input { padding: 0.35rem; }
  .wizard-footer { display: flex; justify-content: space-between; align-items: center; }
</style>
