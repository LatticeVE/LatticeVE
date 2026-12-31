<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ArrowLeft, ArrowRight, Check, CircleAlert, CircleCheck, Cpu, Disc3,
    HardDrive, LoaderCircle, MapPin, Network, RefreshCw, Rocket, ShieldCheck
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
  type NetworkProfile = components['schemas']['NetworkProfile'];
  type Template = components['schemas']['Template'];
  type ReadinessReport = components['schemas']['SetupReadinessReport'];

  type TaskStatus = 'pending' | 'running' | 'done' | 'error';
  interface LaunchTask {
    id: string;
    label: string;
    status: TaskStatus;
    detail?: string;
  }

  let { catalog, client, upload, scope, back, notify }: {
    catalog: Catalog;
    client: Client;
    upload: (path: string, file: File, onProgress?: (loaded: number, total: number) => void) => Promise<Record<string, unknown>>;
    scope: Scope;
    back: () => void;
    notify: (msg: string) => void;
  } = $props();

  const steps = [
    { id: 1, title: 'Workspace', icon: ShieldCheck },
    { id: 2, title: 'Zone', icon: MapPin },
    { id: 3, title: 'Networking', icon: Network },
    { id: 4, title: 'Compute & Storage', icon: Cpu },
    { id: 5, title: 'Boot Image', icon: Disc3 },
    { id: 6, title: 'Review & Launch', icon: Rocket }
  ];

  const accounts = $derived(catalog.data.accounts as Account[]);
  const projects = $derived(catalog.data.projects as Project[]);
  const zones = $derived(catalog.data.zones as Zone[]);
  const hosts = $derived(catalog.data.hosts as Host[]);
  const storagePools = $derived(catalog.data['storage-pools'] as StoragePool[]);
  let globalOfferings = $state<NetworkProfile[]>([]);
  const networkOfferings = $derived(
    ((catalog.data['network-profiles'].length ? catalog.data['network-profiles'] : globalOfferings) as NetworkProfile[])
      .filter(o => o.state === 'enabled')
  );

  let step = $state(1);
  let error = $state('');

  // Step 1: Workspace (Account & Project)
  let accountMode = $state<'existing' | 'new'>('new');
  let existingAccountID = $state('');
  let accountName = $state('');
  let projectMode = $state<'existing' | 'new'>('new');
  let existingProjectID = $state('');
  let projectName = $state('default');

  // Step 2: Zone
  let zoneMode = $state<'existing' | 'new'>('new');
  let existingZoneID = $state('');
  let zoneName = $state('zone-1');
  let zoneDesc = $state('Primary compute zone');

  // Step 3: Networking
  let enableProjectNet = $state(true);
  let vpcName = $state('default-vpc');
  let vpcCidr = $state('10.20.0.0/16');
  let netName = $state('default-net');
  let netOfferingID = $state('');
  let netCidr = $state('10.20.0.0/24');
  let netGateway = $state('10.20.0.1');
  let createdVPCID = $state('');

  let enableProviderNet = $state(false);
  let provNetName = $state('physnet1');
  let provPhysNet = $state('physnet1');
  let provBridge = $state('br-ex');
  let provVlan = $state(0);
  let provMtu = $state(1500);
  let provCidr = $state('');
  let provGateway = $state('');

  // Step 4: Compute & Storage
  let enableHost = $state(true);
  let hostName = $state('node-1');
  let hostMgmtAddr = $state('');

  let enableStorage = $state(true);
  let poolName = $state('local-ssd');
  let poolBackend = $state<'directory' | 'nfs' | 'lvm' | 'ceph'>('directory');
  let poolShared = $state(false);
  let poolCapacityGB = $state(100);
  let poolMountPath = $state('/var/lib/latticeve/pools/local-ssd');
  let nfsServer = $state('');
  let nfsExportPath = $state('/export/latticeve');
  let nfsMountOptions = $state('nfsvers=4.2,hard,timeo=600');
  let lvmVG = $state('vg_latticeve');
  let lvmThinPool = $state('');
  let cephMonitors = $state('');
  let cephPool = $state('latticeve');
  let cephUser = $state('latticeve');
  let cephSecretUUID = $state('');
  let cephSecret = $state('');

  // Step 5: Boot Image (Optional)
  let enableTemplate = $state(false);
  let tplName = $state('almalinux-10');
  let tplImageRef = $state('local://almalinux-10.raw');
  let tplOsType = $state('linux');
  let tplFormat = $state<'raw' | 'firecracker_ext4'>('raw');
  let tplArch = $state<'amd64' | 'arm64'>('amd64');
  let tplMinCpus = $state(1);
  let tplMinMemMB = $state(512);
  let tplFile = $state<File | null>(null);
  let uploadProgress = $state<{ loaded: number; total: number } | null>(null);
  let tplSourceMode = $state<'upload' | 'url'>('upload');
  let tplSourceUrl = $state('');
  let tplSourceSha256 = $state('');

  // Step 6: Launch runner state (resumable on retry)
  let launchState = $state<'review' | 'running' | 'error' | 'done'>('review');
  let tasks = $state<LaunchTask[]>([]);
  let createdAccountID = $state('');
  let createdProjectID = $state('');
  let createdZoneID = $state('');
  let createdProviderNetID = $state('');
  let createdStoragePoolID = $state('');
  let createdTemplateID = $state('');
  let issuedToken = $state('');
  let issuedHostID = $state('');
  let issuedHostName = $state('');
  let issuedControllerFingerprint = $state('');
  let polling = $state(false);
  let readiness = $state<ReadinessReport | null>(null);
  let readinessLoading = $state(false);
  let readinessError = $state('');

  async function refreshReadiness() {
    if (readinessLoading) return;
    readinessLoading = true;
    try {
      readiness = await unwrap(client.GET('/api/v1/setup/readiness'));
      readinessError = '';
    } catch (e) {
      readinessError = message(e);
    } finally {
      readinessLoading = false;
    }
  }

  onMount(() => {
    void refreshReadiness();
  });

  const selectedAccountProjects = $derived(
    accountMode === 'existing'
      ? projects.filter(p => !existingAccountID || p.account_id === existingAccountID)
      : []
  );
  const selectedOffering = $derived(networkOfferings.find(o => o.id === netOfferingID));

  let initializedDefaults = $state(false);
  $effect(() => {
    if (!initializedDefaults && catalog.updated) {
      initializedDefaults = true;
      if (accounts.length > 0) {
        accountMode = 'existing';
        existingAccountID = scope.accountID || accounts[0].id;
        const matchingProjects = projects.filter(p => p.account_id === existingAccountID);
        if (matchingProjects.length > 0) {
          projectMode = 'existing';
          existingProjectID = matchingProjects.some(p => p.id === scope.projectID)
            ? scope.projectID
            : matchingProjects[0].id;
        }
      }
      if (zones.length > 0) {
        zoneMode = 'existing';
        existingZoneID = scope.zoneID || zones[0].id;
      }
    }
  });

  $effect(() => {
    void unwrap(client.GET('/api/v1/network-profiles'))
      .then(({ network_profiles }) => { globalOfferings = network_profiles; })
      .catch(() => {});
  });

  $effect(() => {
    if (!netOfferingID && networkOfferings.length > 0) {
      const routed = networkOfferings.find(o => o.topology === 'routed');
      netOfferingID = (routed ?? networkOfferings[0]).id;
    }
  });

  const finalZoneID = $derived(createdZoneID || (zoneMode === 'existing' ? existingZoneID : ''));
  const hasComputeHost = $derived(enableHost || (zoneMode === 'existing' && hosts.some(h => h.zone_id === existingZoneID)));
  const zoneHosts = $derived(hosts.filter(h => !finalZoneID || h.zone_id === finalZoneID));
  const zonePools = $derived(storagePools.filter(p => !finalZoneID || p.zone_id === finalZoneID));
  const templates = $derived(catalog.data.templates as Template[]);
  const issuedHost = $derived(zoneHosts.find(h => (issuedHostID && h.id === issuedHostID) || (issuedHostName && h.name === issuedHostName)));
  const issuedPool = $derived(zonePools.find(p => p.id === createdStoragePoolID));
  const issuedTemplate = $derived(templates.find(t => t.id === createdTemplateID));
  const hostGreen = $derived(!enableHost || (issuedHost?.state === 'enabled' && issuedHost.cpus > 0 && issuedHost.memory_bytes > 0 && issuedHost.kvm_available && issuedHost.last_heartbeat_at !== null));
  const storageGreen = $derived(!enableStorage || (!!issuedPool && issuedPool.state === 'enabled' && issuedPool.available_bytes > 0));
  const templateWaiting = $derived(enableTemplate && tplSourceMode === 'url' && launchState === 'done' && !!createdTemplateID && issuedTemplate?.state === 'preparing');
  const templateError = $derived(enableTemplate && tplSourceMode === 'url' && issuedTemplate?.state === 'error' ? (issuedTemplate.import_error || 'Template import failed') : '');
  const deployReady = $derived(hostGreen && storageGreen);

  // Poll catalog and readiness while the review step is visible or agents are still reporting.
  $effect(() => {
    const shouldPollCatalog = launchState === 'done' && (enableHost || enableStorage) && (!hostGreen || !storageGreen || templateWaiting);
    const shouldPollReadiness = step === 6 && launchState !== 'running';
    if (!shouldPollCatalog && !shouldPollReadiness) {
      polling = false;
      return;
    }
    polling = true;
    const id = setInterval(() => {
      if (shouldPollCatalog) catalog.refresh().catch(() => {});
      if (shouldPollReadiness) void refreshReadiness();
    }, 5000);
    return () => {
      clearInterval(id);
      polling = false;
    };
  });

  const enrollSnippet = $derived.by(() => {
    const args = [
      `--controller ${typeof window !== 'undefined' ? window.location.origin : 'https://<controller>:8443'}`,
      `--token ${issuedToken || '<ENROLLMENT_TOKEN>'}`,
      `--controller-ca-fingerprint ${issuedControllerFingerprint || '<CONTROLLER_CA_SHA256>'}`
    ];
    if (enableStorage) {
      args.push(`--storage-pool ${createdStoragePoolID || '<POOL_UUID>'}=${poolMountPath.trim() || '/var/lib/latticeve/pools/local-ssd'}`);
    }
    if (enableProviderNet) {
      args.push(`--ovn-bridge-mapping ${provPhysNet.trim() || 'physnet1'}:${provBridge.trim() || 'br-ex'}`);
    }
    return ['latticeve-agent bootstrap', ...args.map((arg, idx) => `  ${arg}${idx === args.length - 1 ? '' : ' \\'}`)].join('\n');
  });
  const nfsMountSnippet = $derived(
    `mkdir -p ${poolMountPath.trim() || '/mnt/latticeve-nfs'} && mount -t nfs4 -o ${nfsMountOptions.trim() || 'nfsvers=4.2,hard,timeo=600'} ${nfsServer.trim() || '<nfs-server>'}:${nfsExportPath.trim() || '/export/latticeve'} ${poolMountPath.trim() || '/mnt/latticeve-nfs'}`
  );

  function validateStep(n: number): string {
    if (n === 1) {
      if (accountMode === 'existing' && !existingAccountID) return 'Select an existing account or create a new one.';
      if (accountMode === 'new' && !accountName.trim()) return 'Enter an account name to continue.';
      if (projectMode === 'existing' && !existingProjectID) return 'Select an existing project or create a new one.';
      if (projectMode === 'new' && !projectName.trim()) return 'Enter a project name to continue.';
    } else if (n === 2) {
      if (zoneMode === 'existing' && !existingZoneID) return 'Select an existing zone or create a new one.';
      if (zoneMode === 'new' && !zoneName.trim()) return 'Enter a zone name to continue.';
    } else if (n === 3) {
      if (enableProviderNet) {
        if (!provNetName.trim()) return 'Enter a provider network name.';
        if (!provPhysNet.trim()) return 'Enter a physical network label (e.g. physnet1).';
      }
      if (enableProjectNet) {
        if (!netName.trim()) return 'Enter a project network name.';
        if (!netOfferingID) return 'Select a network profile.';
      }
    } else if (n === 4) {
      if (enableHost) {
        if (!hostName.trim()) return 'Enter a compute host name.';
        if (!hostMgmtAddr.trim()) return 'Enter the host management IP address.';
      }
      if (enableStorage) {
        if ((poolBackend === 'directory' || poolBackend === 'lvm') && !hasComputeHost) {
          return 'Local directory/LVM storage requires a compute host. Enable "Register Compute Host" or choose shared network storage (NFS/Ceph).';
        }
        if (!poolName.trim()) return 'Enter a storage pool name.';
        if (poolBackend === 'directory' && !poolMountPath.trim().startsWith('/')) {
          return 'Enter an absolute host directory path (starting with /).';
        }
        if (poolBackend === 'nfs') {
          if (!nfsServer.trim()) return 'Enter the NFS server IP or hostname.';
          if (!nfsExportPath.trim().startsWith('/')) return 'Enter an absolute NFS export path (starting with /).';
          if (!poolMountPath.trim().startsWith('/')) return 'Enter an absolute host mount path (starting with /).';
        }
        if (poolBackend === 'lvm' && !lvmVG.trim()) return 'Enter the LVM volume group name.';
        if (poolBackend === 'ceph') {
          if (!cephMonitors.trim()) return 'Enter Ceph monitor addresses.';
          if (!cephPool.trim()) return 'Enter the Ceph RBD pool name.';
        }
      }
    } else if (n === 5) {
      if (enableTemplate) {
        if (!tplName.trim()) return 'Enter a template name.';
        if (!tplImageRef.trim()) return 'Enter a template image reference.';
        if (tplSourceMode === 'url') {
          if (!/^https:\/\/\S+$/i.test(tplSourceUrl.trim())) return 'Enter a public HTTPS source URL.';
          if (tplSourceSha256.trim() && !/^[0-9a-fA-F]{64}$/.test(tplSourceSha256.trim())) return 'SHA-256 checksum must be 64 hex characters.';
        }
      }
    }
    return '';
  }

  function nextStep() {
    const problem = validateStep(step);
    if (problem) {
      error = problem;
      return;
    }
    error = '';
    step += 1;
  }

  function jumpTo(target: number) {
    if (launchState === 'running' || launchState === 'done') return;
    if (target <= step) {
      error = '';
      launchState = 'review';
      step = target;
    }
  }

  function buildTasks(): LaunchTask[] {
    const list: LaunchTask[] = [];
    if (accountMode === 'new') list.push({ id: 'account', label: `Create account "${accountName.trim()}"`, status: 'pending' });
    if (projectMode === 'new') list.push({ id: 'project', label: `Create project "${projectName.trim()}"`, status: 'pending' });
    if (zoneMode === 'new') list.push({ id: 'zone', label: `Create zone "${zoneName.trim()}"`, status: 'pending' });
    if (enableProviderNet) list.push({ id: 'provider-net', label: `Register & enable provider network "${provNetName.trim()}"`, status: 'pending' });
    if (enableProjectNet && selectedOffering?.topology === 'routed') {
      list.push({ id: 'project-vpc', label: `Create VPC "${vpcName.trim()}" (${vpcCidr.trim()})`, status: 'pending' });
    }
    if (enableProjectNet) list.push({ id: 'project-net', label: `Create project network "${netName.trim()}"`, status: 'pending' });
    if (enableHost) list.push({ id: 'host', label: `Register host "${hostName.trim()}" & issue enrollment token`, status: 'pending' });
    if (enableStorage) list.push({ id: 'storage', label: `Register storage pool "${poolName.trim()}"`, status: 'pending' });
    if (enableTemplate) list.push({
      id: 'template',
      label: tplSourceMode === 'url' ? `Register template "${tplName.trim()}" & queue URL import` : tplFile ? `Register & upload template "${tplName.trim()}"` : `Register template "${tplName.trim()}"`,
      status: 'pending'
    });
    list.push({ id: 'sync', label: 'Sync workspace & zone catalog', status: 'pending' });
    return list;
  }

  async function executeTask(id: string) {
    const resolvedAccountID = createdAccountID || (accountMode === 'existing' ? existingAccountID : '');
    const resolvedProjectID = createdProjectID || (projectMode === 'existing' ? existingProjectID : '');
    const resolvedZoneID = createdZoneID || (zoneMode === 'existing' ? existingZoneID : '');

    if (id === 'account') {
      const { account: created } = await unwrap(client.POST('/api/v1/accounts', {
        body: { name: accountName.trim() }
      }));
      createdAccountID = created.id;
    } else if (id === 'project') {
      const { project: created } = await unwrap(client.POST('/api/v1/accounts/{accountID}/projects', {
        params: { path: { accountID: resolvedAccountID } },
        body: { name: projectName.trim() }
      }));
      createdProjectID = created.id;
    } else if (id === 'zone') {
      const { zone: created } = await unwrap(client.POST('/api/v1/zones', {
        body: { name: zoneName.trim(), description: zoneDesc.trim() }
      }));
      createdZoneID = created.id;
    } else if (id === 'provider-net') {
      let pnID = createdProviderNetID;
      if (!pnID) {
        const { provider_network: created } = await unwrap(client.POST('/api/v1/zones/{zoneID}/provider-networks', {
          params: { path: { zoneID: resolvedZoneID } },
          body: {
            name: provNetName.trim(),
            physical_network: provPhysNet.trim(),
            vlan_id: provVlan,
            mtu: provMtu,
            ...(provCidr.trim() ? { ipv4_cidr: provCidr.trim() } : {}),
            ...(provGateway.trim() ? { ipv4_gateway: provGateway.trim() } : {})
          }
        }));
        pnID = created.id;
        createdProviderNetID = pnID;
      }
      await unwrap(client.POST('/api/v1/zones/{zoneID}/provider-networks/{providerNetworkID}/state', {
        params: { path: { zoneID: resolvedZoneID, providerNetworkID: pnID } },
        body: { state: 'enabled' }
      }));
    } else if (id === 'project-vpc') {
      if (!createdVPCID) {
        const { vpc: created } = await unwrap(client.POST('/api/v1/projects/{projectID}/vpcs', {
          params: { path: { projectID: resolvedProjectID } },
          body: {
            zone_id: resolvedZoneID,
            name: vpcName.trim() || 'default-vpc',
            cidr: vpcCidr.trim() || '10.20.0.0/16'
          }
        }));
        createdVPCID = created.id;
      }
    } else if (id === 'project-net') {
      await unwrap(client.POST('/api/v1/projects/{projectID}/networks', {
        params: { path: { projectID: resolvedProjectID } },
        body: {
          zone_id: resolvedZoneID,
          offering_id: netOfferingID,
          name: netName.trim(),
          ...(selectedOffering?.topology === 'routed' && createdVPCID ? { vpc_id: createdVPCID } : {}),
          ...(selectedOffering?.topology === 'routed' && netCidr.trim() ? { ipv4_cidr: netCidr.trim() } : {}),
          ...(selectedOffering?.topology === 'routed' && netGateway.trim() ? { ipv4_gateway: netGateway.trim() } : {})
        }
      }));
    } else if (id === 'host') {
      const res = await unwrap(client.POST('/api/v1/zones/{zoneID}/hosts/join', {
        params: { path: { zoneID: resolvedZoneID } },
        body: { name: hostName.trim(), management_address: hostMgmtAddr.trim() }
      }));
      issuedToken = res.enrollment_token;
      issuedHostID = res.host.id;
      issuedHostName = res.host.name;
      issuedControllerFingerprint = res.controller_ca_sha256 ?? '';
    } else if (id === 'storage') {
      const backendConfig = poolBackend === 'directory'
        ? { path: poolMountPath.trim() }
        : poolBackend === 'nfs'
          ? {
              server: nfsServer.trim(),
              export_path: nfsExportPath.trim(),
              path: poolMountPath.trim(),
              ...(nfsMountOptions.trim() ? { mount_options: nfsMountOptions.trim() } : {})
            }
          : poolBackend === 'lvm'
            ? {
                volume_group: lvmVG.trim(),
                ...(lvmThinPool.trim() ? { thin_pool: lvmThinPool.trim() } : {})
              }
            : {
                monitors: cephMonitors.trim(),
                ceph_pool: cephPool.trim(),
                ...(cephUser.trim() ? { ceph_user: cephUser.trim() } : {}),
                ...(cephSecretUUID.trim() ? { secret_uuid: cephSecretUUID.trim() } : {}),
                ...(cephSecret.trim() ? { ceph_secret: cephSecret.trim() } : {})
              };
      const { storage_pool: created } = await unwrap(client.POST('/api/v1/zones/{zoneID}/storage-pools', {
        params: { path: { zoneID: resolvedZoneID } },
        body: {
          name: poolName.trim(),
          backend: poolBackend,
          shared: poolShared,
          backend_config: backendConfig,
          capacity_bytes: Math.max(1, poolCapacityGB) * 1024 * 1024 * 1024
        }
      }));
      createdStoragePoolID = created.id;
    } else if (id === 'template') {
      let tplID = createdTemplateID;
      if (!tplID) {
        const { template: created } = await unwrap(client.POST('/api/v1/templates', {
          body: {
            name: tplName.trim(),
            image_ref: tplImageRef.trim(),
            os_type: tplOsType.trim() || 'linux',
            format: tplFormat,
            architecture: tplArch,
            minimum_cpus: Math.max(1, tplMinCpus),
            minimum_memory_bytes: Math.max(128, tplMinMemMB) * 1024 * 1024,
            ...(tplSourceMode === 'url' && tplSourceUrl.trim() ? {
              source_url: tplSourceUrl.trim(),
              ...(tplSourceSha256.trim() ? { source_sha256: tplSourceSha256.trim() } : {})
            } : {})
          }
        }));
        tplID = created.id;
        createdTemplateID = tplID;
      }
      if (tplSourceMode === 'upload' && tplFile) {
        await upload(`/api/v1/templates/${encodeURIComponent(tplID)}/import`, tplFile, (loaded, total) => {
          uploadProgress = { loaded, total };
        });
      }
    } else if (id === 'sync') {
      await catalog.refresh();
      await catalog.selectScope({
        ...(resolvedProjectID ? { projectID: resolvedProjectID } : {}),
        ...(resolvedZoneID ? { zoneID: resolvedZoneID } : {})
      });
    }
  }

  async function runLaunch(retry = false) {
    if (!retry) {
      tasks = buildTasks();
      createdAccountID = '';
      createdProjectID = '';
      createdZoneID = '';
      createdProviderNetID = '';
      createdVPCID = '';
      createdStoragePoolID = '';
      createdTemplateID = '';
      issuedToken = '';
      issuedHostID = '';
      issuedHostName = '';
      issuedControllerFingerprint = '';
      uploadProgress = null;
    }
    error = '';
    launchState = 'running';

    for (let i = 0; i < tasks.length; i++) {
      if (tasks[i].status === 'done') continue;
      tasks[i].status = 'running';
      tasks[i].detail = undefined;
      try {
        await executeTask(tasks[i].id);
        tasks[i].status = 'done';
      } catch (e) {
        tasks[i].status = 'error';
        tasks[i].detail = message(e);
        launchState = 'error';
        return;
      }
    }

    launchState = 'done';
    notify('Initial setup completed');
  }

  function backToEdit() {
    launchState = 'review';
    error = '';
  }

  const summaryAccount = $derived(
    accountMode === 'existing'
      ? (accounts.find(a => a.id === existingAccountID)?.name ?? 'Selected account')
      : `${accountName.trim()} (new)`
  );
  const summaryProject = $derived(
    projectMode === 'existing'
      ? (projects.find(p => p.id === existingProjectID)?.name ?? 'Selected project')
      : `${projectName.trim()} (new)`
  );
  const summaryZone = $derived(
    zoneMode === 'existing'
      ? (zones.find(z => z.id === existingZoneID)?.name ?? 'Selected zone')
      : `${zoneName.trim()} (new)`
  );
</script>

<div class="wizard">
  <header class="wizard-header">
    <div>
      <button type="button" class="btn small" onclick={back}><ArrowLeft size={14}/> Back to Overview</button>
      <h1>Initial Setup Wizard</h1>
      <p class="subtitle">Configure your workspace, zone, networking, compute, and storage, then launch everything in one step.</p>
    </div>
  </header>

  <nav class="stepper" aria-label="Setup steps">
    {#each steps as s}
      <button
        type="button"
        class={['step-tab', { active: step === s.id, done: s.id < step || launchState === 'done' }]}
        disabled={s.id > step || launchState === 'running' || launchState === 'done'}
        onclick={() => jumpTo(s.id)}
      >
        <span class="step-num">
          {#if s.id < step || launchState === 'done'}<Check size={13}/>{:else}{s.id}{/if}
        </span>
        <s.icon size={15}/>
        <span>{s.title}</span>
      </button>
    {/each}
  </nav>

  {#if error}
    <div class="error" role="alert">{error}</div>
  {/if}

  <section class="panel step-card">
    {#if step === 1}
      <h2>1. Workspace (Account &amp; Project)</h2>
      <p class="hint">Select or name the account and project where your networks and workloads will live. Nothing is created until Review &amp; Launch.</p>

      <div class="two-col">
        <div class="subcard">
          <h3>Account</h3>
          {#if accounts.length > 0}
            <div class="mode-row">
              <label class="radio-row"><input type="radio" bind:group={accountMode} value="existing"/> Use existing</label>
              <label class="radio-row"><input type="radio" bind:group={accountMode} value="new"/> Create new</label>
            </div>
          {/if}
          {#if accountMode === 'existing' && accounts.length > 0}
            <label>Account
              <select class="input" bind:value={existingAccountID} onchange={() => {
                const match = projects.find(p => p.account_id === existingAccountID);
                if (match) { projectMode = 'existing'; existingProjectID = match.id; }
                else { projectMode = 'new'; existingProjectID = ''; }
              }}>
                {#each accounts as a}<option value={a.id}>{a.name}</option>{/each}
              </select>
            </label>
          {:else}
            <label>New account name
              <input class="input" type="text" bind:value={accountName} placeholder="acme-cloud"/>
            </label>
          {/if}
        </div>

        <div class="subcard">
          <h3>Project</h3>
          {#if accountMode === 'existing' && selectedAccountProjects.length > 0}
            <div class="mode-row">
              <label class="radio-row"><input type="radio" bind:group={projectMode} value="existing"/> Use existing</label>
              <label class="radio-row"><input type="radio" bind:group={projectMode} value="new"/> Create new</label>
            </div>
          {/if}
          {#if projectMode === 'existing' && selectedAccountProjects.length > 0}
            <label>Project
              <select class="input" bind:value={existingProjectID}>
                {#each selectedAccountProjects as p}<option value={p.id}>{p.name}</option>{/each}
              </select>
            </label>
          {:else}
            <label>New project name
              <input class="input" type="text" bind:value={projectName} placeholder="default"/>
            </label>
          {/if}
        </div>
      </div>

      <div class="callout">
        <div>
          <strong>Single Sign-On (OIDC)</strong>
          <p class="hint">Optional: configure Klock.id or another OIDC provider for team logins.</p>
        </div>
        <a class="btn small" href={scopedHref('/oidc-providers', scope)}>Configure SSO / OIDC</a>
      </div>

    {:else if step === 2}
      <h2>2. Zone Details</h2>
      <p class="hint">A zone is the top-level infrastructure boundary containing your hosts, storage pools, and provider networks.</p>

      <div class="subcard">
        {#if zones.length > 0}
          <div class="mode-row">
            <label class="radio-row"><input type="radio" bind:group={zoneMode} value="existing"/> Use existing zone</label>
            <label class="radio-row"><input type="radio" bind:group={zoneMode} value="new"/> Create new zone</label>
          </div>
        {/if}

        {#if zoneMode === 'existing' && zones.length > 0}
          <label>Zone
            <select class="input" bind:value={existingZoneID}>
              {#each zones as z}<option value={z.id}>{z.name}</option>{/each}
            </select>
          </label>
        {:else}
          <div class="form-grid">
            <label>Zone name
              <input class="input" type="text" bind:value={zoneName} placeholder="zone-1"/>
            </label>
            <label>Description
              <input class="input" type="text" bind:value={zoneDesc} placeholder="Primary compute zone"/>
            </label>
          </div>
        {/if}
      </div>

    {:else if step === 3}
      <h2>3. Networking</h2>
      <p class="hint">Configure your initial project network and optionally register an OVS provider uplink.</p>

      <div class="two-col">
        <div class="subcard">
          <label class="checkbox-row">
            <input type="checkbox" bind:checked={enableProjectNet}/>
            <strong>Create Project Network</strong>
          </label>
          {#if enableProjectNet}
            <div class="form-grid">
              <label>Network name <input class="input" type="text" bind:value={netName}/></label>
              <label>Network profile
                <select class="input" bind:value={netOfferingID}>
                  {#each networkOfferings as o}
                    <option value={o.id}>{o.name} ({o.topology})</option>
                  {/each}
                </select>
              </label>
              {#if selectedOffering?.topology === 'routed'}
                <label>VPC name <input class="input" type="text" bind:value={vpcName}/></label>
                <label>VPC CIDR <input class="input" type="text" bind:value={vpcCidr}/></label>
                <label>Subnet IPv4 CIDR <input class="input" type="text" bind:value={netCidr}/></label>
                <label>Subnet IPv4 Gateway <input class="input" type="text" bind:value={netGateway}/></label>
              {/if}
            </div>
          {:else}
            <p class="hint">Skipped — you can create project networks later under Networking.</p>
          {/if}
        </div>

        <div class="subcard">
          <label class="checkbox-row">
            <input type="checkbox" bind:checked={enableProviderNet}/>
            <strong>Register Provider Uplink (Optional)</strong>
          </label>
          {#if enableProviderNet}
            <div class="form-grid">
              <label>Name <input class="input" type="text" bind:value={provNetName}/></label>
              <label>Physical network <input class="input" type="text" bind:value={provPhysNet}/></label>
              <label>OVS bridge (for host snippet) <input class="input" type="text" bind:value={provBridge}/></label>
              <label>VLAN ID (0 = flat) <input class="input" type="number" min="0" max="4094" bind:value={provVlan}/></label>
              <label>MTU <input class="input" type="number" min="576" max="9216" bind:value={provMtu}/></label>
              <label>IPv4 CIDR (optional) <input class="input" type="text" bind:value={provCidr} placeholder="192.168.1.0/24"/></label>
              <label>IPv4 Gateway (optional) <input class="input" type="text" bind:value={provGateway} placeholder="192.168.1.1"/></label>
            </div>
          {:else}
            <p class="hint">Optional external/VLAN uplink for floating IPs and L2 bridge mappings.</p>
          {/if}
        </div>
      </div>

    {:else if step === 4}
      <h2>4. Compute Host &amp; Storage Pool</h2>
      <p class="hint">Register your first compute host (generates a one-time agent enrollment token) and storage pool.</p>

      <div class="two-col">
        <div class="subcard">
          <label class="checkbox-row">
            <input type="checkbox" bind:checked={enableHost}/>
            <strong>Register Compute Host</strong>
          </label>
          {#if enableHost}
            <div class="form-grid">
              <label>Host name <input class="input" type="text" bind:value={hostName} placeholder="node-1"/></label>
              <label>Management IP <input class="input" type="text" bind:value={hostMgmtAddr} placeholder="10.88.0.11"/></label>
            </div>
            <p class="hint">LatticeVE uses pull-based mTLS agent enrollment. The one-time token will be shown on Launch.</p>
          {:else}
            <p class="hint">Skipped — enroll hosts later via Infrastructure → Hosts.</p>
          {/if}
        </div>

        <div class="subcard">
          <label class="checkbox-row">
            <input type="checkbox" bind:checked={enableStorage}/>
            <strong>Register Storage Pool</strong>
          </label>
          {#if enableStorage}
            <div class="form-grid">
              <label>Pool name <input class="input" type="text" bind:value={poolName} placeholder="local-ssd"/></label>
              <label>Backend
                <select class="input" bind:value={poolBackend} onchange={() => {
                  poolShared = poolBackend === 'nfs' || poolBackend === 'ceph';
                  if (poolBackend === 'nfs' && poolMountPath === '/var/lib/latticeve/pools/local-ssd') {
                    poolMountPath = '/mnt/latticeve-nfs';
                  } else if (poolBackend === 'directory' && poolMountPath === '/mnt/latticeve-nfs') {
                    poolMountPath = '/var/lib/latticeve/pools/local-ssd';
                  }
                }}>
                  <option value="directory">directory (local disk)</option>
                  <option value="nfs">nfs (shared NFSv4)</option>
                  <option value="lvm">lvm</option>
                  <option value="ceph">ceph (RBD)</option>
                </select>
              </label>
              <label>Declared capacity (GiB) <input class="input" type="number" min="1" bind:value={poolCapacityGB}/></label>
              {#if poolBackend === 'directory'}
                <label>Host directory path <input class="input" type="text" bind:value={poolMountPath} placeholder="/var/lib/latticeve/pools/local-ssd"/></label>
              {:else if poolBackend === 'nfs'}
                <label>NFS server <input class="input" type="text" bind:value={nfsServer} placeholder="10.88.0.10"/></label>
                <label>NFS export path <input class="input" type="text" bind:value={nfsExportPath} placeholder="/export/latticeve"/></label>
                <label>Host mount path <input class="input" type="text" bind:value={poolMountPath} placeholder="/mnt/latticeve-nfs"/></label>
                <label>Mount options <input class="input" type="text" bind:value={nfsMountOptions} placeholder="nfsvers=4.2,hard,timeo=600"/></label>
              {:else if poolBackend === 'lvm'}
                <label>Volume group <input class="input" type="text" bind:value={lvmVG} placeholder="vg_latticeve"/></label>
                <label>Thin pool (optional) <input class="input" type="text" bind:value={lvmThinPool} placeholder="thinpool"/></label>
              {:else if poolBackend === 'ceph'}
                <label>Monitors <input class="input" type="text" bind:value={cephMonitors} placeholder="10.88.0.21:6789,10.88.0.22:6789"/></label>
                <label>RBD pool <input class="input" type="text" bind:value={cephPool} placeholder="latticeve"/></label>
                <label>Client user <input class="input" type="text" bind:value={cephUser} placeholder="latticeve"/></label>
                <label>Libvirt secret UUID (optional) <input class="input" type="text" bind:value={cephSecretUUID} placeholder="uuid"/></label>
                <label>CephX secret (optional, encrypted) <input class="input" type="password" bind:value={cephSecret} placeholder="Base64 CephX key"/></label>
              {/if}
            </div>
            {#if (poolBackend === 'directory' || poolBackend === 'lvm') && !hasComputeHost}
              <p class="error">Local {poolBackend} storage requires a compute host. Enable Register Compute Host on the left or switch to NFS/Ceph.</p>
            {:else if poolBackend === 'directory'}
              <p class="hint">Created automatically by <code>latticeve-agent</code> on startup.</p>
            {:else if poolBackend === 'nfs'}
              <p class="hint">Mount this NFSv4 export on each compute host before starting <code>latticeve-agent</code>.</p>
            {/if}
            <label class="checkbox-row">
              <input type="checkbox" bind:checked={poolShared}/> Shared across hosts in this zone
            </label>
          {:else}
            <p class="hint">Skipped — register storage pools later under Infrastructure → Storage pools.</p>
          {/if}
        </div>
      </div>

    {:else if step === 5}
      <h2>5. Boot Image (Optional)</h2>
      <p class="hint">Optionally register a raw VM image or Firecracker ext4 rootfs. Upload a file now or queue an asynchronous import from a public HTTPS URL.</p>

      <div class="subcard">
        <label class="checkbox-row">
          <input type="checkbox" bind:checked={enableTemplate}/>
          <strong>Register Boot Template</strong>
        </label>
        {#if enableTemplate}
          <div class="form-grid">
            <label>Template name <input class="input" type="text" bind:value={tplName}/></label>
            <label>Image ref <input class="input" type="text" bind:value={tplImageRef}/></label>
            <label>OS type <input class="input" type="text" bind:value={tplOsType}/></label>
            <label>Format
              <select class="input" bind:value={tplFormat}>
                <option value="raw">raw (Cloud / KVM)</option>
                <option value="firecracker_ext4">firecracker_ext4</option>
              </select>
            </label>
            <label>Architecture
              <select class="input" bind:value={tplArch}>
                <option value="amd64">amd64</option>
                <option value="arm64">arm64</option>
              </select>
            </label>
            <label>Min vCPUs <input class="input" type="number" min="1" bind:value={tplMinCpus}/></label>
            <label>Min memory (MiB) <input class="input" type="number" min="128" step="128" bind:value={tplMinMemMB}/></label>
          </div>
          <div class="mode-row">
            <label class="radio-row"><input type="radio" bind:group={tplSourceMode} value="upload"/> Upload a file now</label>
            <label class="radio-row"><input type="radio" bind:group={tplSourceMode} value="url"/> Import from HTTPS URL</label>
          </div>
          {#if tplSourceMode === 'upload'}
            <label>Image file (optional immediate upload)
              <input class="input file-input" type="file" onchange={(e) => { tplFile = e.currentTarget.files?.[0] ?? null; }}/>
            </label>
          {:else}
            <div class="form-grid">
              <label>Source URL (public HTTPS)
                <input class="input" type="url" bind:value={tplSourceUrl} placeholder="https://objects.example.com/images/almalinux-10.raw?X-Amz-Signature=..."/>
              </label>
              <label>Expected SHA-256 (optional)
                <input class="input" type="text" bind:value={tplSourceSha256} placeholder="64 hex characters"/>
              </label>
            </div>
            <p class="hint">The controller imports the image in the background, checks size/SSRF/checksum protections, and marks the template ready. Presigned URLs are supported.</p>
          {/if}
        {:else}
          <p class="hint">Skipped — you can register and upload templates anytime under Compute → Templates.</p>
        {/if}
      </div>

    {:else}
      <h2>6. Review &amp; Launch</h2>

      {#if launchState === 'review'}
        <p class="hint">Review your configuration below, then click <strong>Launch Setup</strong> to provision everything in sequence.</p>
        <div class="subcard">
          <div class="step-title-row">
            <h3>Controller Readiness Preflight</h3>
            <button type="button" class="btn small" onclick={() => void refreshReadiness()} disabled={readinessLoading}>
              <RefreshCw size={13} class={readinessLoading ? 'spin' : ''}/> Refresh
            </button>
          </div>
          {#if readinessError}
            <p class="task-error">{readinessError}</p>
          {/if}
          {#if readiness}
            <div class="check-list">
              {#each readiness.checks as check}
                <div class="check-row">
                  <span class={['check-icon', check.status]}>
                    {#if check.status === 'ok'}<CircleCheck size={15}/>{:else}<CircleAlert size={15}/>{/if}
                  </span>
                  <div>
                    <strong>{check.label}</strong>{#if check.required}<span class="hint"> · required</span>{/if}
                    {#if check.message}<p class="hint">{check.message}</p>{/if}
                  </div>
                </div>
              {/each}
            </div>
            {#if !readiness.ready}
              <p class="task-error">Resolve failed required checks before launching.</p>
            {:else}
              <p class="hint">All required controller checks passed.</p>
            {/if}
          {:else if !readinessError}
            <p class="hint"><LoaderCircle size={13} class="spin"/> Running preflight checks…</p>
          {/if}
        </div>
        <table class="summary-table">
          <tbody>
            <tr><th>Account</th><td>{summaryAccount}</td></tr>
            <tr><th>Project</th><td>{summaryProject}</td></tr>
            <tr><th>Zone</th><td>{summaryZone}</td></tr>
            <tr><th>Project Network</th><td>{enableProjectNet ? `${netName.trim()} (${selectedOffering?.name ?? 'profile'})` : 'Skipped'}</td></tr>
            <tr><th>Provider Network</th><td>{enableProviderNet ? `${provNetName.trim()} (${provPhysNet.trim()}, VLAN ${provVlan})` : 'Skipped'}</td></tr>
            <tr><th>Compute Host</th><td>{enableHost ? `${hostName.trim()} (${hostMgmtAddr.trim()})` : 'Skipped'}</td></tr>
            <tr><th>Storage Pool</th><td>{enableStorage ? `${poolName.trim()} (${poolBackend}, ${poolCapacityGB} GiB)` : 'Skipped'}</td></tr>
            <tr><th>Boot Template</th><td>{enableTemplate ? `${tplName.trim()} (${tplFormat}${tplSourceMode === 'url' && tplSourceUrl.trim() ? ', URL import' : tplFile ? `, + ${tplFile.name}` : ''})` : 'Skipped'}</td></tr>
          </tbody>
        </table>
      {:else}
        <div class="launch-checklist">
          {#each tasks as t}
            <div class={['task-row', t.status]}>
              <span class="task-icon">
                {#if t.status === 'done'}
                  <CircleCheck size={16}/>
                {:else if t.status === 'running'}
                  <LoaderCircle size={16} class="spin"/>
                {:else if t.status === 'error'}
                  <CircleAlert size={16}/>
                {:else}
                  <span class="pending-dot"></span>
                {/if}
              </span>
              <div class="task-body">
                <strong>{t.label}</strong>
                {#if t.id === 'template' && t.status === 'running' && uploadProgress}
                  <span class="hint">Uploading: {bytes(uploadProgress.loaded)} / {bytes(uploadProgress.total)}</span>
                {/if}
                {#if t.detail}
                  <span class="task-error">{t.detail}</span>
                {/if}
              </div>
            </div>
          {/each}
        </div>

        {#if launchState === 'done'}
          <div class="success-banner">
            {#if deployReady}<CircleCheck size={18}/>{:else}<LoaderCircle size={18} class="spin"/>{/if}
            <div>
              <strong>{deployReady ? 'Zone & workspace setup complete' : 'Waiting for compute host and storage agent'}</strong>
              <p class="hint">{deployReady
                ? 'Your host, storage pool, and workspace inventory are ready.'
                : 'Run the bootstrap command below. This page polls until the host reports KVM with a fresh heartbeat and the storage pool reports available capacity.'}</p>
            </div>
          </div>

          {#if issuedToken || enableStorage || enableProviderNet}
            <div class="subcard">
              <div class="step-title-row">
                <h3>Run on your Compute Host</h3>
                {#if polling}<span class="poll-pill"><LoaderCircle size={13} class="spin"/> Polling host, storage &amp; readiness every 5s</span>{/if}
              </div>

              <div class="check-list">
                {#if enableHost}
                  <div class="check-row">
                    <span class={['check-icon', hostGreen ? 'ok' : 'warning']}>{#if hostGreen}<CircleCheck size={15}/>{:else}<LoaderCircle size={15} class="spin"/>{/if}</span>
                    <div>
                      <strong>Host {issuedHost?.name || issuedHostName || hostName}</strong>
                      <p class="hint">{hostGreen
                        ? 'enabled with KVM and a fresh heartbeat'
                        : issuedHost
                          ? `waiting for agent heartbeat/KVM (state ${issuedHost.state}, ${issuedHost.cpus} vCPU, ${bytes(issuedHost.memory_bytes)}, KVM ${issuedHost.kvm_available ? 'available' : 'unavailable'})`
                          : 'waiting for agent bootstrap'}</p>
                    </div>
                  </div>
                {/if}
                {#if enableStorage}
                  <div class="check-row">
                    <span class={['check-icon', storageGreen ? 'ok' : 'warning']}>{#if storageGreen}<CircleCheck size={15}/>{:else}<LoaderCircle size={15} class="spin"/>{/if}</span>
                    <div>
                      <strong>Storage pool {issuedPool?.name || poolName}</strong>
                      <p class="hint">{storageGreen
                        ? `enabled with ${bytes(issuedPool?.available_bytes ?? 0)} available`
                        : issuedPool
                          ? `waiting for host agent storage report (state ${issuedPool.state})`
                          : 'waiting for agent storage report'}</p>
                    </div>
                  </div>
                {/if}
                {#if enableTemplate && tplSourceMode === 'url'}
                  <div class="check-row">
                    <span class={['check-icon', issuedTemplate?.state === 'ready' ? 'ok' : templateError ? 'error' : 'warning']}>
                      {#if issuedTemplate?.state === 'ready'}<CircleCheck size={15}/>{:else if templateError}<CircleAlert size={15}/>{:else}<LoaderCircle size={15} class="spin"/>{/if}
                    </span>
                    <div>
                      <strong>Template {tplName}</strong>
                      <p class="hint">{issuedTemplate?.state === 'ready' ? 'URL import verified and ready' : templateError || 'importing from source URL…'}</p>
                    </div>
                  </div>
                {/if}
              </div>

              {#if issuedToken}
                <div class="snippet-box">
                  <div class="snippet-head">
                    <strong>Bootstrap {issuedHostName} (one-time token expires in 15 min)</strong>
                    <Copy value={enrollSnippet}/>
                  </div>
                  <p class="hint">Run as root on the host. The agent verifies the controller fingerprint, enrolls over mTLS, writes /etc/latticeve/agent.env (mode 0600), and starts latticeve-agent.service.</p>
                  <pre>{enrollSnippet}</pre>
                </div>
              {/if}

              {#if enableStorage && poolBackend === 'nfs'}
                <div class="snippet-box">
                  <div class="snippet-head">
                    <strong>Mount NFSv4 export on each host</strong>
                    <Copy value={nfsMountSnippet}/>
                  </div>
                  <pre>{nfsMountSnippet}</pre>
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

              {#if zonePools.length > 0}
                <table class="mini-table">
                  <thead><tr><th>Storage Pool</th><th>Backend</th><th>State</th><th>Capacity</th></tr></thead>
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
          {/if}
        {/if}
      {/if}
    {/if}
  </section>

  <footer class="wizard-footer">
    {#if step < 6}
      <button type="button" class="btn" disabled={step === 1} onclick={() => { error = ''; step -= 1; }}>
        <ArrowLeft size={14}/> Previous
      </button>
      <button type="button" class="btn primary" onclick={nextStep}>
        Next <ArrowRight size={14}/>
      </button>
    {:else if launchState === 'review'}
      <button type="button" class="btn" onclick={() => { error = ''; step -= 1; }}>
        <ArrowLeft size={14}/> Previous
      </button>
      <button type="button" class="btn primary" onclick={() => runLaunch(false)} disabled={readiness !== null && !readiness.ready}>
        <Rocket size={14}/> Launch Setup
      </button>
    {:else if launchState === 'running'}
      <span></span>
      <button type="button" class="btn primary" disabled>
        <LoaderCircle size={14} class="spin"/> Launching…
      </button>
    {:else if launchState === 'error'}
      <button type="button" class="btn" onclick={backToEdit}>
        <ArrowLeft size={14}/> Back to Edit
      </button>
      <button type="button" class="btn primary" onclick={() => runLaunch(true)}>
        Retry Failed Step
      </button>
    {:else}
      <button type="button" class="btn" onclick={back}>
        Go to Overview
      </button>
      {#if deployReady}
        <a class="btn primary" href={scopedHref('/vms/new', catalog.scope)}>
          <CircleCheck size={14}/> Deploy Instance
        </a>
      {:else}
        <button type="button" class="btn primary" disabled>
          <LoaderCircle size={14} class="spin"/> Waiting for host/storage…
        </button>
      {/if}
    {/if}
  </footer>
</div>

<style>
  .wizard { max-width: 980px; margin: 0 auto; display: flex; flex-direction: column; gap: 1rem; }
  .wizard-header h1 { margin: 0.4rem 0 0.25rem; font-size: 1.4rem; color: var(--fg); }
  .subtitle, .hint { margin: 0; color: var(--muted); font-size: 0.875rem; }
  .stepper { display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 0.5rem; }
  .step-tab {
    display: flex; align-items: center; gap: 0.45rem; padding: 0.6rem 0.75rem;
    border: 1px solid var(--line); border-radius: 6px; background: var(--panel);
    color: var(--muted); cursor: pointer; font-size: 0.82rem; text-align: left;
  }
  .step-tab.active { border-color: var(--accent); color: var(--fg); font-weight: 600; }
  .step-tab.done .step-num { background: var(--success); color: #fff; border-color: var(--success); }
  .step-tab:disabled { opacity: 0.5; cursor: not-allowed; }
  .step-num {
    width: 20px; height: 20px; border-radius: 999px; border: 1px solid var(--border-strong);
    display: inline-flex; align-items: center; justify-content: center; font-size: 0.75rem; flex-shrink: 0;
  }
  .step-card { padding: 1.25rem; display: flex; flex-direction: column; gap: 1rem; }
  .step-card h2 { margin: 0; font-size: 1.1rem; color: var(--fg); }
  .step-title-row { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; flex-wrap: wrap; }
  .poll-pill {
    display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.78rem;
    padding: 0.25rem 0.6rem; border-radius: 999px; border: 1px solid var(--line); color: var(--muted);
  }
  .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 0.85rem; }
  .subcard {
    border: 1px solid var(--line); border-radius: 6px; padding: 0.95rem;
    display: flex; flex-direction: column; gap: 0.7rem; background: var(--raised);
  }
  .subcard h3 { margin: 0; font-size: 0.95rem; color: var(--fg); }
  .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 0.65rem; }
  label { display: flex; flex-direction: column; gap: 0.3rem; font-size: 0.82rem; color: var(--soft); }
  .mode-row { display: flex; gap: 1rem; flex-wrap: wrap; }
  .radio-row, .checkbox-row { flex-direction: row; align-items: center; gap: 0.5rem; color: var(--fg); cursor: pointer; }
  .file-input { padding: 0.35rem; }
  .callout {
    display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap;
    border: 1px solid var(--line); border-radius: 6px; padding: 0.9rem; background: var(--raised);
  }
  .summary-table, .mini-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  .summary-table th { width: 190px; text-align: left; color: var(--muted); font-weight: 500; padding: 0.55rem 0.6rem; border-bottom: 1px solid var(--line); }
  .summary-table td { padding: 0.55rem 0.6rem; border-bottom: 1px solid var(--line); color: var(--fg); }
  .mini-table th, .mini-table td { text-align: left; padding: 0.45rem 0.5rem; border-bottom: 1px solid var(--line); }
  .launch-checklist { display: flex; flex-direction: column; gap: 0.55rem; }
  .task-row {
    display: flex; align-items: flex-start; gap: 0.65rem; padding: 0.65rem 0.85rem;
    border: 1px solid var(--line); border-radius: 6px; background: var(--raised);
  }
  .task-row.done { border-color: color-mix(in srgb, var(--success) 40%, var(--line)); }
  .task-row.error { border-color: color-mix(in srgb, var(--danger) 50%, var(--line)); }
  .task-icon { display: inline-flex; align-items: center; margin-top: 2px; color: var(--muted); }
  .task-row.done .task-icon { color: var(--success); }
  .task-row.running .task-icon { color: var(--accent); }
  .task-row.error .task-icon { color: var(--danger); }
  .pending-dot { width: 10px; height: 10px; margin: 3px; border-radius: 999px; background: var(--border-strong); display: inline-block; }
  .task-body { display: flex; flex-direction: column; gap: 0.2rem; font-size: 0.875rem; }
  .task-error { color: var(--danger); font-size: 0.82rem; }
  .success-banner {
    display: flex; align-items: center; gap: 0.75rem; padding: 0.85rem 1rem; border-radius: 6px;
    border: 1px solid color-mix(in srgb, var(--success) 45%, var(--line));
    background: color-mix(in srgb, var(--success) 8%, var(--panel)); color: var(--success);
  }
  .success-banner strong { color: var(--fg); }
  .check-list { display: flex; flex-direction: column; gap: 0.5rem; }
  .check-row { display: flex; align-items: flex-start; gap: 0.6rem; font-size: 0.85rem; }
  .check-row > div { display: flex; flex-direction: column; gap: 0.1rem; }
  .check-icon { display: inline-flex; margin-top: 1px; color: var(--muted); }
  .check-icon.ok { color: var(--success); }
  .check-icon.warning { color: var(--warning); }
  .check-icon.error { color: var(--danger); }
  .snippet-box { border: 1px solid var(--line); border-radius: 6px; padding: 0.75rem; background: var(--panel); }
  .snippet-head { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; font-size: 0.82rem; }
  pre { margin: 0; overflow-x: auto; font-size: 0.8rem; line-height: 1.45; }
  .wizard-footer { display: flex; justify-content: space-between; align-items: center; gap: 0.75rem; }
  :global(.spin) { animation: spin 1s linear infinite; }
  @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
</style>
