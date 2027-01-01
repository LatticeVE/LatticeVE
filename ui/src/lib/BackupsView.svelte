<script lang="ts">
  import { LoaderCircle, Play, Plus, RotateCcw, Trash2, X } from '@lucide/svelte';
  import { Dialog } from 'bits-ui';
  import type { Client } from './api';
  import { unwrap } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { bytes, time, title } from './model';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type Backup = components['schemas']['Backup'];
  type BackupPolicy = components['schemas']['BackupPolicy'];
  type BackupTarget = components['schemas']['BackupTarget'];
  type Host = components['schemas']['Host'];
  type StoragePool = components['schemas']['StoragePool'];

  let { catalog, client, notify, openCreate = $bindable(false) }: {
    catalog: Catalog;
    client: Client;
    notify: (msg: string) => void;
    openCreate?: boolean;
  } = $props();

  let activeTab = $state<'backups' | 'policies'>('backups');
  let policies = $state<BackupPolicy[]>([]);
  let policiesLoading = $state(false);
  let policiesError = $state('');
  let loadedProjectID = $state('');

  const projectID = $derived(catalog.scope.projectID);
  const backups = $derived((catalog.data.backups ?? []) as Backup[]);
  const targets = $derived((catalog.data['backup-targets'] ?? []) as BackupTarget[]);
  // System viewers receive the full target catalog. Project users cannot list
  // backup targets, so offer the default plus target IDs already referenced by
  // this project's backups and policies (which the API accepts by ID).
  const targetOptions = $derived.by(() => {
    if (targets.length) {
      return targets.filter(t => t.enabled).map(t => ({ id: t.id, label: `${t.name} (${t.kind.toUpperCase()})` }));
    }
    const known = new Set<string>();
    for (const backup of backups) if (backup.backup_target_id) known.add(backup.backup_target_id);
    for (const policy of policies) if (policy.backup_target_id) known.add(policy.backup_target_id);
    return [...known].map(id => ({ id, label: targetName(id) }));
  });
  const zones = $derived(catalog.data.zones ?? []);
  const vms = $derived(catalog.data.vms ?? []);
  const volumes = $derived(catalog.data.volumes ?? []);
  const clusters = $derived(catalog.data.clusters ?? []);
  const networks = $derived(catalog.data.networks ?? []);
  const instanceTypes = $derived(catalog.data['instance-types'] ?? []);

  // Create backup modal
  let backupModalOpen = $state(false);
  let backupBusy = $state(false);
  let backupError = $state('');
  let backupName = $state('');
  let backupSourceType = $state<'vm' | 'volume' | 'k3s_cluster'>('vm');
  let backupSourceID = $state('');
  let backupTargetID = $state('');
  let backupQuiesce = $state(false);

  // Create policy modal
  let policyModalOpen = $state(false);
  let policyBusy = $state(false);
  let policyError = $state('');
  let policyName = $state('');
  let policySourceType = $state<'vm' | 'volume' | 'k3s_cluster'>('vm');
  let policySourceID = $state('');
  let policyTargetID = $state('');
  let policyIntervalMinutes = $state(1440);
  let policyRetentionCount = $state(7);
  let policyRetentionDays = $state(0);
  let policyQuiesce = $state(false);
  let policyEnabled = $state(true);
  let policyActionBusyID = $state('');

  // Restore modal (cross-host / cross-zone)
  let restoreModalOpen = $state(false);
  let restoreTarget = $state<Backup | undefined>();
  let restoreBusy = $state(false);
  let restoreError = $state('');
  let restoreName = $state('');
  let restoreZoneID = $state('');
  let restoreHostID = $state('');
  let restorePoolID = $state('');
  let restoreNetworkID = $state('');
  let restoreOfferingID = $state('');
  let restoreHosts = $state<Host[]>([]);
  let restorePools = $state<StoragePool[]>([]);
  let restoreZoneLoading = $state(false);

  let deletingBackupID = $state('');

  $effect(() => {
    if (projectID && projectID !== loadedProjectID) {
      loadedProjectID = projectID;
      void loadPolicies(projectID);
    } else if (!projectID) {
      loadedProjectID = '';
      policies = [];
    }
  });

  $effect(() => {
    if (openCreate) {
      openCreate = false;
      if (activeTab === 'policies') openNewPolicy();
      else openNewBackup();
    }
  });

  $effect(() => {
    if (restoreModalOpen && restoreZoneID) {
      void loadZonePlacement(restoreZoneID);
    } else if (!restoreZoneID) {
      restoreHosts = [];
      restorePools = [];
    }
  });

  function sourcesFor(kind: 'vm' | 'volume' | 'k3s_cluster') {
    if (kind === 'vm') return vms;
    if (kind === 'volume') return volumes;
    return clusters;
  }

  function targetName(id: string) {
    return targets.find(t => t.id === id)?.name ?? (id ? `${id.slice(0, 8)}…` : 'Default');
  }

  function sourceLabel(sourceType: string, sourceID: string, sourceName?: string) {
    if (sourceName) return sourceName;
    const list = sourceType === 'vm' ? vms : sourceType === 'volume' ? volumes : clusters;
    const match = list.find(item => item.id === sourceID);
    return match?.name ?? (sourceID ? `${sourceID.slice(0, 8)}…` : '—');
  }

  function formatInterval(minutes: number) {
    if (minutes % 1440 === 0) {
      const days = minutes / 1440;
      return days === 1 ? 'Daily' : `Every ${days}d`;
    }
    if (minutes % 60 === 0) {
      const hours = minutes / 60;
      return hours === 1 ? 'Hourly' : `Every ${hours}h`;
    }
    return `Every ${minutes}m`;
  }

  function defaultTargetID() {
    return targets.find(t => t.enabled && t.is_default)?.id ?? targets.find(t => t.enabled)?.id ?? '';
  }

  async function loadPolicies(pid = projectID) {
    if (!pid) return;
    policiesLoading = true;
    policiesError = '';
    try {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/backup-policies', {
        params: { path: { projectID: pid } }
      }));
      if (pid === projectID) policies = res.backup_policies;
    } catch (err) {
      if (pid === projectID) policiesError = message(err);
    } finally {
      if (pid === projectID) policiesLoading = false;
    }
  }

  async function loadZonePlacement(zoneID: string) {
    restoreZoneLoading = true;
    restoreHosts = [];
    restorePools = [];
    try {
      const [hostsRes, poolsRes] = await Promise.allSettled([
        unwrap(client.GET('/api/v1/zones/{zoneID}/hosts', { params: { path: { zoneID } } })),
        unwrap(client.GET('/api/v1/zones/{zoneID}/storage-pools', { params: { path: { zoneID } } }))
      ]);
      if (zoneID !== restoreZoneID) return;
      if (hostsRes.status === 'fulfilled') restoreHosts = hostsRes.value.hosts;
      if (poolsRes.status === 'fulfilled') restorePools = poolsRes.value.storage_pools;
    } finally {
      if (zoneID === restoreZoneID) restoreZoneLoading = false;
    }
  }

  function openNewBackup() {
    backupError = '';
    backupName = '';
    backupSourceType = 'vm';
    backupSourceID = vms[0]?.id ?? '';
    backupTargetID = defaultTargetID();
    backupQuiesce = false;
    backupModalOpen = true;
  }

  function openNewPolicy() {
    policyError = '';
    policyName = '';
    policySourceType = 'vm';
    policySourceID = vms[0]?.id ?? '';
    policyTargetID = defaultTargetID();
    policyIntervalMinutes = 1440;
    policyRetentionCount = 7;
    policyRetentionDays = 0;
    policyQuiesce = false;
    policyEnabled = true;
    policyModalOpen = true;
  }

  function openRestore(backup: Backup) {
    restoreTarget = backup;
    restoreError = '';
    restoreName = `${backup.name}-restored`;
    restoreZoneID = backup.source_zone_id || catalog.scope.zoneID || zones[0]?.id || '';
    restoreHostID = '';
    restorePoolID = '';
    restoreNetworkID = networks.find(n => n.zone_id === restoreZoneID)?.id ?? networks[0]?.id ?? '';
    restoreOfferingID = instanceTypes[0]?.id ?? '';
    restoreModalOpen = true;
  }

  async function submitCreateBackup(e: SubmitEvent) {
    e.preventDefault();
    if (!projectID || backupBusy || !backupSourceID) return;
    backupBusy = true;
    backupError = '';
    try {
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/backups', {
        params: { path: { projectID } },
        body: {
          source_type: backupSourceType,
          source_id: backupSourceID,
          ...(backupName.trim() ? { name: backupName.trim() } : {}),
          ...(backupTargetID ? { backup_target_id: backupTargetID } : {}),
          quiesce: backupQuiesce
        }
      }));
      backupModalOpen = false;
      notify(`Backup "${res.backup.name}" ${res.backup.state === 'ready' ? 'completed' : 'queued'}.`);
      await catalog.refresh();
    } catch (err) {
      backupError = message(err);
    } finally {
      backupBusy = false;
    }
  }

  async function submitCreatePolicy(e: SubmitEvent) {
    e.preventDefault();
    if (!projectID || policyBusy || !policySourceID) return;
    policyBusy = true;
    policyError = '';
    try {
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/backup-policies', {
        params: { path: { projectID } },
        body: {
          name: policyName.trim(),
          source_type: policySourceType,
          source_id: policySourceID,
          ...(policyTargetID ? { backup_target_id: policyTargetID } : {}),
          interval_minutes: Number(policyIntervalMinutes),
          retention_count: Number(policyRetentionCount),
          retention_days: Number(policyRetentionDays),
          quiesce: policyQuiesce,
          enabled: policyEnabled
        }
      }));
      policyModalOpen = false;
      notify(`Created backup policy "${res.backup_policy.name}".`);
      await loadPolicies();
    } catch (err) {
      policyError = message(err);
    } finally {
      policyBusy = false;
    }
  }

  async function togglePolicy(policy: BackupPolicy) {
    if (!projectID || policyActionBusyID) return;
    policyActionBusyID = policy.id;
    try {
      const next = !policy.enabled;
      await unwrap(client.PATCH('/api/v1/projects/{projectID}/backup-policies/{policyID}', {
        params: { path: { projectID, policyID: policy.id } },
        body: { enabled: next }
      }));
      notify(`Policy "${policy.name}" ${next ? 'enabled' : 'disabled'}.`);
      await loadPolicies();
    } catch (err) {
      notify(message(err));
    } finally {
      policyActionBusyID = '';
    }
  }

  async function runPolicyNow(policy: BackupPolicy) {
    if (!projectID || policyActionBusyID) return;
    policyActionBusyID = policy.id;
    try {
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/backup-policies/{policyID}/run', {
        params: { path: { projectID, policyID: policy.id } }
      }));
      notify(`Triggered backup "${res.backup.name}" from policy "${policy.name}".`);
      activeTab = 'backups';
      await Promise.all([catalog.refresh(), loadPolicies()]);
    } catch (err) {
      notify(message(err));
    } finally {
      policyActionBusyID = '';
    }
  }

  async function deletePolicy(policy: BackupPolicy) {
    if (!projectID || policyActionBusyID || !window.confirm(`Delete backup policy "${policy.name}"? Existing backups are kept.`)) return;
    policyActionBusyID = policy.id;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/backup-policies/{policyID}', {
        params: { path: { projectID, policyID: policy.id } }
      }));
      notify(`Deleted backup policy "${policy.name}".`);
      await loadPolicies();
    } catch (err) {
      notify(message(err));
    } finally {
      policyActionBusyID = '';
    }
  }

  async function submitRestore(e: SubmitEvent) {
    e.preventDefault();
    if (!projectID || !restoreTarget || restoreBusy) return;
    restoreBusy = true;
    restoreError = '';
    try {
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/backups/{backupID}/restore', {
        params: { path: { projectID, backupID: restoreTarget.id } },
        body: {
          name: restoreName.trim(),
          ...(restoreZoneID ? { zone_id: restoreZoneID } : {}),
          ...(restoreHostID ? { host_id: restoreHostID } : {}),
          ...(restorePoolID ? { storage_pool_id: restorePoolID } : {}),
          ...(restoreTarget.source_type === 'vm' && restoreNetworkID ? { network_id: restoreNetworkID } : {}),
          ...(restoreTarget.source_type === 'vm' && restoreOfferingID ? { offering_id: restoreOfferingID } : {})
        }
      }));
      restoreModalOpen = false;
      if (res.job_id) catalog.track(projectID, res.job_id);
      notify(`Restore of "${restoreTarget.name}" queued as "${restoreName.trim()}".`);
      await catalog.refresh();
    } catch (err) {
      restoreError = message(err);
    } finally {
      restoreBusy = false;
    }
  }

  async function deleteBackup(backup: Backup) {
    if (!projectID || deletingBackupID || !window.confirm(`Delete backup "${backup.name}" and its off-cluster artifact?`)) return;
    deletingBackupID = backup.id;
    try {
      const res = await unwrap(client.DELETE('/api/v1/projects/{projectID}/backups/{backupID}', {
        params: { path: { projectID, backupID: backup.id } }
      }));
      notify(`Backup "${backup.name}" ${res.backup.state === 'deleted' ? 'deleted' : 'marked for deletion'}.`);
      await catalog.refresh();
    } catch (err) {
      notify(message(err));
    } finally {
      deletingBackupID = '';
    }
  }
</script>

<div class="stack gap-4">
  <nav class="access-tabs" aria-label="Backup sections">
    <button type="button" class={['access-tab', { active: activeTab === 'backups' }]} onclick={() => activeTab = 'backups'}>
      Backups <span class="tab-count">{backups.length}</span>
    </button>
    <button type="button" class={['access-tab', { active: activeTab === 'policies' }]} onclick={() => activeTab = 'policies'}>
      Policies <span class="tab-count">{policies.length}</span>
    </button>
  </nav>

  {#if activeTab === 'backups'}
    <p class="text-xs muted">Off-cluster backups of VM root disks, data volumes, and K3s etcd snapshots. Ready VM and volume backups can be restored onto any host or zone.</p>

    {#if catalog.errors.backups}
      <div class="error" role="alert">{catalog.errors.backups}</div>
    {/if}

    {#if backups.length === 0}
      <div class="panel p-8 text-center stack justify-items-center gap-2">
        <p class="font-medium">No backups in this project</p>
        <p class="text-xs muted">Create an on-demand backup or configure a scheduled backup policy.</p>
        <div class="row gap-2 mt-2">
          <button class="btn primary" type="button" onclick={openNewBackup}><Plus size={14} />Create backup</button>
          <button class="btn" type="button" onclick={() => { activeTab = 'policies'; openNewPolicy(); }}>New policy</button>
        </div>
      </div>
    {:else}
      <div class="panel overflow-x-auto">
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-border text-left text-xs muted">
              <th class="p-3">Name</th>
              <th class="p-3">State</th>
              <th class="p-3">Source</th>
              <th class="p-3">Target</th>
              <th class="p-3">Size</th>
              <th class="p-3">Created</th>
              <th class="p-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each backups as backup (backup.id)}
              <tr class="border-b border-border last:border-b-0">
                <td class="p-3">
                  <div class="font-medium">{backup.name}</div>
                  {#if backup.error}<div class="text-xs text-error mt-0.5">{backup.error}</div>{/if}
                </td>
                <td class="p-3"><Badge value={backup.state} /></td>
                <td class="p-3">
                  <div class="row gap-1.5 flex-wrap">
                    <span class="badge">{backup.source_type === 'vm' ? 'VM' : backup.source_type === 'k3s_cluster' ? 'K3s' : title(backup.source_type)}</span>
                    <span class="text-xs">{sourceLabel(backup.source_type, backup.source_id, backup.source_name)}</span>
                  </div>
                </td>
                <td class="p-3 text-xs mono muted">{targetName(backup.backup_target_id)}</td>
                <td class="p-3 text-xs mono">{backup.size_bytes > 0 ? bytes(backup.size_bytes) : '—'}</td>
                <td class="p-3 text-xs muted">{time(backup.created_at)}</td>
                <td class="p-3">
                  <div class="row justify-end gap-1">
                    {#if backup.state === 'ready' && (backup.source_type === 'vm' || backup.source_type === 'volume')}
                      <button class="btn small" type="button" onclick={() => openRestore(backup)}>
                        <RotateCcw size={13} />Restore
                      </button>
                    {/if}
                    {#if backup.state !== 'deleting' && backup.state !== 'deleted'}
                      <button class="btn small danger" type="button" disabled={deletingBackupID === backup.id} onclick={() => void deleteBackup(backup)}>
                        {#if deletingBackupID === backup.id}<LoaderCircle size={13} class="animate-spin" />{:else}<Trash2 size={13} />{/if}
                        Delete
                      </button>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {:else}
    <div class="row justify-between flex-wrap gap-2">
      <p class="text-xs muted">Scheduled policies automatically snapshot and upload backups to your off-cluster targets and prune old snapshots by count or age.</p>
      <button class="btn primary small" type="button" onclick={openNewPolicy}><Plus size={14} />Create policy</button>
    </div>

    {#if policiesError}
      <div class="error" role="alert">{policiesError}</div>
    {/if}

    {#if policiesLoading && policies.length === 0}
      <div class="panel row p-8 justify-center muted" role="status"><LoaderCircle size={16} class="animate-spin" />Loading policies…</div>
    {:else if policies.length === 0}
      <div class="panel p-8 text-center stack justify-items-center gap-2">
        <p class="font-medium">No backup policies configured</p>
        <p class="text-xs muted">Schedule recurring backups for instances, data volumes, or K3s clusters.</p>
        <button class="btn primary mt-2" type="button" onclick={openNewPolicy}><Plus size={14} />Create policy</button>
      </div>
    {:else}
      <div class="stack gap-3">
        {#each policies as policy (policy.id)}
          <div class="panel p-4 stack gap-2">
            <div class="row justify-between flex-wrap gap-2">
              <div class="row gap-2 flex-wrap">
                <span class="font-medium">{policy.name}</span>
                <Badge value={policy.enabled ? 'enabled' : 'disabled'} />
                <span class="badge">{formatInterval(policy.interval_minutes)}</span>
                <span class="badge">{policy.source_type === 'vm' ? 'VM' : policy.source_type === 'k3s_cluster' ? 'K3s' : title(policy.source_type)}</span>
              </div>
              <div class="row gap-1">
                <button class="btn small" type="button" disabled={policyActionBusyID === policy.id} onclick={() => void runPolicyNow(policy)}>
                  {#if policyActionBusyID === policy.id}<LoaderCircle size={13} class="animate-spin" />{:else}<Play size={13} />{/if}
                  Run now
                </button>
                <button class="btn small" type="button" disabled={policyActionBusyID === policy.id} onclick={() => void togglePolicy(policy)}>
                  {policy.enabled ? 'Disable' : 'Enable'}
                </button>
                <button class="btn small danger" type="button" disabled={policyActionBusyID === policy.id} onclick={() => void deletePolicy(policy)}>
                  <Trash2 size={13} />Delete
                </button>
              </div>
            </div>
            <div class="row flex-wrap gap-4 text-xs muted">
              <span>Resource: <strong class="text-ink">{sourceLabel(policy.source_type, policy.source_id)}</strong></span>
              <span>Target: <code class="mono text-ink">{targetName(policy.backup_target_id)}</code></span>
              <span>Retention: <strong class="text-ink">{policy.retention_count}</strong> backups{policy.retention_days > 0 ? ` / ${policy.retention_days}d` : ''}</span>
              {#if policy.quiesce}<span>Quiesce: <strong class="text-ink">Yes</strong></span>{/if}
              <span>Next run: <strong class="text-ink">{time(policy.next_run_at)}</strong></span>
              {#if policy.last_run_at}<span>Last run: <strong class="text-ink">{time(policy.last_run_at)}</strong></span>{/if}
            </div>
            {#if policy.last_error}
              <p class="text-xs text-error">Last error: {policy.last_error}</p>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  {/if}
</div>

<!-- Create backup modal -->
<Dialog.Root bind:open={backupModalOpen}>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 bg-black/40 z-40" />
    <Dialog.Content class="dialog-panel z-50">
      <div class="row justify-between mb-3">
        <Dialog.Title class="font-semibold">Create backup</Dialog.Title>
        <Dialog.Close class="btn icon"><X size={16} /></Dialog.Close>
      </div>
      {#if backupError}<div class="error mb-3" role="alert">{backupError}</div>{/if}
      <form class="stack gap-3" onsubmit={submitCreateBackup}>
        <label class="stack gap-1 text-xs">
          <span>Backup name (optional)</span>
          <input class="input" maxlength="128" bind:value={backupName} placeholder="auto-generated if blank" />
        </label>
        <div class="row gap-3">
          <label class="stack gap-1 text-xs flex-1">
            <span>Source type</span>
            <select class="input" bind:value={backupSourceType} onchange={() => backupSourceID = sourcesFor(backupSourceType)[0]?.id ?? ''}>
              <option value="vm">Instance (VM)</option>
              <option value="volume">Data volume</option>
              <option value="k3s_cluster">K3s cluster (etcd snapshot)</option>
            </select>
          </label>
          <label class="stack gap-1 text-xs flex-1">
            <span>Resource</span>
            <select class="input" required bind:value={backupSourceID}>
              <option value="" disabled>Select resource…</option>
              {#each sourcesFor(backupSourceType) as item (item.id)}
                <option value={item.id}>{item.name}</option>
              {/each}
            </select>
          </label>
        </div>
        <label class="stack gap-1 text-xs">
          <span>Backup target</span>
          <select class="input" bind:value={backupTargetID}>
            <option value="">Default enabled target</option>
            {#each targetOptions as target (target.id)}
              <option value={target.id}>{target.label}</option>
            {/each}
          </select>
          {#if !targets.length}
            <span class="text-xs muted">Additional backup targets are managed by system administrators.</span>
          {/if}
        </label>
        {#if backupSourceType === 'vm'}
          <label class="row gap-2 text-xs">
            <input type="checkbox" bind:checked={backupQuiesce} /> Quiesce guest filesystem before backup
          </label>
        {/if}
        <div class="row justify-end gap-2 mt-2">
          <Dialog.Close class="btn">Cancel</Dialog.Close>
          <button class="btn primary" type="submit" disabled={backupBusy || !backupSourceID}>
            {#if backupBusy}<LoaderCircle size={14} class="animate-spin" />{/if}
            Create backup
          </button>
        </div>
      </form>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<!-- Create policy modal -->
<Dialog.Root bind:open={policyModalOpen}>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 bg-black/40 z-40" />
    <Dialog.Content class="dialog-panel z-50">
      <div class="row justify-between mb-3">
        <Dialog.Title class="font-semibold">Create backup policy</Dialog.Title>
        <Dialog.Close class="btn icon"><X size={16} /></Dialog.Close>
      </div>
      {#if policyError}<div class="error mb-3" role="alert">{policyError}</div>{/if}
      <form class="stack gap-3" onsubmit={submitCreatePolicy}>
        <label class="stack gap-1 text-xs">
          <span>Policy name</span>
          <input class="input" required maxlength="128" bind:value={policyName} placeholder="nightly-db-backup" />
        </label>
        <div class="row gap-3">
          <label class="stack gap-1 text-xs flex-1">
            <span>Source type</span>
            <select class="input" bind:value={policySourceType} onchange={() => policySourceID = sourcesFor(policySourceType)[0]?.id ?? ''}>
              <option value="vm">Instance (VM)</option>
              <option value="volume">Data volume</option>
              <option value="k3s_cluster">K3s cluster (etcd snapshot)</option>
            </select>
          </label>
          <label class="stack gap-1 text-xs flex-1">
            <span>Resource</span>
            <select class="input" required bind:value={policySourceID}>
              <option value="" disabled>Select resource…</option>
              {#each sourcesFor(policySourceType) as item (item.id)}
                <option value={item.id}>{item.name}</option>
              {/each}
            </select>
          </label>
        </div>
        <label class="stack gap-1 text-xs">
          <span>Backup target</span>
          <select class="input" bind:value={policyTargetID}>
            <option value="">Default enabled target</option>
            {#each targetOptions as target (target.id)}
              <option value={target.id}>{target.label}</option>
            {/each}
          </select>
          {#if !targets.length}
            <span class="text-xs muted">Additional backup targets are managed by system administrators.</span>
          {/if}
        </label>
        <div class="row gap-3">
          <label class="stack gap-1 text-xs flex-1">
            <span>Interval (minutes)</span>
            <input class="input mono" type="number" required min="15" max="43200" bind:value={policyIntervalMinutes} />
          </label>
          <label class="stack gap-1 text-xs flex-1">
            <span>Keep last (count)</span>
            <input class="input mono" type="number" required min="1" max="100" bind:value={policyRetentionCount} />
          </label>
          <label class="stack gap-1 text-xs flex-1">
            <span>Max age (days, 0 = none)</span>
            <input class="input mono" type="number" required min="0" max="3650" bind:value={policyRetentionDays} />
          </label>
        </div>
        <div class="row gap-4 text-xs">
          <label class="row gap-2"><input type="checkbox" bind:checked={policyEnabled} /> Enabled</label>
          {#if policySourceType === 'vm'}
            <label class="row gap-2"><input type="checkbox" bind:checked={policyQuiesce} /> Quiesce guest filesystem</label>
          {/if}
        </div>
        <div class="row justify-end gap-2 mt-2">
          <Dialog.Close class="btn">Cancel</Dialog.Close>
          <button class="btn primary" type="submit" disabled={policyBusy || !policySourceID}>
            {#if policyBusy}<LoaderCircle size={14} class="animate-spin" />{/if}
            Create policy
          </button>
        </div>
      </form>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<!-- Restore modal (cross-host / cross-zone) -->
<Dialog.Root bind:open={restoreModalOpen}>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 bg-black/40 z-40" />
    <Dialog.Content class="dialog-panel z-50">
      <div class="row justify-between mb-3">
        <Dialog.Title class="font-semibold">Restore {restoreTarget?.name ?? 'backup'}</Dialog.Title>
        <Dialog.Close class="btn icon"><X size={16} /></Dialog.Close>
      </div>
      {#if restoreError}<div class="error mb-3" role="alert">{restoreError}</div>{/if}
      {#if restoreTarget}
        <p class="text-xs muted mb-3">Restore this {restoreTarget.source_type === 'vm' ? 'VM' : 'volume'} backup to a new resource. Pick another host or zone for cross-host / cross-zone recovery.</p>
        <form class="stack gap-3" onsubmit={submitRestore}>
          <label class="stack gap-1 text-xs">
            <span>New {restoreTarget.source_type === 'vm' ? 'instance' : 'volume'} name</span>
            <input class="input" required maxlength="128" bind:value={restoreName} />
          </label>
          <label class="stack gap-1 text-xs">
            <span>Target zone</span>
            <select class="input" bind:value={restoreZoneID} onchange={() => { restoreHostID = ''; restorePoolID = ''; }}>
              <option value="">Same / automatic</option>
              {#each zones as z (z.id)}
                <option value={z.id}>{z.name}</option>
              {/each}
            </select>
          </label>
          <div class="row gap-3">
            <label class="stack gap-1 text-xs flex-1">
              <span>Target host (optional)</span>
              <select class="input" bind:value={restoreHostID} disabled={restoreZoneLoading}>
                <option value="">Automatic placement</option>
                {#each restoreHosts as h (h.id)}
                  <option value={h.id}>{h.name}</option>
                {/each}
              </select>
            </label>
            <label class="stack gap-1 text-xs flex-1">
              <span>Storage pool (optional)</span>
              <select class="input" bind:value={restorePoolID} disabled={restoreZoneLoading}>
                <option value="">Automatic selection</option>
                {#each restorePools as p (p.id)}
                  <option value={p.id}>{p.name} ({p.backend})</option>
                {/each}
              </select>
            </label>
          </div>
          {#if restoreTarget.source_type === 'vm'}
            <div class="row gap-3">
              <label class="stack gap-1 text-xs flex-1">
                <span>Network (optional)</span>
                <select class="input" bind:value={restoreNetworkID}>
                  <option value="">Default / none</option>
                  {#each networks.filter(n => !restoreZoneID || n.zone_id === restoreZoneID) as n (n.id)}
                    <option value={n.id}>{n.name}</option>
                  {/each}
                </select>
              </label>
              <label class="stack gap-1 text-xs flex-1">
                <span>Instance type (optional)</span>
                <select class="input" bind:value={restoreOfferingID}>
                  <option value="">Original size / default</option>
                  {#each instanceTypes as t (t.id)}
                    <option value={t.id}>{t.name}</option>
                  {/each}
                </select>
              </label>
            </div>
          {/if}
          <div class="row justify-end gap-2 mt-2">
            <Dialog.Close class="btn">Cancel</Dialog.Close>
            <button class="btn primary" type="submit" disabled={restoreBusy || !restoreName.trim()}>
              {#if restoreBusy}<LoaderCircle size={14} class="animate-spin" />{/if}
              Start restore
            </button>
          </div>
        </form>
      {/if}
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<style>
  .access-tabs{display:flex;align-items:center;gap:4px;border-bottom:1px solid var(--line)}
  .access-tab{display:inline-flex;align-items:center;gap:7px;padding:9px 14px;color:var(--muted);font-weight:520;border-bottom:2px solid transparent;margin-bottom:-1px;background:transparent}
  .access-tab:hover{color:var(--fg)}
  .access-tab.active{color:var(--accent);border-color:var(--accent)}
  .tab-count{font:11px/16px var(--mono);padding:0 6px;border-radius:999px;background:var(--raised);color:var(--muted);border:1px solid var(--line)}
</style>
