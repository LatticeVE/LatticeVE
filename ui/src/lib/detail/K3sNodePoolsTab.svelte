<script lang="ts">
  import { Plus, RefreshCw, Trash2 } from '@lucide/svelte';
  import { unwrap, type Client } from '../api';
  import { message } from '../catalog.svelte';
  import type { Row } from '../model';
  import type { components } from '../schema';
  import Badge from '../Badge.svelte';

  type K3sNodePool = components['schemas']['K3sNodePool'];
  type K3sNodeTaint = components['schemas']['K3sNodeTaint'];

  let {
    projectID,
    clusterID,
    clusterRuntime = 'firecracker',
    clusterArchitecture = 'amd64',
    offerings = [],
    templates = [],
    refreshTick = 0,
    mutationBlocked = '',
    client,
    onChanged,
    notify
  }: {
    projectID: string;
    clusterID: string;
    clusterRuntime?: string;
    clusterArchitecture?: string;
    offerings?: Row[];
    templates?: Row[];
    refreshTick?: number;
    mutationBlocked?: string;
    client: Client;
    onChanged?: () => void;
    notify: (msg: string) => void;
  } = $props();

  let pools = $state<K3sNodePool[]>([]);
  let loading = $state(false);
  let busy = $state(false);
  let error = $state('');
  let showAdd = $state(false);
  let loadSeq = 0;

  let newName = $state('');
  let newOfferingID = $state('');
  let newArch = $state<'amd64' | 'arm64'>('amd64');
  let newTemplateID = $state('');
  let newDesired = $state(1);
  let newAutoscale = $state(false);
  let newMin = $state(0);
  let newMax = $state(5);
  let newLabels = $state('');
  let newTaints = $state('');
  let scaleDrafts = $state<Record<string, number>>({});
  let scaleDirty = $state<Record<string, boolean>>({});

  const wantFormat = $derived(clusterRuntime === 'firecracker' ? 'firecracker_ext4' : 'raw');
  const compatibleTemplates = $derived(
    templates.filter(t => t.state === 'ready' && t.format === wantFormat && (!t.architecture || String(t.architecture).toLowerCase() === newArch))
  );
  const offeringByID = $derived(new Map(offerings.map(o => [String(o.id), o])));

  async function loadPools() {
    if (!projectID || !clusterID) return;
    const seq = ++loadSeq;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools', {
        params: { path: { projectID, clusterID } }
      }));
      if (seq !== loadSeq) return;
      pools = res.node_pools ?? [];
      const nextDrafts: Record<string, number> = { ...scaleDrafts };
      const nextDirty: Record<string, boolean> = { ...scaleDirty };
      const liveIDs = new Set(pools.map(p => p.id));
      for (const id of Object.keys(nextDrafts)) {
        if (!liveIDs.has(id)) {
          delete nextDrafts[id];
          delete nextDirty[id];
        }
      }
      for (const p of pools) {
        if (!nextDirty[p.id]) nextDrafts[p.id] = p.desired_count;
      }
      scaleDrafts = nextDrafts;
      scaleDirty = nextDirty;
    } catch (err) {
      if (seq === loadSeq) error = message(err);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    void refreshTick;
    void projectID;
    void clusterID;
    void loadPools();
  });

  function openAdd() {
    newName = '';
    newOfferingID = String(offerings[0]?.id ?? '');
    newArch = (clusterArchitecture === 'arm64' ? 'arm64' : 'amd64');
    newTemplateID = '';
    newDesired = 1;
    newAutoscale = false;
    newMin = 0;
    newMax = 5;
    newLabels = '';
    newTaints = '';
    showAdd = true;
  }

  function parseLabels(raw: string): Record<string, string> | undefined {
    const out: Record<string, string> = {};
    for (const part of raw.split(',').map(s => s.trim()).filter(Boolean)) {
      const idx = part.indexOf('=');
      if (idx <= 0) throw new Error(`Invalid label "${part}" (expected key=value)`);
      out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
    return Object.keys(out).length ? out : undefined;
  }

  function parseTaints(raw: string): K3sNodeTaint[] | undefined {
    const out: K3sNodeTaint[] = [];
    for (const part of raw.split(',').map(s => s.trim()).filter(Boolean)) {
      const colon = part.indexOf(':');
      if (colon <= 0) throw new Error(`Invalid taint "${part}" (expected key=value:Effect or key:Effect)`);
      const kv = part.slice(0, colon).trim();
      const effect = part.slice(colon + 1).trim();
      if (effect !== 'NoSchedule' && effect !== 'PreferNoSchedule' && effect !== 'NoExecute') {
        throw new Error(`Invalid taint effect "${effect}" (must be NoSchedule, PreferNoSchedule, or NoExecute)`);
      }
      const eq = kv.indexOf('=');
      if (eq >= 0) {
        out.push({ key: kv.slice(0, eq).trim(), value: kv.slice(eq + 1).trim(), effect });
      } else {
        out.push({ key: kv, effect });
      }
    }
    return out.length ? out : undefined;
  }

  async function createPool(e: SubmitEvent) {
    e.preventDefault();
    if (busy || mutationBlocked) return;
    busy = true;
    error = '';
    try {
      const labels = parseLabels(newLabels);
      const taints = parseTaints(newTaints);
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools', {
        params: { path: { projectID, clusterID } },
        body: {
          name: newName.trim(),
          offering_id: newOfferingID,
          architecture: newArch,
          ...(newTemplateID ? { template_id: newTemplateID } : {}),
          desired_count: Number(newDesired),
          autoscale_enabled: newAutoscale,
          min_nodes: Number(newMin),
          max_nodes: Number(newMax),
          ...(labels ? { labels } : {}),
          ...(taints ? { taints } : {})
        }
      }));
      notify(`Created worker node pool ${res.node_pool.name}.`);
      showAdd = false;
      await loadPools();
      onChanged?.();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  async function saveScale(pool: K3sNodePool) {
    const next = Number(scaleDrafts[pool.id] ?? pool.desired_count);
    if (busy || mutationBlocked || next === pool.desired_count) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.PATCH('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools/{poolID}', {
        params: { path: { projectID, clusterID, poolID: pool.id } },
        body: { desired_count: next }
      }));
      delete scaleDirty[pool.id];
      delete scaleDrafts[pool.id];
      notify(`Updated node pool ${pool.name} desired count to ${next}.`);
      await loadPools();
      onChanged?.();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  async function deletePool(pool: K3sNodePool) {
    if (busy || mutationBlocked) return;
    if (!window.confirm(`Delete worker node pool "${pool.name}" and drain all ${pool.desired_count} node(s)?`)) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools/{poolID}', {
        params: { path: { projectID, clusterID, poolID: pool.id } }
      }));
      notify(`Queued deletion for node pool ${pool.name}.`);
      await loadPools();
      onChanged?.();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  function formatTaint(t: K3sNodeTaint): string {
    return t.value ? `${t.key}=${t.value}:${t.effect}` : `${t.key}:${t.effect}`;
  }
</script>

<div class="grid gap-3">
  <div class="row">
    <p class="text-xs muted">Manage dedicated worker pools with independent instance types, architectures, autoscaling bounds, labels, and taints.</p>
    <span class="spacer"></span>
    <button class="btn small" type="button" disabled={loading || busy} onclick={() => void loadPools()}>
      <RefreshCw size={13} class={loading ? 'animate-spin' : ''}/>Refresh
    </button>
    <button class="btn small primary" type="button" disabled={busy || !!mutationBlocked} onclick={openAdd}>
      <Plus size={13}/>Add pool
    </button>
  </div>

  {#if error}
    <div class="panel p-3 text-xs border-danger/40 bg-danger/10 text-danger" role="alert">{error}</div>
  {/if}

  {#if showAdd}
    <form class="panel p-4 grid gap-3 text-xs" onsubmit={createPool}>
      <div class="grid sm:grid-cols-3 gap-3">
        <label class="grid gap-1">
          <span class="font-medium">Pool name</span>
          <input class="input mono" type="text" placeholder="gpu-pool" bind:value={newName} required />
        </label>
        <label class="grid gap-1">
          <span class="font-medium">Instance type</span>
          <select class="input" bind:value={newOfferingID} required>
            {#each offerings as off (off.id)}
              <option value={off.id}>{off.name} ({off.cpus} vCPU)</option>
            {/each}
          </select>
        </label>
        <label class="grid gap-1">
          <span class="font-medium">Architecture</span>
          <select class="input" bind:value={newArch}>
            <option value="amd64">amd64</option>
            <option value="arm64">arm64</option>
          </select>
        </label>
      </div>
      <div class="grid sm:grid-cols-3 gap-3">
        <label class="grid gap-1">
          <span class="font-medium">Desired nodes</span>
          <input class="input mono" type="number" min="0" max="100" bind:value={newDesired} required />
        </label>
        <label class="grid gap-1 sm:col-span-2">
          <span class="font-medium">Template override (optional)</span>
          <select class="input" bind:value={newTemplateID}>
            <option value="">Auto — cluster template or official {newArch} image</option>
            {#each compatibleTemplates as tpl (tpl.id)}
              <option value={tpl.id}>{tpl.name} ({tpl.format})</option>
            {/each}
          </select>
        </label>
      </div>
      <div class="grid sm:grid-cols-2 gap-3">
        <label class="grid gap-1">
          <span class="font-medium">Labels (comma-separated key=value)</span>
          <input class="input mono" type="text" placeholder="workload=gpu,tier=compute" bind:value={newLabels} />
        </label>
        <label class="grid gap-1">
          <span class="font-medium">Taints (comma-separated key=value:Effect)</span>
          <input class="input mono" type="text" placeholder="nvidia.com/gpu=true:NoSchedule" bind:value={newTaints} />
        </label>
      </div>
      <div class="row gap-4 flex-wrap">
        <label class="flex items-center gap-2 cursor-pointer">
          <input type="checkbox" bind:checked={newAutoscale} />
          <span>Enable autoscaling</span>
        </label>
        {#if newAutoscale}
          <label class="flex items-center gap-1.5">
            <span>Min</span>
            <input class="input mono w-16" type="number" min="0" max="100" bind:value={newMin} />
          </label>
          <label class="flex items-center gap-1.5">
            <span>Max</span>
            <input class="input mono w-16" type="number" min="0" max="100" bind:value={newMax} />
          </label>
        {/if}
        <span class="spacer"></span>
        <button class="btn small" type="button" disabled={busy} onclick={() => showAdd = false}>Cancel</button>
        <button class="btn small primary" type="submit" disabled={busy || !newName.trim() || !newOfferingID}>Create pool</button>
      </div>
    </form>
  {/if}

  {#if pools.length}
    <table class="sub-table">
      <thead>
        <tr>
          <th>Name</th>
          <th>Instance type</th>
          <th>Arch</th>
          <th>Ready / Desired</th>
          <th>Autoscale</th>
          <th>Labels &amp; Taints</th>
          <th>State</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each pools as pool (pool.id)}
          {const off = $derived(offeringByID.get(pool.offering_id))}
          <tr>
            <td class="font-medium mono">{pool.name}</td>
            <td class="mono text-xs">{off ? off.name : pool.offering_id.slice(0, 8)}</td>
            <td class="mono text-xs">{pool.architecture}</td>
            <td>
              <div class="row gap-1">
                <span class="mono text-xs">{pool.ready_count} /</span>
                <input
                  class="input mono text-xs w-14 py-0.5 px-1"
                  type="number"
                  min="0"
                  max="100"
                  aria-label={`Desired nodes for ${pool.name}`}
                  bind:value={scaleDrafts[pool.id]}
                  oninput={() => (scaleDirty[pool.id] = Number(scaleDrafts[pool.id]) !== pool.desired_count)}
                  disabled={busy || !!mutationBlocked || pool.state === 'deleting'}
                />
                {#if scaleDrafts[pool.id] !== undefined && Number(scaleDrafts[pool.id]) !== pool.desired_count}
                  <button class="btn small" type="button" disabled={busy || !!mutationBlocked} onclick={() => void saveScale(pool)}>Save</button>
                {/if}
              </div>
            </td>
            <td class="mono text-xs">{pool.autoscale_enabled ? `${pool.min_nodes}-${pool.max_nodes}` : 'Off'}</td>
            <td class="text-xs">
              <div class="flex flex-wrap gap-1">
                {#each Object.entries(pool.labels ?? {}) as [k, v] (k)}
                  <span class="pill mono text-[11px]">{k}={v}</span>
                {/each}
                {#each pool.taints ?? [] as t (`${t.key}:${t.effect}`)}
                  <span class="pill mono text-[11px]">{formatTaint(t)}</span>
                {/each}
                {#if !Object.keys(pool.labels ?? {}).length && !(pool.taints?.length)}
                  <span class="muted">—</span>
                {/if}
              </div>
            </td>
            <td><Badge value={pool.state}/></td>
            <td>
              <button
                class="icon"
                type="button"
                disabled={busy || !!mutationBlocked || pool.state === 'deleting'}
                aria-label={`Delete pool ${pool.name}`}
                title={mutationBlocked || 'Delete node pool'}
                onclick={() => void deletePool(pool)}
              ><Trash2 size={14}/></button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else if !loading}
    <p class="muted text-xs">No custom worker node pools yet. The cluster's default worker count is managed from Scale / Upgrade.</p>
  {/if}
</div>
