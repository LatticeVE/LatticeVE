<script lang="ts">
  import { Dialog } from 'bits-ui';
  import { ArrowRight, RefreshCw, X } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import { message, type Catalog } from './catalog.svelte';
  import type { components } from './schema';
  import Badge from './Badge.svelte';
  import { time } from './model';

  type VMMigration = components['schemas']['VMMigration'];

  let {
    open,
    projectID,
    vmID,
    vmName,
    vmRuntime,
    vmState,
    currentHostID,
    catalog,
    client,
    onClose,
    onMigrated
  }: {
    open: boolean;
    projectID: string;
    vmID: string;
    vmName: string;
    vmRuntime: string;
    vmState: string;
    currentHostID: string;
    catalog: Catalog;
    client: Client;
    onClose: () => void;
    onMigrated: () => void;
  } = $props();

  let targetHostID = $state('');
  let mode = $state<'auto' | 'live' | 'cold'>('auto');
  let loading = $state(false);
  let submitting = $state(false);
  let error = $state('');
  let migrations = $state<VMMigration[]>([]);
  let lastKey = '';

  const candidateHosts = $derived(
    (catalog.data.hosts ?? []).filter(h => h.state === 'enabled' && h.id !== currentHostID)
  );
  const canLive = $derived(vmRuntime === 'libvirt' && vmState === 'running');
  const canCold = $derived(vmState === 'stopped');

  async function loadHistory() {
    if (!projectID || !vmID) return;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/vms/{vmID}/migrations', {
        params: { path: { projectID, vmID } }
      }));
      migrations = res.migrations;
    } catch (err) {
      error = message(err);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (!open) {
      lastKey = '';
      return;
    }
    const key = `${projectID}/${vmID}`;
    if (key !== lastKey) {
      lastKey = key;
      targetHostID = candidateHosts[0]?.id ?? '';
      mode = 'auto';
      void loadHistory();
    }
  });

  async function submitMigration() {
    if (!targetHostID || submitting) return;
    submitting = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/migrate', {
        params: { path: { projectID, vmID } },
        body: { target_host_id: targetHostID, mode }
      }));
      onMigrated();
      onClose();
    } catch (err) {
      error = message(err);
    } finally {
      submitting = false;
    }
  }
</script>

<Dialog.Root {open} onOpenChange={(next) => { if (!next) onClose(); }}>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 z-40 bg-black/50 backdrop-blur-[1px]" />
    <Dialog.Content class="fixed left-1/2 top-1/2 z-50 w-[min(94vw,40rem)] max-h-[86vh] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-[var(--border-strong)] bg-[var(--panel)] shadow-2xl flex flex-col overflow-hidden">
      <div class="flex items-center justify-between gap-3 px-5 py-4 border-b border-[var(--line)]">
        <div class="min-w-0">
          <Dialog.Title class="text-base font-semibold">Migrate Instance</Dialog.Title>
          <p class="text-xs muted mt-0.5 truncate">
            <span class="mono">{vmName}</span> · {vmRuntime} · {vmState}
          </p>
        </div>
        <button class="btn small" type="button" aria-label="Close migration modal" onclick={onClose}><X size={15}/></button>
      </div>

      <div class="p-5 overflow-y-auto grid gap-4">
        {#if error}
          <div class="panel p-3 text-xs border-danger/40 bg-danger/10 text-danger" role="alert">{error}</div>
        {/if}

        {#if vmRuntime === 'firecracker' && vmState === 'running'}
          <div class="panel p-3 text-xs muted">
            Running Firecracker microVMs do not support live migration. Stop the instance first to cold-migrate it across hosts sharing storage.
          </div>
        {/if}

        <div class="grid sm:grid-cols-2 gap-3">
          <label class="grid gap-1.5 text-xs">
            <span class="font-medium">Target compute host</span>
            <select class="input" bind:value={targetHostID} disabled={submitting}>
              <option value="">Select destination host…</option>
              {#each candidateHosts as h (h.id)}
                <option value={h.id}>{h.name} ({h.address})</option>
              {/each}
            </select>
          </label>

          <label class="grid gap-1.5 text-xs">
            <span class="font-medium">Migration mode</span>
            <select class="input" bind:value={mode} disabled={submitting}>
              <option value="auto">Auto ({canLive ? 'live' : canCold ? 'cold' : 'stop required'})</option>
              <option value="live" disabled={!canLive}>Live (KVM running)</option>
              <option value="cold" disabled={!canCold}>Cold (stopped)</option>
            </select>
          </label>
        </div>

        <div class="grid gap-2">
          <div class="row">
            <span class="text-xs font-semibold">Migration History</span>
            <span class="spacer"></span>
            <button class="btn small" type="button" disabled={loading} onclick={loadHistory}>
              <RefreshCw size={12} class={loading ? 'animate-spin' : ''}/>Refresh
            </button>
          </div>
          {#if migrations.length}
            <table class="sub-table">
              <thead><tr><th>Mode</th><th>State</th><th>Target Host</th><th>Started</th></tr></thead>
              <tbody>
                {#each migrations as m (m.id)}
                  <tr>
                    <td class="text-xs font-medium">{m.mode}</td>
                    <td><Badge value={m.state}/></td>
                    <td class="mono text-xs muted">{m.target_host_id}</td>
                    <td class="mono text-xs muted">{time(m.created_at)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}
            <p class="text-xs muted">No prior migrations for this instance.</p>
          {/if}
        </div>
      </div>

      <div class="flex items-center justify-end gap-2 px-5 py-3.5 border-t border-[var(--line)] bg-[var(--raised)]">
        <button class="btn" type="button" disabled={submitting} onclick={onClose}>Cancel</button>
        <button
          class="btn primary"
          type="button"
          disabled={!targetHostID || submitting || (vmRuntime === 'firecracker' && vmState === 'running')}
          onclick={submitMigration}
        >
          <ArrowRight size={14}/>{submitting ? 'Migrating…' : 'Start Migration'}
        </button>
      </div>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
