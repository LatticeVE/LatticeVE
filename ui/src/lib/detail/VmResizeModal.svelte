<script lang="ts">
  import { Dialog } from 'bits-ui';
  import { ArrowUpCircle, X } from '@lucide/svelte';
  import { unwrap, type Client } from '../api';
  import { message, type Catalog } from '../catalog.svelte';
  import { bytes } from '../model';
  import type { components } from '../schema';

  type VMOffering = components['schemas']['VMOffering'];

  let {
    open,
    projectID,
    vmID,
    vmName,
    vmState,
    templateID,
    currentOfferingID,
    currentCPUs,
    currentMemoryBytes,
    currentRootDiskBytes,
    catalog,
    client,
    onClose,
    onResized
  }: {
    open: boolean;
    projectID: string;
    vmID: string;
    vmName: string;
    vmState: string;
    templateID?: string;
    currentOfferingID: string;
    currentCPUs: number;
    currentMemoryBytes: number;
    currentRootDiskBytes: number;
    catalog: Catalog;
    client: Client;
    onClose: () => void;
    onResized: (offeringName: string) => void;
  } = $props();

  let selectedOfferingID = $state('');
  let submitting = $state(false);
  let error = $state('');
  let lastKey = '';

  const template = $derived(templateID ? catalog.data.templates.find(t => t.id === templateID) : undefined);
  const offerings = $derived(
    (catalog.data['instance-types'] as VMOffering[]).filter(o => o.state === 'enabled')
  );
  const selectedOffering = $derived(offerings.find(o => o.id === selectedOfferingID));

  function incompatibleReason(o: VMOffering): string {
    if (!template) return '';
    if (o.cpus < template.minimum_cpus) return `Requires >= ${template.minimum_cpus} vCPU`;
    if (o.memory_bytes < template.minimum_memory_bytes) return `Requires >= ${bytes(template.minimum_memory_bytes)} RAM`;
    return '';
  }

  $effect(() => {
    if (!open) {
      lastKey = '';
      return;
    }
    const key = `${projectID}/${vmID}/${currentOfferingID}`;
    if (key !== lastKey) {
      lastKey = key;
      error = '';
      selectedOfferingID = currentOfferingID;
    }
  });

  const canSubmit = $derived(
    vmState === 'stopped' &&
    !!selectedOffering &&
    selectedOffering.id !== currentOfferingID &&
    !incompatibleReason(selectedOffering) &&
    !submitting
  );

  async function submitResize() {
    if (!canSubmit || !selectedOffering) return;
    submitting = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/resize', {
        params: { path: { projectID, vmID } },
        body: { offering_id: selectedOffering.id }
      }));
      onResized(selectedOffering.name);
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
    <Dialog.Content class="fixed left-1/2 top-1/2 z-50 w-[min(94vw,42rem)] max-h-[86vh] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-[var(--border-strong)] bg-[var(--panel)] shadow-2xl flex flex-col overflow-hidden">
      <div class="flex items-center justify-between gap-3 px-5 py-4 border-b border-[var(--line)]">
        <div class="min-w-0">
          <Dialog.Title class="text-base font-semibold">Resize Instance Type</Dialog.Title>
          <p class="text-xs muted mt-0.5 truncate">
            <span class="mono">{vmName}</span> · {currentCPUs} vCPU · {bytes(currentMemoryBytes)} · root disk {bytes(currentRootDiskBytes)} (preserved)
          </p>
        </div>
        <button class="btn small" type="button" aria-label="Close resize modal" onclick={onClose}><X size={15}/></button>
      </div>

      <div class="p-5 overflow-y-auto grid gap-4">
        {#if error}
          <div class="panel p-3 text-xs border-danger/40 bg-danger/10 text-danger" role="alert">{error}</div>
        {/if}

        {#if vmState !== 'stopped'}
          <div class="panel p-3 text-xs muted">
            Stop the instance before changing its instance type.
          </div>
        {/if}

        {#if offerings.length}
          <div class="grid gap-2">
            {#each offerings as o (o.id)}
              {const isCurrent = $derived(o.id === currentOfferingID)}
              {const bad = $derived(incompatibleReason(o))}
              {const selected = $derived(selectedOfferingID === o.id)}
              <button
                type="button"
                class={['w-full text-left rounded-lg border px-3.5 py-2.5 transition-colors flex items-center justify-between gap-3',
                  selected ? 'border-primary bg-primary/10' : 'border-border bg-(--raised) hover:border-(--border-strong)',
                  bad ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer']}
                disabled={!!bad || submitting}
                onclick={() => selectedOfferingID = o.id}
              >
                <div class="min-w-0">
                  <div class="flex items-center gap-2 text-sm font-medium">
                    <span>{o.name}</span>
                    {#if isCurrent}<span class="pill text-[11px]">Current</span>{/if}
                  </div>
                  <div class="text-xs muted mono mt-0.5">
                    {o.cpus} vCPU · {bytes(o.memory_bytes)} RAM{#if bad} · <span class="text-danger">{bad}</span>{/if}
                  </div>
                </div>
                {#if !isCurrent && !bad}
                  <div class="text-xs mono muted shrink-0">
                    {o.cpus >= currentCPUs ? `+${o.cpus - currentCPUs}` : `${o.cpus - currentCPUs}`} vCPU ·
                    {o.memory_bytes >= currentMemoryBytes ? `+${bytes(o.memory_bytes - currentMemoryBytes)}` : `-${bytes(currentMemoryBytes - o.memory_bytes)}`}
                  </div>
                {/if}
              </button>
            {/each}
          </div>
        {:else}
          <p class="text-xs muted">No enabled instance types available.</p>
        {/if}

        {#if selectedOffering && selectedOffering.id !== currentOfferingID}
          <div class="panel p-3 text-xs bg-(--raised) flex flex-wrap items-center justify-between gap-2">
            <span class="muted">Change summary</span>
            <span class="mono font-medium">
              {currentCPUs} vCPU / {bytes(currentMemoryBytes)} → {selectedOffering.cpus} vCPU / {bytes(selectedOffering.memory_bytes)}
            </span>
          </div>
        {/if}
      </div>

      <div class="flex items-center justify-end gap-2 px-5 py-3.5 border-t border-[var(--line)] bg-[var(--raised)]">
        <button class="btn" type="button" disabled={submitting} onclick={onClose}>Cancel</button>
        <button class="btn primary" type="button" disabled={!canSubmit} onclick={submitResize}>
          <ArrowUpCircle size={14}/>{submitting ? 'Resizing…' : 'Apply Resize'}
        </button>
      </div>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
