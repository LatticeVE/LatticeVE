<script lang="ts">
  import { Dialog } from 'bits-ui';
  import { Check, Download, LoaderCircle, RefreshCw, X } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import { message } from './catalog.svelte';
  import { bytes } from './model';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type CatalogImage = components['schemas']['K3sCatalogImage'];

  let {
    onClose,
    client,
    canImport = true,
    notify,
    onImported
  }: {
    onClose: () => void;
    client: Client;
    canImport?: boolean;
    notify: (msg: string) => void;
    onImported: () => void;
  } = $props();

  let images = $state<CatalogImage[]>([]);
  let manifestUrl = $state('');
  let autoImport = $state<'off' | 'matching-arch' | 'all'>('off');
  let fetchedAt = $state('');
  let loading = $state(false);
  let error = $state('');
  let archFilter = $state<'all' | 'amd64' | 'arm64'>('all');
  let importingNames = $state<Record<string, boolean>>({});

  function imageKey(img: CatalogImage) {
    return `${img.k3s_version}/${img.architecture}/${img.name}`;
  }

  async function load(refresh = false) {
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/cluster/k3s-images/catalog', {
        params: { query: refresh ? { refresh: true } : {} }
      }));
      images = res.images ?? [];
      manifestUrl = res.manifest_url ?? '';
      autoImport = res.auto_import ?? 'off';
      fetchedAt = res.fetched_at ?? '';
    } catch (err) {
      error = message(err);
    } finally {
      loading = false;
    }
  }

  async function importImage(img: CatalogImage) {
    const key = imageKey(img);
    if (importingNames[key]) return;
    importingNames = { ...importingNames, [key]: true };
    error = '';
    try {
      await unwrap(client.POST('/api/v1/cluster/k3s-images/import', {
        body: { name: img.name, k3s_version: img.k3s_version, architecture: img.architecture }
      }));
      notify(`Import started for ${img.name} (${img.architecture}) and kernel ${img.kernel_version}.`);
      onImported();
      await load(false);
    } catch (err) {
      error = message(err);
    } finally {
      const next = { ...importingNames };
      delete next[key];
      importingNames = next;
    }
  }

  $effect(() => {
    void load(false);
  });

  const filtered = $derived(
    archFilter === 'all' ? images : images.filter(img => img.architecture === archFilter)
  );
  const archCounts = $derived({
    all: images.length,
    amd64: images.filter(i => i.architecture === 'amd64').length,
    arm64: images.filter(i => i.architecture === 'arm64').length
  });
</script>

<Dialog.Root open={true} onOpenChange={(next) => { if (!next) onClose(); }}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content class="floating fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(56rem,calc(100vw-24px))] max-h-[85dvh] p-6 flex flex-col overflow-hidden">
      <div class="row justify-between gap-3">
        <div>
          <Dialog.Title class="text-lg font-semibold">Official K3s image catalog</Dialog.Title>
          <Dialog.Description class="text-xs muted mt-0.5">
            Import into the controller template store (<span class="mono">LATTICEVE_TEMPLATE_STORE_DIR</span>) — compute hosts pull verified images and paired Firecracker kernels automatically over mTLS when launching nodes.
            {#if fetchedAt}<span class="ml-1">Fetched <span class="mono">{new Date(fetchedAt).toLocaleTimeString('en-GB')}</span></span>{/if}
          </Dialog.Description>
        </div>
        <div class="row gap-2">
          <button class="btn small" type="button" disabled={loading} onclick={() => void load(true)}>
            <RefreshCw size={14} class={loading ? 'animate-spin' : ''}/>
            Refresh
          </button>
          <button class="icon" type="button" aria-label="Close catalog" onclick={onClose}><X size={16}/></button>
        </div>
      </div>

      <div class="row justify-between flex-wrap gap-2 mt-3">
        <div class="row gap-1" role="group" aria-label="Filter by architecture">
          {#each (['all', 'amd64', 'arm64'] as const) as a}
            <button
              type="button"
              class={['btn small', { primary: archFilter === a }]}
              onclick={() => archFilter = a}
            >
              {a === 'all' ? 'All architectures' : a}
              <span class="mono text-[11px] opacity-80">({archCounts[a]})</span>
            </button>
          {/each}
        </div>
        {#if manifestUrl}
          <span class="text-[11px] muted mono truncate max-w-md" title={manifestUrl}>Auto-import: {autoImport}</span>
        {/if}
      </div>

      {#if error}
        <div class="error mt-3" role="alert">{error}</div>
      {/if}

      <div class="mt-3 overflow-y-auto flex-1 border border-border rounded-md">
        {#if loading && !images.length}
          <div class="row justify-center p-8 muted text-sm">
            <LoaderCircle size={16} class="animate-spin"/>Loading catalog…
          </div>
        {:else if !filtered.length}
          <div class="p-8 text-center muted text-sm">
            No official K3s images match this filter.
          </div>
        {:else}
          <table class="w-full text-sm">
            <thead>
              <tr class="border-b border-border text-left text-xs muted bg-canvas/50">
                <th class="p-3">Image / K3s</th>
                <th class="p-3">Arch</th>
                <th class="p-3">Kernel &amp; CNI</th>
                <th class="p-3">Size</th>
                <th class="p-3">Status</th>
                <th class="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {#each filtered as img (imageKey(img))}
                <tr class="border-b border-border last:border-b-0">
                  <td class="p-3">
                    <div class="font-medium mono text-xs">{img.k3s_version}</div>
                    <div class="text-xs muted mono">{img.name}</div>
                  </td>
                  <td class="p-3">
                    <div class="row gap-1.5 flex-wrap">
                      <span class="badge mono">{img.architecture}</span>
                      {#if img.host_available}
                        <span class="text-[11px] text-healthy">Host ready</span>
                      {:else}
                        <span class="text-[11px] muted">No {img.architecture} host</span>
                      {/if}
                    </div>
                  </td>
                  <td class="p-3 text-xs">
                    <div class="mono">Linux {img.kernel_version}</div>
                    {#if img.cilium_version}<div class="muted">Cilium {img.cilium_version}</div>{/if}
                  </td>
                  <td class="p-3 text-xs mono">
                    <div>{bytes(img.rootfs_size_bytes)}</div>
                    <div class="muted">+{bytes(img.kernel_size_bytes)} kernel</div>
                  </td>
                  <td class="p-3">
                    {#if img.status === 'not_imported'}
                      <span class="badge">Not imported</span>
                    {:else}
                      <Badge value={img.status === 'preparing' ? 'importing' : img.status}/>
                    {/if}
                    {#if img.import_error}
                      <div class="text-[11px] text-error mt-1 max-w-xs truncate" title={img.import_error}>{img.import_error}</div>
                    {/if}
                  </td>
                  <td class="p-3 text-right">
                    {#if img.status === 'ready'}
                      <span class="inline-flex items-center gap-1 text-xs text-healthy font-medium"><Check size={14}/>Imported</span>
                    {:else if img.status === 'preparing' || importingNames[imageKey(img)]}
                      <span class="inline-flex items-center gap-1 text-xs muted"><LoaderCircle size={13} class="animate-spin"/>Importing…</span>
                    {:else if canImport}
                      <button
                        type="button"
                        class="btn small primary"
                        onclick={() => void importImage(img)}
                      >
                        <Download size={13}/>
                        {img.status === 'error' ? 'Retry import' : 'Import'}
                      </button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
