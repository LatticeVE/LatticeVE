<script lang="ts">
  import { Dialog } from 'bits-ui';
  import { RefreshCw, X, ArrowUpCircle, Download, LoaderCircle } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import { message } from './catalog.svelte';
  import type { Row } from './model';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type UpgradePlan = components['schemas']['K3sUpgradePlan'];
  type CatalogImage = components['schemas']['K3sCatalogImage'];

  let {
    open,
    projectID,
    clusterID,
    clusterName,
    currentVersion,
    clusterRuntime = 'firecracker',
    clusterArchitecture = 'amd64',
    autoHealEnabled = false,
    templates = [],
    client,
    notify,
    onClose,
    onUpgraded,
    onChanged
  }: {
    open: boolean;
    projectID: string;
    clusterID: string;
    clusterName: string;
    currentVersion: string;
    clusterRuntime?: string;
    clusterArchitecture?: string;
    autoHealEnabled?: boolean;
    templates?: Row[];
    client: Client;
    notify?: (msg: string) => void;
    onClose: () => void;
    onUpgraded: () => void;
    onChanged?: () => void;
  } = $props();

  let targetVersion = $state('');
  let manualVersion = $state('');
  let templateID = $state('');
  let autoHeal = $state(false);
  let savingAutoHeal = $state(false);
  let loading = $state(false);
  let submitting = $state(false);
  let error = $state('');
  let plan = $state<UpgradePlan | null>(null);
  let catalogImages = $state<CatalogImage[]>([]);
  let importingKey = $state('');
  let lastOpenKey = '';

  const effectiveVersion = $derived((manualVersion.trim() || targetVersion).trim());
  const effectiveArch = $derived((clusterArchitecture || 'amd64').toLowerCase());
  const wantFormat = $derived(clusterRuntime === 'firecracker' ? 'firecracker_ext4' : 'raw');

  const compatibleTemplates = $derived(
    templates
      .filter(t => {
        if (t.state !== 'ready') return false;
        if (t.format !== wantFormat) return false;
        if (t.architecture && String(t.architecture).toLowerCase() !== effectiveArch) return false;
        return true;
      })
      .sort((a, b) => {
        const ra = a.official_k3s ? 0 : a.k3s_version ? 1 : 2;
        const rb = b.official_k3s ? 0 : b.k3s_version ? 1 : 2;
        if (ra !== rb) return ra - rb;
        return String(a.name).localeCompare(String(b.name));
      })
  );

  const importableCatalogImages = $derived(
    clusterRuntime === 'firecracker'
      ? catalogImages.filter(img =>
          img.architecture.toLowerCase() === effectiveArch &&
          img.k3s_version !== currentVersion &&
          img.status !== 'ready'
        )
      : []
  );

  async function loadCatalog() {
    if (clusterRuntime !== 'firecracker') return;
    try {
      const res = await unwrap(client.GET('/api/v1/cluster/k3s-images/catalog', {}));
      catalogImages = res.images ?? [];
    } catch {
      // Non-admin users or offline controllers may not have catalog access; ignore silently.
    }
  }

  function catalogImageKey(img: CatalogImage) {
    return `${img.k3s_version}/${img.architecture}/${img.name}`;
  }

  async function importCatalogImage(img: CatalogImage) {
    const key = catalogImageKey(img);
    if (importingKey) return;
    importingKey = key;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/cluster/k3s-images/import', {
        body: { name: img.name, k3s_version: img.k3s_version, architecture: img.architecture }
      }));
      notify?.(`Import started for ${img.name} (${img.k3s_version}, ${img.architecture}).`);
      await loadCatalog();
      await loadPlan(true);
    } catch (err) {
      error = message(err);
    } finally {
      importingKey = '';
    }
  }

  async function loadPlan(refresh = false) {
    if (!projectID || !clusterID) return;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/upgrade-plan', {
        params: {
          path: { projectID, clusterID },
          query: {
            ...(effectiveVersion ? { target_version: effectiveVersion } : {}),
            ...(templateID.trim() ? { template_id: templateID.trim() } : {}),
            ...(refresh ? { refresh: true } : {})
          }
        }
      }));
      plan = res;
      if (!targetVersion && !manualVersion) {
        const firstValid = res.available_versions.find(v => v.upgrade_valid && v.k3s_version !== currentVersion);
        if (firstValid) {
          targetVersion = firstValid.k3s_version;
        }
      }
    } catch (err) {
      error = message(err);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (!open) {
      lastOpenKey = '';
      return;
    }
    const key = `${projectID}/${clusterID}/${effectiveVersion}/${templateID.trim()}`;
    if (key !== lastOpenKey) {
      const isInitial = lastOpenKey === '';
      lastOpenKey = key;
      if (isInitial) {
        targetVersion = '';
        manualVersion = '';
        templateID = '';
        autoHeal = !!autoHealEnabled;
        plan = null;
        void loadCatalog();
      }
      void loadPlan(isInitial);
    }
  });

  async function saveAutoHeal() {
    if (savingAutoHeal || submitting) return;
    savingAutoHeal = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/scale', {
        params: { path: { projectID, clusterID } },
        body: { auto_heal_enabled: autoHeal }
      }));
      notify?.(`Auto-heal ${autoHeal ? 'enabled' : 'disabled'} for ${clusterName}.`);
      onChanged?.();
    } catch (err) {
      error = message(err);
    } finally {
      savingAutoHeal = false;
    }
  }

  async function startUpgrade() {
    if (!effectiveVersion || !plan?.can_upgrade || submitting) return;
    submitting = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/scale', {
        params: { path: { projectID, clusterID } },
        body: {
          k3s_version: effectiveVersion,
          ...(templateID.trim() ? { template_id: templateID.trim() } : {}),
          ...(autoHeal !== !!autoHealEnabled ? { auto_heal_enabled: autoHeal } : {})
        }
      }));
      onUpgraded();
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
    <Dialog.Content class="fixed left-1/2 top-1/2 z-50 w-[min(94vw,44rem)] max-h-[88vh] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-[var(--border-strong)] bg-[var(--panel)] shadow-2xl flex flex-col overflow-hidden">
      <div class="flex items-center justify-between gap-3 px-5 py-4 border-b border-[var(--line)]">
        <div class="min-w-0">
          <Dialog.Title class="text-base font-semibold">Guided K3s Rolling Upgrade</Dialog.Title>
          <p class="text-xs muted mt-0.5 truncate">
            Cluster <span class="mono">{clusterName}</span> · Current <span class="mono">{currentVersion}</span> · <span class="mono">{clusterRuntime}/{effectiveArch}</span>
          </p>
        </div>
        <button class="btn small" type="button" aria-label="Close upgrade modal" onclick={onClose}>
          <X size={15}/>
        </button>
      </div>

      <div class="p-5 overflow-y-auto grid gap-4">
        {#if error}
          <div class="panel p-3 text-xs border-danger/40 bg-danger/10 text-danger" role="alert">{error}</div>
        {/if}

        <div class="grid sm:grid-cols-2 gap-3">
          <label class="grid gap-1.5 text-xs">
            <span class="font-medium">Target version (ready {effectiveArch} images)</span>
            <select class="input" bind:value={targetVersion} disabled={loading || submitting}>
              <option value="">Select available version…</option>
              {#if plan}
                {#each plan.available_versions as opt (opt.template_id + ':' + opt.k3s_version)}
                  <option value={opt.k3s_version} disabled={!opt.upgrade_valid || opt.k3s_version === currentVersion}>
                    {opt.k3s_version} {opt.official_k3s ? '(Official)' : '(Custom)'} {opt.k3s_version === currentVersion ? '— current' : !opt.upgrade_valid && opt.reason ? `— ${opt.reason}` : ''}
                  </option>
                {/each}
              {/if}
            </select>
          </label>

          <label class="grid gap-1.5 text-xs">
            <span class="font-medium">Or enter target version</span>
            <input class="input mono" type="text" placeholder="e.g. v1.32.1+k3s1" bind:value={manualVersion} disabled={submitting}/>
          </label>
        </div>

        <label class="grid gap-1.5 text-xs">
          <span class="font-medium">Template override (optional · {wantFormat} / {effectiveArch})</span>
          <select class="input" bind:value={templateID} disabled={submitting}>
            <option value="">Auto — use official K3s image for target version</option>
            {#each compatibleTemplates as tpl (tpl.id)}
              <option value={tpl.id}>
                {tpl.name} · {tpl.official_k3s && tpl.k3s_version ? `Official K3s ${tpl.k3s_version}` : tpl.k3s_version ? `Custom K3s ${tpl.k3s_version}` : `Custom ${tpl.format}`}
              </option>
            {/each}
          </select>
          <span class="muted">Only select a template here if upgrading with a custom K3s image.</span>
        </label>

        {#if importableCatalogImages.length > 0}
          <div class="grid gap-2">
            <span class="text-xs font-semibold">Official K3s catalog ({effectiveArch}) — not yet cached</span>
            <div class="grid gap-1.5">
              {#each importableCatalogImages as img (catalogImageKey(img))}
                <div class="panel p-2.5 flex items-center justify-between gap-3 text-xs">
                  <div class="min-w-0">
                    <div class="font-medium mono">{img.k3s_version}</div>
                    <div class="muted truncate">{img.name} · kernel {img.kernel_version}</div>
                  </div>
                  {#if img.status === 'preparing' || importingKey === catalogImageKey(img)}
                    <span class="inline-flex items-center gap-1 muted"><LoaderCircle size={12} class="animate-spin"/>Importing…</span>
                  {:else}
                    <button class="btn small" type="button" disabled={!!importingKey} onclick={() => void importCatalogImage(img)}>
                      <Download size={12}/>{img.status === 'error' ? 'Retry import' : 'Import'}
                    </button>
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        <div class="panel p-3 flex items-start justify-between gap-3 text-xs">
          <label class="flex items-start gap-2.5 cursor-pointer">
            <input type="checkbox" class="mt-0.5" bind:checked={autoHeal} disabled={submitting || savingAutoHeal}/>
            <span class="grid gap-0.5">
              <span class="font-medium">Auto-heal unhealthy nodes</span>
              <span class="muted">Automatically replace unhealthy workers (and control-plane nodes in 3+ server clusters) via surge and drain with a 15-minute cooldown.</span>
            </span>
          </label>
          {#if autoHeal !== !!autoHealEnabled}
            <button class="btn small shrink-0" type="button" disabled={submitting || savingAutoHeal} onclick={() => void saveAutoHeal()}>
              {savingAutoHeal ? 'Saving…' : 'Save'}
            </button>
          {/if}
        </div>

        <div class="grid gap-2">
          <div class="row">
            <span class="text-xs font-semibold">Preflight Checks</span>
            <span class="spacer"></span>
            <button class="btn small" type="button" disabled={loading || submitting} onclick={() => loadPlan(true)}>
              <RefreshCw size={12} class={loading ? 'animate-spin' : ''}/>Recheck
            </button>
          </div>
          {#if loading && !plan}
            <p class="text-xs muted">Evaluating preflight readiness…</p>
          {:else if plan}
            <div class="grid gap-2">
              {#each plan.checks as chk (chk.key)}
                <div class="panel p-2.5 flex items-start gap-3 text-xs">
                  <Badge value={chk.status === 'pass' ? 'ready' : chk.status === 'warn' ? 'warning' : 'error'}/>
                  <div class="min-w-0 grid gap-0.5">
                    <span class="font-medium">{chk.label}</span>
                    <span class="muted">{chk.message}</span>
                  </div>
                </div>
              {/each}
            </div>
          {/if}
        </div>
      </div>

      <div class="flex items-center justify-end gap-2 px-5 py-3.5 border-t border-[var(--line)] bg-[var(--raised)]">
        <button class="btn" type="button" disabled={submitting} onclick={onClose}>Cancel</button>
        <button
          class="btn primary"
          type="button"
          disabled={!effectiveVersion || !plan?.can_upgrade || loading || submitting}
          onclick={startUpgrade}
        >
          <ArrowUpCircle size={14}/>
          {submitting ? 'Starting upgrade…' : 'Start Rolling Upgrade'}
        </button>
      </div>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
