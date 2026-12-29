<script lang="ts">
  import { Dialog } from 'bits-ui';
  import { RefreshCw, X, ArrowUpCircle } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import { message } from './catalog.svelte';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type UpgradePlan = components['schemas']['K3sUpgradePlan'];

  let {
    open,
    projectID,
    clusterID,
    clusterName,
    currentVersion,
    client,
    onClose,
    onUpgraded
  }: {
    open: boolean;
    projectID: string;
    clusterID: string;
    clusterName: string;
    currentVersion: string;
    client: Client;
    onClose: () => void;
    onUpgraded: () => void;
  } = $props();

  let targetVersion = $state('');
  let manualVersion = $state('');
  let templateID = $state('');
  let loading = $state(false);
  let submitting = $state(false);
  let error = $state('');
  let plan = $state<UpgradePlan | null>(null);
  let lastOpenKey = '';

  const effectiveVersion = $derived((manualVersion.trim() || targetVersion).trim());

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
        const firstValid = res.available_versions.find(v => v.upgrade_valid);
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
        plan = null;
      }
      void loadPlan(isInitial);
    }
  });

  async function startUpgrade() {
    if (!effectiveVersion || !plan?.can_upgrade || submitting) return;
    submitting = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/scale', {
        params: { path: { projectID, clusterID } },
        body: {
          k3s_version: effectiveVersion,
          ...(templateID.trim() ? { template_id: templateID.trim() } : {})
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
    <Dialog.Content class="fixed left-1/2 top-1/2 z-50 w-[min(94vw,42rem)] max-h-[88vh] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-[var(--border-strong)] bg-[var(--panel)] shadow-2xl flex flex-col overflow-hidden">
      <div class="flex items-center justify-between gap-3 px-5 py-4 border-b border-[var(--line)]">
        <div class="min-w-0">
          <Dialog.Title class="text-base font-semibold">Guided K3s Rolling Upgrade</Dialog.Title>
          <p class="text-xs muted mt-0.5 truncate">
            Cluster <span class="mono">{clusterName}</span> · Current <span class="mono">{currentVersion}</span>
          </p>
        </div>
        <button class="btn small" type="button" aria-label="Close upgrade modal" onclick={onClose}>
          <X size={15}/>
        </button>
      </div>

      <div class="p-5 overflow-y-auto grid gap-4">
        {#if error}
          <div class="panel p-3 text-xs border-danger/40 bg-danger/10 text-danger">{error}</div>
        {/if}

        <div class="grid sm:grid-cols-2 gap-3">
          <label class="grid gap-1.5 text-xs">
            <span class="font-medium">Target version (cached images)</span>
            <select class="input" bind:value={targetVersion} disabled={loading || submitting}>
              <option value="">Select available version…</option>
              {#if plan}
                {#each plan.available_versions as opt (opt.template_id + ':' + opt.k3s_version)}
                  <option value={opt.k3s_version} disabled={!opt.upgrade_valid}>
                    {opt.k3s_version} {opt.official_k3s ? '(Official)' : '(Custom)'} {!opt.upgrade_valid && opt.reason ? `— ${opt.reason}` : ''}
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
          <span class="font-medium">Optional template UUID override</span>
          <input class="input mono" type="text" placeholder="Leave empty to use ready official image for target version" bind:value={templateID} disabled={submitting}/>
        </label>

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
