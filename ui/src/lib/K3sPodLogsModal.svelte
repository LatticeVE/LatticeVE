<script lang="ts">
  import { Dialog } from 'bits-ui';
  import { tick } from 'svelte';
  import { Copy as CopyIcon, Check, RefreshCw, X } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import { message } from './catalog.svelte';
  import type { components } from './schema';

  type LivePod = components['schemas']['K3sLivePod'];
  type PodLogsResponse = components['schemas']['K3sPodLogsResponse'];

  let {
    open,
    projectID,
    clusterID,
    pod,
    client,
    onClose
  }: {
    open: boolean;
    projectID: string;
    clusterID: string;
    pod: LivePod | null;
    client: Client;
    onClose: () => void;
  } = $props();

  let container = $state('');
  let tailLines = $state(200);
  let previous = $state(false);
  let loading = $state(false);
  let error = $state('');
  let response = $state<PodLogsResponse | null>(null);
  let copied = $state(false);
  let logPre = $state<HTMLPreElement | undefined>(undefined);
  let lastPodKey = '';

  $effect(() => {
    if (!open || !pod) {
      lastPodKey = '';
      return;
    }
    const key = `${pod.namespace}/${pod.name}`;
    if (key !== lastPodKey) {
      lastPodKey = key;
      container = pod.containers?.[0] ?? '';
      tailLines = 200;
      previous = false;
      response = null;
      error = '';
    }
  });

  $effect(() => {
    if (!open || !pod) return;
    void fetchLogs();
  });

  async function fetchLogs() {
    if (!pod) return;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/pods/{namespace}/{podName}/logs', {
        params: {
          path: { projectID, clusterID, namespace: pod.namespace, podName: pod.name },
          query: {
            ...(container ? { container } : {}),
            tail_lines: tailLines,
            ...(previous ? { previous: true } : {})
          }
        }
      }));
      response = res;
      await tick();
      if (logPre) {
        logPre.scrollTop = logPre.scrollHeight;
      }
    } catch (e) {
      error = message(e);
    } finally {
      loading = false;
    }
  }

  async function copyLogs() {
    if (!response?.logs) return;
    try {
      await navigator.clipboard.writeText(response.logs);
      copied = true;
      setTimeout(() => { copied = false; }, 1500);
    } catch {
      // Clipboard unavailable in insecure contexts.
    }
  }
</script>

{#if open && pod}
  <Dialog.Root open={true} onOpenChange={next => { if (!next) onClose(); }}>
    <Dialog.Portal>
      <Dialog.Overlay class="overlay operation-overlay" />
      <Dialog.Content class="floating pod-logs-modal">
        <header class="row mb-3">
          <div class="grid gap-0.5 min-w-0">
            <Dialog.Title class="font-semibold text-base truncate mono">{pod.namespace}/{pod.name}</Dialog.Title>
            <Dialog.Description class="text-xs muted">Bounded container logs (max 256 KiB)</Dialog.Description>
          </div>
          <span class="spacer"></span>
          <button type="button" class="icon" aria-label="Close logs" onclick={onClose}><X size={17}/></button>
        </header>

        <div class="row flex-wrap gap-2 mb-3">
          {#if pod.containers && pod.containers.length > 1}
            <select class="input small" aria-label="Container" bind:value={container}>
              {#each pod.containers as c (c)}
                <option value={c}>{c}</option>
              {/each}
            </select>
          {:else if container}
            <span class="pill mono text-xs">{container}</span>
          {/if}

          <select class="input small" aria-label="Tail lines" bind:value={tailLines}>
            <option value={100}>100 lines</option>
            <option value={200}>200 lines</option>
            <option value={500}>500 lines</option>
            <option value={1000}>1000 lines</option>
          </select>

          <label class="row gap-1.5 text-xs">
            <input type="checkbox" bind:checked={previous}/>
            <span>Previous</span>
          </label>

          <span class="spacer"></span>

          <button type="button" class="btn small" disabled={!response?.logs} onclick={copyLogs}>
            {#if copied}<Check size={13}/>Copied{:else}<CopyIcon size={13}/>Copy{/if}
          </button>
          <button type="button" class="btn small" disabled={loading} onclick={() => void fetchLogs()}>
            <RefreshCw size={13} class={loading ? 'spin' : ''}/>Refresh
          </button>
        </div>

        {#if error}
          <div class="panel p-3 mb-3 text-xs error" role="alert">{error}</div>
        {/if}

        {#if response?.truncated}
          <div class="panel p-2 mb-3 text-xs muted">Log output exceeded 256 KiB and was truncated to the tail limit.</div>
        {/if}

        <pre bind:this={logPre} class="pod-log-viewer mono">{#if loading && !response}Loading logs…{:else if response?.logs}{response.logs}{:else if !error}(No log output){/if}</pre>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>
{/if}

<style>
  :global(.pod-logs-modal) {
    --gutter: 24px;
    position: fixed;
    top: 50%;
    left: 50%;
    transform: translate(-50%, -50%);
    width: min(920px, calc(100vw - var(--gutter) * 2));
    max-height: calc(100dvh - var(--gutter) * 2);
    padding: 20px;
    display: flex;
    flex-direction: column;
  }
  .pod-log-viewer {
    margin: 0;
    padding: 12px 14px;
    border-radius: 8px;
    border: 1px solid var(--line);
    background: var(--raised);
    color: var(--fg);
    font-size: 12px;
    line-height: 1.55;
    min-height: 280px;
    max-height: 62dvh;
    overflow: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
