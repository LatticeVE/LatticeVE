<script lang="ts">
  import { Plus, RefreshCw, Send, Trash2 } from '@lucide/svelte';
  import type { Client, Principal } from './api';
  import { unwrap } from './api';
  import { message } from './catalog.svelte';
  import type { components } from './schema';
  import { time } from './model';
  import Badge from './Badge.svelte';

  type AlertWebhook = components['schemas']['AlertWebhook'];

  let { client, me, notify }: { client: Client; me: Principal; notify: (msg: string) => void } = $props();

  let webhooks = $state<AlertWebhook[]>([]);
  let loading = $state(true);
  let busy = $state(false);
  let error = $state('');

  let name = $state('');
  let url = $state('');
  let secret = $state('');
  let minSeverity = $state<'info' | 'warning' | 'critical'>('warning');
  let categoriesRaw = $state('');

  async function load() {
    if (!me.capabilities?.system_admin) return;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/cluster/alert-webhooks'));
      webhooks = res.webhooks;
    } catch (err) {
      error = message(err);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void load();
  });

  async function createWebhook(e: SubmitEvent) {
    e.preventDefault();
    if (!name.trim() || !url.trim() || busy) return;
    busy = true;
    error = '';
    try {
      const categories = categoriesRaw.split(',').map(s => s.trim()).filter(Boolean);
      await unwrap(client.POST('/api/v1/cluster/alert-webhooks', {
        body: {
          name: name.trim(),
          url: url.trim(),
          ...(secret.trim() ? { secret: secret.trim() } : {}),
          min_severity: minSeverity,
          ...(categories.length ? { categories } : {})
        }
      }));
      notify(`Created alert webhook ${name.trim()}.`);
      name = '';
      url = '';
      secret = '';
      categoriesRaw = '';
      await load();
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  async function toggleEnabled(wh: AlertWebhook) {
    busy = true;
    try {
      await unwrap(client.PATCH('/api/v1/cluster/alert-webhooks/{webhookID}', {
        params: { path: { webhookID: wh.id } },
        body: { enabled: !wh.enabled }
      }));
      await load();
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }

  async function sendTest(wh: AlertWebhook) {
    busy = true;
    try {
      await unwrap(client.POST('/api/v1/cluster/alert-webhooks/{webhookID}/test', {
        params: { path: { webhookID: wh.id } }
      }));
      notify(`Test payload delivered to ${wh.name}.`);
      await load();
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }

  async function remove(wh: AlertWebhook) {
    busy = true;
    try {
      await unwrap(client.DELETE('/api/v1/cluster/alert-webhooks/{webhookID}', {
        params: { path: { webhookID: wh.id } }
      }));
      notify(`Deleted alert webhook ${wh.name}.`);
      await load();
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }
</script>

<section class="panel p-5 mt-6 grid gap-4">
  <div class="row flex-wrap gap-2">
    <div>
      <h2 class="text-base font-semibold">Alert Webhooks</h2>
      <p class="text-xs muted">Deliver signed JSON notifications when hosts go unreachable, project quotas hit 85%/95%, or K3s clusters degrade.</p>
    </div>
    <span class="spacer"></span>
    <button class="btn small" type="button" disabled={loading} onclick={load}>
      <RefreshCw size={12} class={loading ? 'animate-spin' : ''}/>Refresh
    </button>
  </div>

  {#if error}
    <div class="panel p-3 text-xs border-danger/40 bg-danger/10 text-danger">{error}</div>
  {/if}

  <form class="panel p-4 grid sm:grid-cols-2 lg:grid-cols-[1fr_1.5fr_1fr_0.9fr_1fr_auto] gap-3 items-end bg-(--raised)" onsubmit={createWebhook}>
    <label class="grid gap-1 text-xs">
      <span class="font-medium">Name</span>
      <input class="input" type="text" required placeholder="e.g. ops-slack" bind:value={name} disabled={busy}/>
    </label>
    <label class="grid gap-1 text-xs">
      <span class="font-medium">Webhook URL</span>
      <input class="input mono" type="url" required placeholder="https://hooks.example.com/..." bind:value={url} disabled={busy}/>
    </label>
    <label class="grid gap-1 text-xs">
      <span class="font-medium">HMAC Secret (optional)</span>
      <input class="input mono" type="password" placeholder="Optional signing secret" bind:value={secret} disabled={busy}/>
    </label>
    <label class="grid gap-1 text-xs">
      <span class="font-medium">Min Severity</span>
      <select class="input" bind:value={minSeverity} disabled={busy}>
        <option value="info">info</option>
        <option value="warning">warning</option>
        <option value="critical">critical</option>
      </select>
    </label>
    <label class="grid gap-1 text-xs">
      <span class="font-medium">Categories (optional)</span>
      <input class="input mono" type="text" placeholder="host,quota,k3s" bind:value={categoriesRaw} disabled={busy}/>
    </label>
    <button class="btn primary" type="submit" disabled={busy || !name.trim() || !url.trim()}>
      <Plus size={14}/>{busy ? 'Saving…' : 'Add Webhook'}
    </button>
  </form>

  {#if loading && !webhooks.length}
    <p class="text-xs muted">Loading alert webhooks…</p>
  {:else if webhooks.length}
    <table class="sub-table">
      <thead><tr><th>Name</th><th>URL</th><th>Filter</th><th>State</th><th>Last Delivery</th><th>Actions</th></tr></thead>
      <tbody>
        {#each webhooks as wh (wh.id)}
          <tr>
            <td>
              <div class="font-medium text-xs">{wh.name}</div>
              {#if wh.has_secret}<div class="text-xs muted">HMAC signed</div>{/if}
            </td>
            <td class="mono text-xs">{wh.url}</td>
            <td class="text-xs">
              <span class="pill">{wh.min_severity}+</span>
              {#if wh.categories?.length}<span class="mono muted ml-1">{wh.categories.join(', ')}</span>{/if}
            </td>
            <td><Badge value={wh.enabled ? 'enabled' : 'disabled'}/></td>
            <td class="text-xs">
              {#if wh.last_delivered_at}
                <div class="mono muted">{time(wh.last_delivered_at)}</div>
                {#if wh.last_status_code}<div class="mono">HTTP {wh.last_status_code}</div>{/if}
                {#if wh.last_error}<div class="error">{wh.last_error}</div>{/if}
              {:else}
                <span class="muted">Never</span>
              {/if}
            </td>
            <td>
              <div class="row gap-1.5">
                <button class="btn small" type="button" disabled={busy} onclick={() => sendTest(wh)}><Send size={12}/>Test</button>
                <button class="btn small" type="button" disabled={busy} onclick={() => toggleEnabled(wh)}>{wh.enabled ? 'Pause' : 'Enable'}</button>
                <button class="btn small danger-outline" type="button" disabled={busy} onclick={() => remove(wh)}><Trash2 size={12}/></button>
              </div>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="text-xs muted">No alert webhooks configured yet.</p>
  {/if}
</section>
