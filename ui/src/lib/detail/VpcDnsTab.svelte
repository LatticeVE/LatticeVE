<script lang="ts">
  import { Plus, RefreshCw, Trash2 } from '@lucide/svelte';
  import { unwrap, type Client } from '../api';
  import { message } from '../catalog.svelte';
  import type { Kind, Row } from '../model';
  import type { components } from '../schema';
  import Badge from '../Badge.svelte';

  type VPCDNSRecord = components['schemas']['VPCDNSRecord'];
  type AutoDNSRecord = components['schemas']['AutoDNSRecord'];

  let {
    projectID,
    vpcID,
    refreshTick = 0,
    mutationBlocked = '',
    client,
    resourceHref,
    onChanged,
    notify
  }: {
    projectID: string;
    vpcID: string;
    refreshTick?: number;
    mutationBlocked?: string;
    client: Client;
    resourceHref: (target: Kind, id: string, resource?: Row) => string;
    onChanged?: () => void;
    notify: (msg: string) => void;
  } = $props();

  let records = $state<VPCDNSRecord[]>([]);
  let autoRecords = $state<AutoDNSRecord[]>([]);
  let loading = $state(false);
  let busy = $state(false);
  let error = $state('');
  let hostname = $state('');
  let ipList = $state('');
  let loadSeq = 0;

  async function loadDNS() {
    if (!projectID || !vpcID) return;
    const seq = ++loadSeq;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/vpcs/{vpcID}/dns-records', {
        params: { path: { projectID, vpcID } }
      }));
      if (seq !== loadSeq) return;
      records = res.records ?? [];
      autoRecords = res.auto_records ?? [];
    } catch (err) {
      if (seq !== loadSeq) return;
      error = message(err);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    projectID;
    vpcID;
    refreshTick;
    void loadDNS();
  });

  async function addRecord(event: SubmitEvent) {
    event.preventDefault();
    if (busy || mutationBlocked) return;
    const ips = ipList
      .split(/[,\s]+/)
      .map(s => s.trim())
      .filter(Boolean);
    if (!hostname.trim() || ips.length === 0) {
      error = 'Hostname and at least one IP address are required.';
      return;
    }
    busy = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/vpcs/{vpcID}/dns-records', {
        params: { path: { projectID, vpcID } },
        body: { hostname: hostname.trim(), ip_addresses: ips }
      }));
      hostname = '';
      ipList = '';
      await loadDNS();
      onChanged?.();
      notify('VPC DNS record created.');
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  async function removeRecord(rec: VPCDNSRecord) {
    if (busy || mutationBlocked) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/vpcs/{vpcID}/dns-records/{recordID}', {
        params: { path: { projectID, vpcID, recordID: rec.id } }
      }));
      await loadDNS();
      onChanged?.();
      notify(`Deleted DNS record ${rec.hostname}.`);
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="grid gap-6">
  <section class="grid gap-3">
    <div class="row flex-wrap gap-2">
      <div>
        <h4 class="font-medium text-sm">Custom VPC DNS records</h4>
        <p class="text-xs muted">Served natively by OVN for all subnets in this VPC. Custom entries override auto-registered hostnames.</p>
      </div>
      <span class="spacer"></span>
      <button class="btn small" type="button" disabled={loading || busy} onclick={() => loadDNS()}>
        <RefreshCw size={13}/>Refresh
      </button>
    </div>

    <form class="row flex-wrap gap-2" onsubmit={addRecord}>
      <input
        class="input small mono"
        style="min-width: 240px"
        placeholder="api.app.internal"
        aria-label="DNS hostname"
        bind:value={hostname}
        disabled={busy || !!mutationBlocked}
      />
      <input
        class="input small mono"
        style="min-width: 220px"
        placeholder="10.20.1.10, 10.20.1.11"
        aria-label="IP addresses"
        bind:value={ipList}
        disabled={busy || !!mutationBlocked}
      />
      <button
        class="btn small primary"
        type="submit"
        disabled={busy || !!mutationBlocked || !hostname.trim() || !ipList.trim()}
        title={mutationBlocked}
      >
        <Plus size={13}/>Add record
      </button>
    </form>

    {#if error}
      <p class="error text-xs" role="alert">{error}</p>
    {/if}

    {#if loading && records.length === 0}
      <p class="muted text-xs">Loading DNS records…</p>
    {:else if records.length}
      <table class="sub-table">
        <thead><tr><th>Hostname</th><th>IP addresses</th><th class="text-right">Actions</th></tr></thead>
        <tbody>
          {#each records as rec (rec.id)}
            <tr>
              <td class="mono font-medium">{rec.hostname}</td>
              <td class="mono muted">{rec.ip_addresses.join(', ')}</td>
              <td class="text-right">
                <button
                  class="icon"
                  type="button"
                  disabled={busy || !!mutationBlocked}
                  aria-label={`Delete ${rec.hostname}`}
                  title={mutationBlocked || 'Delete DNS record'}
                  onclick={() => removeRecord(rec)}
                >
                  <Trash2 size={14}/>
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted text-xs">No custom DNS records configured for this VPC.</p>
    {/if}
  </section>

  <section class="grid gap-3">
    <div>
      <h4 class="font-medium text-sm">Auto-registered internal DNS</h4>
      <p class="text-xs muted">Automatically generated from active instances and load balancers in this VPC.</p>
    </div>

    {#if autoRecords.length}
      <table class="sub-table">
        <thead><tr><th>Hostname</th><th>IP addresses</th><th>Source</th><th>Status</th></tr></thead>
        <tbody>
          {#each autoRecords as entry (entry.hostname)}
            <tr>
              <td class="mono font-medium">{entry.hostname}</td>
              <td class="mono muted">{entry.ip_addresses.join(', ')}</td>
              <td>
                {#if entry.source_type === 'load_balancer'}
                  <a class="link" href={resourceHref('load-balancers', entry.source_id)}>{entry.source_name}</a>
                  <span class="muted text-xs"> (LB)</span>
                {:else}
                  <a class="link" href={resourceHref('vms', entry.source_id)}>{entry.source_name}</a>
                  <span class="muted text-xs"> (VM)</span>
                {/if}
              </td>
              <td>
                {#if entry.overridden}
                  <Badge value="overridden"/>
                {:else}
                  <Badge value="active"/>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted text-xs">No auto-registered internal DNS records yet.</p>
    {/if}
  </section>
</div>
