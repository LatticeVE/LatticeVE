<script lang="ts">
  import { Plus, RefreshCw, Trash2 } from '@lucide/svelte';
  import { unwrap, type Client } from '../api';
  import { message, type Catalog } from '../catalog.svelte';
  import type { Kind, Row } from '../model';
  import type { components } from '../schema';
  import Badge from '../Badge.svelte';

  type Port = components['schemas']['Port'];
  type SGRef = { id: string; name: string };

  let {
    projectID,
    vmID,
    vmState,
    vmZoneID,
    isK3sNode,
    refreshTick = 0,
    catalog,
    client,
    sgByPortID,
    resourceHref,
    onOpenSecurityGroups,
    onChanged,
    notify
  }: {
    projectID: string;
    vmID: string;
    vmState: string;
    vmZoneID?: string;
    isK3sNode: boolean;
    refreshTick?: number;
    catalog: Catalog;
    client: Client;
    sgByPortID: Record<string, SGRef[]>;
    resourceHref: (target: Kind, id: string, resource?: Row) => string;
    onOpenSecurityGroups: () => void;
    onChanged: () => void;
    notify: (msg: string) => void;
  } = $props();

  let nics = $state<Port[]>([]);
  let loading = $state(false);
  let busy = $state(false);
  let error = $state('');
  let selectedNetworkID = $state('');
  let loadSeq = 0;

  const isStopped = $derived(vmState === 'stopped');
  const canModify = $derived(isStopped && !isK3sNode && !busy);
  const detectedZoneID = $derived.by(() => {
    if (vmZoneID) return vmZoneID;
    for (const nic of nics) {
      const net = catalog.data.networks.find(n => n.id === nic.network_id);
      if (net?.zone_id) return String(net.zone_id);
    }
    return '';
  });
  const candidateNetworks = $derived(
    catalog.data.networks.filter(n =>
      !['deleting', 'error'].includes(n.state) &&
      (!detectedZoneID || n.zone_id === detectedZoneID)
    )
  );

  async function loadNICs() {
    if (!projectID || !vmID) return;
    const seq = ++loadSeq;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/vms/{vmID}/nics', {
        params: { path: { projectID, vmID } }
      }));
      if (seq !== loadSeq) return;
      nics = res.nics ?? [];
    } catch (err) {
      if (seq !== loadSeq) return;
      error = message(err);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    projectID;
    vmID;
    refreshTick;
    void loadNICs();
  });

  async function attachNIC() {
    if (!selectedNetworkID || !canModify) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/nics', {
        params: { path: { projectID, vmID } },
        body: { network_id: selectedNetworkID }
      }));
      selectedNetworkID = '';
      await loadNICs();
      onChanged();
      notify('Network interface attached.');
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  async function detachNIC(port: Port) {
    if (!canModify) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/vms/{vmID}/nics/{portID}', {
        params: { path: { projectID, vmID, portID: port.id } }
      }));
      await loadNICs();
      onChanged();
      notify(`Network interface ${port.mac_address} detached.`);
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  function networkName(networkID: string): string {
    const net = catalog.data.networks.find(n => n.id === networkID);
    return net ? String(net.name) : networkID;
  }
</script>

<div class="grid gap-4">
  <div class="row flex-wrap gap-2">
    <span class="text-xs muted">
      {#if isK3sNode}
        Managed K3s node network interfaces cannot be modified directly.
      {:else if !isStopped}
        Stop the instance to attach or detach network interfaces (up to 8 total).
      {:else}
        Attached network interfaces ({nics.length}/8).
      {/if}
    </span>
    <span class="spacer"></span>
    {#if !isK3sNode && nics.length < 8}
      <div class="row gap-2">
        <select
          class="input small"
          aria-label="Network for new interface"
          bind:value={selectedNetworkID}
          disabled={!canModify}
        >
          <option value="">Select network…</option>
          {#each candidateNetworks as net (net.id)}
            <option value={net.id}>{net.name}{net.ipv4_cidr ? ` (${net.ipv4_cidr})` : ''}</option>
          {/each}
        </select>
        <button
          class="btn small primary"
          type="button"
          disabled={!canModify || !selectedNetworkID}
          title={!isStopped ? 'Stop the instance before attaching a network interface' : undefined}
          onclick={() => void attachNIC()}
        >
          <Plus size={13}/>Attach NIC
        </button>
      </div>
    {/if}
    <button class="btn small" type="button" disabled={loading} onclick={() => void loadNICs()}>
      <RefreshCw size={13} class={loading ? 'animate-spin' : ''}/>Refresh
    </button>
  </div>

  {#if error}
    <p class="error text-xs" role="alert">{error}</p>
  {/if}

  {#if loading && !nics.length}
    <p class="muted">Loading network interfaces…</p>
  {:else if nics.length}
    <table class="sub-table">
      <thead><tr><th>Device</th><th>Network</th><th>MAC address</th><th>State</th><th>IP addresses</th><th>Floating IP</th><th>Security groups</th><th></th></tr></thead>
      <tbody>
        {#each nics as port, idx (port.id)}
          {const portSGs = $derived(sgByPortID[port.id] ?? [])}
          {const netRow = $derived(catalog.data.networks.find(n => n.id === port.network_id))}
          <tr>
            <td class="mono font-medium">eth{idx}</td>
            <td><a class="link" href={resourceHref('networks', port.network_id, netRow)}>{networkName(port.network_id)}</a></td>
            <td class="mono">{port.mac_address}</td>
            <td><Badge value={port.state}/></td>
            <td class="mono">{port.ip_addresses?.join(', ') || '—'}</td>
            <td class="mono">{port.floating_ip || '—'}</td>
            <td>
              {#if portSGs.length}
                <button type="button" class="link text-xs" onclick={onOpenSecurityGroups}>
                  {portSGs.map(s => s.name).join(', ')}
                </button>
              {:else}
                <button type="button" class="muted hover:text-ink text-xs" onclick={onOpenSecurityGroups}>None</button>
              {/if}
            </td>
            <td class="text-right">
              <div class="row justify-end gap-2">
                <a class="link text-xs" href={resourceHref('ports', port.id, port)}>Inspect</a>
                {#if !isK3sNode}
                  <button
                    class="btn small"
                    type="button"
                    disabled={!canModify || !!port.floating_ip}
                    title={port.floating_ip ? 'Disassociate floating IP before detaching' : !isStopped ? 'Stop the instance before detaching' : 'Detach network interface'}
                    onclick={() => void detachNIC(port)}
                  ><Trash2 size={12}/>Detach</button>
                {/if}
              </div>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="muted">No network interfaces attached to this instance.</p>
  {/if}
</div>
