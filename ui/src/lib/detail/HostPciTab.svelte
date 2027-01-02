<script lang="ts">
  import { RefreshCw, Cpu } from '@lucide/svelte';
  import { unwrap, type Client } from '../api';
  import { message } from '../catalog.svelte';
  import type { components } from '../schema';
  import Badge from '../Badge.svelte';

  type HostPCIDevice = components['schemas']['HostPCIDevice'];

  let {
    zoneID,
    hostID,
    iommuEnabled = false,
    refreshTick = 0,
    mutationBlocked = '',
    client,
    notify
  }: {
    zoneID: string;
    hostID: string;
    iommuEnabled?: boolean;
    refreshTick?: number;
    mutationBlocked?: string;
    client: Client;
    notify: (msg: string) => void;
  } = $props();

  let devices = $state<HostPCIDevice[]>([]);
  let loading = $state(false);
  let busyID = $state('');
  let error = $state('');
  let loadSeq = 0;

  async function loadDevices() {
    if (!zoneID || !hostID) return;
    const seq = ++loadSeq;
    loading = true;
    error = '';
    try {
      const res = await unwrap(client.GET('/api/v1/zones/{zoneID}/hosts/{hostID}/pci-devices', {
        params: { path: { zoneID, hostID } }
      }));
      if (seq !== loadSeq) return;
      devices = res.pci_devices ?? [];
    } catch (err) {
      if (seq !== loadSeq) return;
      error = message(err);
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    zoneID;
    hostID;
    refreshTick;
    void loadDevices();
  });

  async function togglePassthrough(dev: HostPCIDevice) {
    if (busyID || mutationBlocked) return;
    busyID = dev.id;
    error = '';
    const next = !dev.passthrough_enabled;
    try {
      await unwrap(client.PATCH('/api/v1/zones/{zoneID}/hosts/{hostID}/pci-devices/{deviceID}', {
        params: { path: { zoneID, hostID, deviceID: dev.id } },
        body: { passthrough_enabled: next }
      }));
      await loadDevices();
      notify(`${next ? 'Enabled' : 'Disabled'} passthrough for ${dev.pci_address}.`);
    } catch (err) {
      error = message(err);
    } finally {
      busyID = '';
    }
  }
</script>

<div class="grid gap-4">
  <div class="row flex-wrap gap-2">
    <div class="row gap-2">
      <Cpu size={15} class="muted"/>
      <span class="text-xs muted">
        {#if iommuEnabled}
          IOMMU is enabled on this host. Enable passthrough for devices you want to assign to KVM VMs.
        {:else}
          IOMMU groups were not reported by this host. Enable <code class="mono">intel_iommu=on</code> or <code class="mono">amd_iommu=on</code> on the host kernel to pass through GPUs and PCIe devices.
        {/if}
      </span>
    </div>
    <span class="spacer"></span>
    <button class="btn small" type="button" disabled={loading || !!busyID} onclick={() => loadDevices()}>
      <RefreshCw size={13}/>Refresh
    </button>
  </div>

  {#if error}
    <p class="error text-xs" role="alert">{error}</p>
  {/if}

  {#if loading && devices.length === 0}
    <p class="muted text-xs">Loading PCI devices…</p>
  {:else if devices.length}
    <table class="sub-table">
      <thead>
        <tr>
          <th>Address</th>
          <th>Device</th>
          <th>Type</th>
          <th>IOMMU Group</th>
          <th>Driver</th>
          <th>Status</th>
          <th class="text-right">Passthrough</th>
        </tr>
      </thead>
      <tbody>
        {#each devices as dev (dev.id)}
          <tr>
            <td class="mono font-medium">{dev.pci_address}</td>
            <td>
              <div class="font-medium">{dev.device_name || `${dev.vendor_id}:${dev.device_id}`}</div>
              <div class="mono text-xs muted">{dev.vendor_id}:{dev.device_id} · class {dev.pci_class}</div>
            </td>
            <td><Badge value={dev.device_type}/></td>
            <td class="mono">{dev.iommu_group >= 0 ? dev.iommu_group : '—'}</td>
            <td class="mono text-xs">
              {#if dev.vfio_bound}
                <Badge value="vfio-pci"/>
              {:else}
                {dev.driver || '—'}
              {/if}
            </td>
            <td>
              {#if !dev.present}
                <Badge value="absent"/>
              {:else if dev.in_use}
                <Badge value="in_use"/>
              {:else if dev.passthrough_enabled}
                <Badge value="enabled"/>
              {:else}
                <Badge value="disabled"/>
              {/if}
            </td>
            <td class="text-right">
              <button
                class={dev.passthrough_enabled ? 'btn small' : 'btn small primary'}
                type="button"
                disabled={!!busyID || !!mutationBlocked || (!dev.passthrough_enabled && (!dev.present || dev.iommu_group < 0)) || (dev.passthrough_enabled && dev.in_use)}
                title={mutationBlocked || (dev.in_use ? 'Detach from VM before disabling' : dev.iommu_group < 0 ? 'Device has no IOMMU group' : '')}
                onclick={() => togglePassthrough(dev)}
              >
                {dev.passthrough_enabled ? 'Disable' : 'Enable'}
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="muted text-xs">No passthrough-eligible PCI devices have been reported by this host yet.</p>
  {/if}
</div>
