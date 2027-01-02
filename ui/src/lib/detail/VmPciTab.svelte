<script lang="ts">
  import { Plus, RefreshCw, Trash2 } from '@lucide/svelte';
  import { unwrap, type Client } from '../api';
  import { message } from '../catalog.svelte';
  import type { components } from '../schema';
  import Badge from '../Badge.svelte';

  type HostPCIDevice = components['schemas']['HostPCIDevice'];

  let {
    projectID,
    vmID,
    vmState,
    vmHostID = '',
    isFirecracker = false,
    refreshTick = 0,
    mutationBlocked = '',
    client,
    notify
  }: {
    projectID: string;
    vmID: string;
    vmState: string;
    vmHostID?: string;
    isFirecracker?: boolean;
    refreshTick?: number;
    mutationBlocked?: string;
    client: Client;
    notify: (msg: string) => void;
  } = $props();

  let attached = $state<HostPCIDevice[]>([]);
  let available = $state<HostPCIDevice[]>([]);
  let selectedDeviceID = $state('');
  let loading = $state(false);
  let busy = $state(false);
  let error = $state('');
  let loadSeq = 0;

  const isStopped = $derived(vmState === 'stopped');
  const canModify = $derived(isStopped && !isFirecracker && !!vmHostID && !busy && !mutationBlocked);

  async function loadAll() {
    if (!projectID || !vmID || isFirecracker) return;
    const seq = ++loadSeq;
    loading = true;
    error = '';
    try {
      const attRes = await unwrap(client.GET('/api/v1/projects/{projectID}/vms/{vmID}/pci-devices', {
        params: { path: { projectID, vmID } }
      }));
      if (seq !== loadSeq) return;
      attached = attRes.pci_devices ?? [];

      if (vmHostID) {
        const avRes = await unwrap(client.GET('/api/v1/projects/{projectID}/pci-devices', {
          params: {
            path: { projectID },
            query: { host_id: vmHostID, available_only: true }
          }
        }));
        if (seq !== loadSeq) return;
        available = avRes.pci_devices ?? [];
      } else {
        available = [];
      }
      if (selectedDeviceID && !available.some(dev => dev.id === selectedDeviceID)) {
        selectedDeviceID = '';
      }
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
    vmHostID;
    isFirecracker;
    refreshTick;
    void loadAll();
  });

  async function attachDevice() {
    if (!selectedDeviceID || !canModify) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/pci-devices', {
        params: { path: { projectID, vmID } },
        body: { pci_device_id: selectedDeviceID }
      }));
      selectedDeviceID = '';
      await loadAll();
      notify('PCI device attached to VM.');
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  async function detachDevice(dev: HostPCIDevice) {
    if (!canModify) return;
    busy = true;
    error = '';
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/vms/{vmID}/pci-devices/{deviceID}', {
        params: { path: { projectID, vmID, deviceID: dev.id } }
      }));
      await loadAll();
      notify(`Detached PCI device ${dev.pci_address}.`);
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="grid gap-4">
  {#if isFirecracker}
    <p class="muted text-xs">PCI/GPU passthrough is only supported for KVM (libvirt) instances, not Firecracker microVMs.</p>
  {:else}
    <div class="row flex-wrap gap-2">
      <span class="text-xs muted">
        {#if !vmHostID}
          The instance must be placed on a host before attaching PCI/GPU devices.
        {:else if !isStopped}
          Stop the instance to attach or detach PCI/GPU passthrough devices. Live/cold migration is disabled while devices are attached.
        {:else}
          Attached PCI/GPU devices ({attached.length}/8). Devices in the same IOMMU group must belong to the same VM.
        {/if}
      </span>
      <span class="spacer"></span>
      <button class="btn small" type="button" disabled={loading || busy} onclick={() => loadAll()}>
        <RefreshCw size={13}/>Refresh
      </button>
    </div>

    {#if vmHostID && attached.length < 8}
      <div class="row flex-wrap gap-2">
        <select
          class="input small"
          style="min-width: 280px"
          aria-label="Available PCI device"
          bind:value={selectedDeviceID}
          disabled={!canModify || available.length === 0}
        >
          <option value="">{available.length === 0 ? 'No passthrough devices available on host' : 'Select PCI/GPU device…'}</option>
          {#each available as dev (dev.id)}
            <option value={dev.id}>
              {dev.pci_address} — {dev.device_name || `${dev.vendor_id}:${dev.device_id}`} ({dev.device_type}, IOMMU {dev.iommu_group})
            </option>
          {/each}
        </select>
        <button
          class="btn small primary"
          type="button"
          disabled={!canModify || !selectedDeviceID}
          title={mutationBlocked}
          onclick={() => attachDevice()}
        >
          <Plus size={13}/>Attach device
        </button>
      </div>
    {/if}

    {#if error}
      <p class="error text-xs" role="alert">{error}</p>
    {/if}

    {#if loading && attached.length === 0}
      <p class="muted text-xs">Loading attached PCI devices…</p>
    {:else if attached.length}
      <table class="sub-table">
        <thead>
          <tr>
            <th>Address</th>
            <th>Device</th>
            <th>Type</th>
            <th>IOMMU Group</th>
            <th>Driver</th>
            <th class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each attached as dev (dev.id)}
            <tr>
              <td class="mono font-medium">{dev.pci_address}</td>
              <td>
                <div class="font-medium">{dev.device_name || `${dev.vendor_id}:${dev.device_id}`}</div>
                <div class="mono text-xs muted">{dev.vendor_id}:{dev.device_id}</div>
              </td>
              <td><Badge value={dev.device_type}/></td>
              <td class="mono">{dev.iommu_group >= 0 ? dev.iommu_group : '—'}</td>
              <td class="mono text-xs">{dev.vfio_bound ? 'vfio-pci' : dev.driver || '—'}</td>
              <td class="text-right">
                <button
                  class="icon"
                  type="button"
                  disabled={!canModify}
                  aria-label={`Detach ${dev.pci_address}`}
                  title={mutationBlocked || (!isStopped ? 'Stop VM to detach' : 'Detach PCI device')}
                  onclick={() => detachDevice(dev)}
                >
                  <Trash2 size={14}/>
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted text-xs">No PCI/GPU passthrough devices attached to this instance.</p>
    {/if}
  {/if}
</div>
