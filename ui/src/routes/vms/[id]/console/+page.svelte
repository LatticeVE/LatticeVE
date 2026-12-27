<script lang="ts">
  import type { PageProps } from './$types';
  import { LoaderCircle } from '@lucide/svelte';
  import { unwrap } from '$lib/api';
  import type { Client } from '$lib/api';
  import { message } from '$lib/catalog.svelte';
  import { consoleUnavailable } from '$lib/consoleAvailability';
  import Session from '$lib/Session.svelte';
  import VmConsole from '$lib/VmConsole.svelte';

  let { params }: PageProps = $props();
  const projectID = new URLSearchParams(location.search).get('projectID');
  async function findVM(client: Client, id: string) {
    if (!projectID) throw new Error('Open the console from a project’s VM inventory to select its scope.');
    const { vms } = await unwrap(client.GET('/api/v1/projects/{projectID}/vms', { params: { path: { projectID } } }));
    const vm = vms.find(item => item.id === id);
    if (!vm) throw new Error('This VM is not available in the selected project.');
    return vm;
  }
</script>
<svelte:head><title>VM console · LatticeVE</title></svelte:head>
<Session standalone>
  {#snippet children(session)}
    <main class="h-dvh">
      {#await findVM(session.client, params.id)}
        <p class="row justify-center h-full muted" role="status"><LoaderCircle class="animate-spin" size={17}/>Loading VM…</p>
      {:then vm}
        <VmConsole vmID={vm.id} projectID={vm.project_id} name={vm.name}
          unavailable={consoleUnavailable(vm)} consoleClient={session.consoleClient} standalone/>
      {:catch error}
        <div class="grid place-content-center h-full p-5 gap-4">
          <p role="alert" class="error">{message(error)}</p><a class="link" href="#/vms">Return to instances</a>
        </div>
      {/await}
    </main>
  {/snippet}
</Session>
