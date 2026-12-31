<script lang="ts">
  import { page } from '$app/state';
  import { kinds, views } from '$lib/model';
  import { routeContext } from '$lib/scopeLinks';
  import Session from '$lib/Session.svelte';
  import Shell from '$lib/Shell.svelte';

  const viewParam = $derived(page.params.view === 'vm-offerings' ? 'instance-types' : page.params.view);
  const current = $derived(kinds.find(k => k === viewParam));
  const setup = $derived(page.params.view === 'setup');
  const profile = $derived(page.params.view === 'profile');
  const resourceID = $derived(page.params.id || undefined);
  const ctx = $derived(routeContext(page.url));
</script>
<svelte:head><title>{setup ? 'Setup Wizard' : profile ? 'Profile & settings' : current ? views[current][0] : 'Overview'} · LatticeVE</title></svelte:head>
<Session>
  {#snippet children(session)}
    <Shell {current} {setup} {profile} {resourceID} routeScope={ctx.scope} initialTab={ctx.tab} {...session}/>
  {/snippet}
</Session>
