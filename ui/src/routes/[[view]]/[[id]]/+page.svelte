<script lang="ts">
  import { page } from '$app/state';
  import { kinds, views } from '$lib/model';
  import { routeContext } from '$lib/scopeLinks';
  import Session from '$lib/Session.svelte';
  import Shell from '$lib/Shell.svelte';

  const current = $derived(kinds.find(k => k === page.params.view));
  const setup = $derived(page.params.view === 'setup');
  const resourceID = $derived(page.params.id ? decodeURIComponent(page.params.id) : undefined);
  const ctx = $derived(routeContext(page.url));
</script>
<svelte:head><title>{setup ? 'Setup Wizard' : current ? views[current][0] : 'Overview'} · LatticeVE</title></svelte:head>
<Session>
  {#snippet children(session)}
    <Shell {current} {setup} {resourceID} routeScope={ctx.scope} initialTab={ctx.tab} {...session}/>
  {/snippet}
</Session>
