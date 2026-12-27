<script lang="ts">
  import { page } from '$app/state';
  import { kinds, views } from '$lib/model';
  import { routeContext } from '$lib/scopeLinks';
  import Session from '$lib/Session.svelte';
  import Shell from '$lib/Shell.svelte';

  const current = $derived(kinds.find(k => k === page.params.view));
  const resourceID = $derived(page.params.id ? decodeURIComponent(page.params.id) : undefined);
  const ctx = $derived(routeContext(page.url));
</script>
<svelte:head><title>{current ? views[current][0] : 'Overview'} · LatticeVE</title></svelte:head>
<Session>
  {#snippet children(session)}
    <Shell {current} {resourceID} routeScope={ctx.scope} initialTab={ctx.tab} {...session}/>
  {/snippet}
</Session>
