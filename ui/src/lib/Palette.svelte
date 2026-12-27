<script lang="ts">
  import { Command, Dialog } from 'bits-ui';
  import { Search, ArrowUpRight, LayoutDashboard } from '@lucide/svelte';
  import { kinds, views, keyOf, nameOf, systemOnlyKinds, type Data, type Kind, type Row, type Scope } from './model';
  import { scopedHref } from './scopeLinks';
  let { data, scope, canViewSystem = true, close, inspect }: {
    data: Data; scope?: Partial<Scope>; canViewSystem?: boolean; close:()=>void; inspect:(k: Kind, r: Row)=>void;
  } = $props();
  let query = $state('');
  const visibleKinds = $derived(kinds.filter(k => canViewSystem || !systemOnlyKinds.has(k)));
  const matches = $derived.by(() => {
    const q = query.trim().toLowerCase();
    const items: {kind:Kind;row:Row}[] = [];
    if (!q) return items;
    for (const kind of visibleKinds) for (const row of data[kind]) {
      if ([keyOf(row),nameOf(row),row.management_address].some(v=>v?.toLowerCase().includes(q))) items.push({kind,row});
      if (items.length >= 60) return items;
    }
    return items;
  });
  function go(route: string) { location.hash = scopedHref('/' + route, scope ?? {}); close(); }
</script>
<Dialog.Root open onOpenChange={(o)=>{if(!o)close()}}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content class="floating fixed top-[13dvh] left-1/2 -translate-x-1/2 w-[min(550px,94vw)] overflow-hidden">
      <Dialog.Title class="sr-only">Search resources and pages</Dialog.Title>
      <Dialog.Description class="sr-only">Search by name or ID in the current context</Dialog.Description>
      <Command.Root label="Search" loop shouldFilter={false}>
        <div class="row px-4 py-3 border-b border-border"><Search size={17} class="muted"/><Command.Input class="flex-1 outline-none py-1" placeholder="Search resources by name or ID…" bind:value={query}/><kbd class="key">Esc</kbd></div>
        <Command.List class="max-h-[60dvh] overflow-y-auto p-2">
          <Command.Viewport>
            <Command.Empty class="p-5 muted text-center">No matching resources or pages.</Command.Empty>
            {#each matches as {kind,row}}
              {const Icon = $derived(views[kind][1])}
              <Command.Item class="option" value={kind+keyOf(row)} onSelect={()=>{close();inspect(kind,row)}}>
                <Icon size={16} class="muted"/>
                <span class="result-label">
                  <span>{nameOf(row)}</span>
                  <span class="muted text-xs">{views[kind][0]}</span>
                </span>
              </Command.Item>
            {/each}
            {#if 'overview'.includes(query.toLowerCase())}<Command.Item class="option" value="overview" onSelect={()=>go('')}><LayoutDashboard size={16}/>Overview<span class="spacer"></span><ArrowUpRight size={15} class="muted"/></Command.Item>{/if}
            {#each visibleKinds.filter(k=>views[k][0].toLowerCase().includes(query.toLowerCase()) || k.includes(query.toLowerCase())) as k}
              {const Icon = $derived(views[k][1])}
              <Command.Item class="option" value={k} onSelect={()=>go(k)}><Icon size={16}/>{views[k][0]}<span class="spacer"></span><ArrowUpRight size={15} class="muted"/></Command.Item>
            {/each}
          </Command.Viewport>
        </Command.List>
      </Command.Root>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
<style>
  .result-label{display:flex;justify-content:space-between;gap:4px 12px;flex:1;min-width:0;overflow-wrap:anywhere}
  .result-label .muted{flex:none}
  @media(max-width:480px){.result-label{display:grid}}
</style>
