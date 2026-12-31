<script lang="ts">
  import { untrack } from 'svelte';
  import { Command, Dialog } from 'bits-ui';
  import { Search, ArrowUpRight, LayoutDashboard } from '@lucide/svelte';
  import { hiddenNavKinds, kinds, views, keyOf, nameOf, systemOnlyKinds, type Data, type Kind, type Row, type Scope } from './model';
  import { scopedHref } from './scopeLinks';
  let { data, scope, canViewSystem = true, close, inspect }: {
    data: Data; scope?: Partial<Scope>; canViewSystem?: boolean; close:()=>void; inspect:(k: Kind, r: Row)=>void;
  } = $props();
  let query = $state('');
  let selected = $state('');
  let inputEl = $state<HTMLInputElement | null>(null);
  const visibleKinds = $derived(kinds.filter(k => !hiddenNavKinds.has(k) && (canViewSystem || !systemOnlyKinds.has(k))));
  const matches = $derived.by(() => {
    const q = query.trim().toLowerCase();
    const items: {kind:Kind;row:Row;value:string}[] = [];
    if (!q) return items;
    for (const kind of visibleKinds) for (const row of data[kind]) {
      if ([keyOf(row),nameOf(row),row.management_address].some(v=>v?.toLowerCase().includes(q))) {
        items.push({ kind, row, value: `${kind}:${keyOf(row)}` });
      }
      if (items.length >= 60) return items;
    }
    return items;
  });
  const matchingPages = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return visibleKinds.filter(k => views[k][0].toLowerCase().includes(q) || k.includes(q));
  });
  const showOverview = $derived('overview'.includes(query.trim().toLowerCase()));
  const allValues = $derived([
    ...matches.map(m => m.value),
    ...(showOverview ? ['page:overview'] : []),
    ...matchingPages.map(k => `page:${k}`)
  ]);

  // Always keep a valid result highlighted when opening or typing, without
  // clobbering keyboard selection during background catalog polls.
  let lastQuery = '';
  $effect(() => {
    const q = query;
    const list = allValues;
    const current = untrack(() => selected);
    if (q !== lastQuery || !current || !list.includes(current)) {
      lastQuery = q;
      selected = list[0] ?? '';
    }
  });

  function go(route: string) { location.hash = scopedHref('/' + route, scope ?? {}); close(); }
</script>
<Dialog.Root open onOpenChange={(o)=>{if(!o)close()}}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content class="floating fixed top-[13dvh] left-1/2 -translate-x-1/2 w-[min(550px,94vw)] overflow-hidden"
      onOpenAutoFocus={e => { e.preventDefault(); inputEl?.focus(); }}>
      <Dialog.Title class="sr-only">Search resources and pages</Dialog.Title>
      <Dialog.Description class="sr-only">Search by name or ID in the current context</Dialog.Description>
      <Command.Root label="Search" loop shouldFilter={false} bind:value={selected}>
        <div class="row px-4 py-3 border-b border-border">
          <Search size={17} class="muted"/>
          <Command.Input bind:ref={inputEl} autofocus class="flex-1 outline-none py-1" placeholder="Search resources by name or ID…" bind:value={query}/>
          <kbd class="key">Esc</kbd>
        </div>
        <Command.List class="max-h-[60dvh] overflow-y-auto p-2">
          <Command.Viewport>
            {#if !allValues.length}
              <div class="p-5 muted text-center text-sm">No matching resources or pages.</div>
            {/if}
            {#each matches as { kind, row, value } (value)}
              {const Icon = $derived(views[kind][1])}
              <Command.Item class="option" {value} onSelect={()=>{close();inspect(kind,row)}}>
                <Icon size={16} class="muted"/>
                <span class="result-label">
                  <span>{nameOf(row)}</span>
                  <span class="muted text-xs">{views[kind][0]}</span>
                </span>
              </Command.Item>
            {/each}
            {#if showOverview}
              <Command.Item class="option" value="page:overview" onSelect={()=>go('')}>
                <LayoutDashboard size={16}/>Overview<span class="spacer"></span><ArrowUpRight size={15} class="muted"/>
              </Command.Item>
            {/if}
            {#each matchingPages as k (k)}
              {const Icon = $derived(views[k][1])}
              <Command.Item class="option" value={`page:${k}`} onSelect={()=>go(k)}>
                <Icon size={16}/>{views[k][0]}<span class="spacer"></span><ArrowUpRight size={15} class="muted"/>
              </Command.Item>
            {/each}
          </Command.Viewport>
        </Command.List>
        <div class="palette-footer muted">
          <span><kbd class="key">↑</kbd> <kbd class="key">↓</kbd> Navigate</span>
          <span><kbd class="key">↵</kbd> Open</span>
          <span><kbd class="key">Esc</kbd> Close</span>
        </div>
      </Command.Root>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
<style>
  .result-label{display:flex;justify-content:space-between;gap:4px 12px;flex:1;min-width:0;overflow-wrap:anywhere}
  .result-label .muted{flex:none}
  .palette-footer{display:flex;align-items:center;gap:14px;padding:8px 14px;border-top:1px solid var(--line);font-size:11.5px;background:var(--side)}
  .palette-footer span{display:inline-flex;align-items:center;gap:5px}
  @media(max-width:480px){.result-label{display:grid}}
</style>
