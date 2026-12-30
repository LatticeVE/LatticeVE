<script lang="ts">
  import { DropdownMenu } from 'bits-ui';
  import { Check, ChevronDown, ChevronRight, Home, List, Pencil, Plus, RefreshCw, Trash2, Waypoints } from '@lucide/svelte';
  import type { Catalog } from './catalog.svelte';
  import type { RequestAction, Row } from './model';
  import { scopedHref } from './scopeLinks';
  import Badge from './Badge.svelte';

  let { catalog, active, inventory, request, select, refresh, blocked }: {
    catalog: Catalog;
    active?: Row;
    inventory: boolean;
    request: RequestAction;
    select: (row: Row) => void;
    refresh: () => void;
    blocked?: string;
  } = $props();
  const listHref = $derived(scopedHref('/vpcs', catalog.scope, 'List'));
  const createBlocked = $derived(!catalog.project || !!catalog.missing('vpcs') || !!catalog.stale.vpcs);
</script>

<header class="panel vpc-header">
  <div class="identity">
    <nav aria-label="Breadcrumb" class="muted text-xs">
      <a href={scopedHref('/', catalog.scope)}><Home size={12}/>Dashboard</a>
      <ChevronRight size={12}/>Network<ChevronRight size={12}/>
      <a class="current" href={listHref}>VPCs</a>
    </nav>
    <div class="name-row">
      {#if active}
        <h1>
          <DropdownMenu.Root>
            <DropdownMenu.Trigger class="vpc-switch" aria-label={`Switch VPC: ${active.name}`} title={active.name}>
              <span class="truncate">{active.name}</span><ChevronDown size={17}/>
            </DropdownMenu.Trigger>
            <DropdownMenu.Portal>
              <DropdownMenu.Content align="start" sideOffset={7} class="floating dropdown vpc-choices">
                <p class="text-xs muted px-2 py-1.5">VPCs in {catalog.project?.name}</p>
                {#each catalog.data.vpcs as vpc (vpc.id)}
                  <DropdownMenu.Item class="option" onSelect={() => select(vpc)}>
                    <span class="grid gap-0.5 min-w-0 flex-1">
                      <span class="truncate">{vpc.name}</span>
                      <span class="text-xs muted"><span class="mono">{vpc.cidr}</span> · {catalog.data.zones.find(z=>z.id===vpc.zone_id)?.name ?? vpc.state}</span>
                    </span>
                    {#if vpc.id === active?.id}<Check size={15} color="var(--accent)"/><span class="sr-only">Selected</span>{/if}
                  </DropdownMenu.Item>
                {/each}
              </DropdownMenu.Content>
            </DropdownMenu.Portal>
          </DropdownMenu.Root>
        </h1>
        <Badge value={active.state}/>
      {:else}
        <h1>VPCs</h1>
      {/if}
      <span class="project muted text-xs">Project · {catalog.project?.name ?? 'None selected'}</span>
    </div>
  </div>
  <div class="controls">
    <button type="button" class="btn refresh" disabled={catalog.loading} aria-label="Refresh VPCs" title="Refresh VPCs" onclick={refresh}>
      <RefreshCw size={15} class={catalog.loading ? 'animate-spin' : ''}/>
    </button>
    {#if active}
      <a href={listHref} class="btn"><List size={15}/>All VPCs</a>
    {:else if inventory && catalog.data.vpcs.length}
      <a class="btn" href={scopedHref('/vpcs', catalog.scope)}><Waypoints size={15}/>Topology</a>
    {/if}
    <button type="button" class={['btn',{ primary: !active }]} disabled={createBlocked} onclick={() => request('create')}><Plus size={16}/>Create VPC</button>
    {#if active}
      <span class="divider"></span>
      <DropdownMenu.Root>
        <DropdownMenu.Trigger class="btn" disabled={!!blocked} title={blocked}>Actions <ChevronDown size={14}/></DropdownMenu.Trigger>
        <DropdownMenu.Portal>
          <DropdownMenu.Content class="floating dropdown" align="end" sideOffset={6}>
            <DropdownMenu.Item class="option" onSelect={()=>active && request('edit',[active])}><Pencil size={14}/>Rename VPC</DropdownMenu.Item>
            <DropdownMenu.Item class="option text-error" onSelect={()=>active && request('delete',[active])}><Trash2 size={14}/>Delete VPC</DropdownMenu.Item>
          </DropdownMenu.Content>
        </DropdownMenu.Portal>
      </DropdownMenu.Root>
    {/if}
  </div>
</header>

<style>
  .vpc-header {display:flex;align-items:center;justify-content:space-between;gap:14px 20px;min-height:88px;margin-bottom:16px;padding:14px 20px}
  .identity {min-width:0;display:grid;gap:6px;flex:1}
  nav,nav a,.name-row,.controls,.identity :global(.vpc-switch) {display:flex;align-items:center;gap:6px}
  nav a:hover,.identity :global(.vpc-switch:hover){color:var(--accent)}
  .current {font-weight:500;color:var(--soft)}
  .name-row {gap:12px;min-width:0}
  .name-row h1 {min-width:0;max-width:100%}
  .identity :global(.vpc-switch){gap:9px;width:100%;text-align:left;letter-spacing:inherit}
  .identity :global(.vpc-switch svg){color:var(--soft)}
  :global(.vpc-choices){width:min(320px,calc(100vw - 32px))}
  .project {padding-left:12px;border-left:1px solid var(--line);max-width:46%;white-space:nowrap;text-overflow:ellipsis;overflow:hidden}
  .controls {gap:8px;flex:none}
  .divider {height:20px;border-left:1px solid var(--border-strong);margin:0 4px}
  .refresh {padding:0;width:34px;color:var(--soft)}
  @media(max-width:800px){.vpc-header{align-items:stretch;flex-direction:column;padding:14px 16px}.controls{flex-wrap:wrap}.identity{flex:auto}}
  @media(max-width:480px){.controls{gap:5px;display:grid;grid-template-columns:34px repeat(3,auto);justify-content:start}.controls :global(.btn){font-size:12px;padding-inline:8px;gap:3px}.divider,.controls a :global(svg){display:none}}
  @media(max-width:380px){.controls :global(.btn svg:not(.lucide-refresh-cw)){display:none}.controls :global(.btn){padding-inline:6px}.vpc-header{padding-inline:10px}}
</style>
