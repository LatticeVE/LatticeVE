<script module lang="ts">
  import type { SortingState } from '@tanstack/svelte-table';

  export type InventoryMemory = {
    search?: string;
    filter?: string;
    zoneFilter?: string;
    sorting?: SortingState;
    pageIndex?: number;
    scrollTop?: number;
    scrollLeft?: number;
  };
</script>

<script lang="ts">
  import { untrack, type Snippet } from 'svelte';
  import {
    ArrowDown, ArrowUp, Check, ChevronDown, ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, ChevronsUpDown,
    CircleCheckBig, CircleHelp, Clock3, Columns3, Download, Expand, Link2, ListFilter,
    MapPin, Pencil, Play, Plus, RotateCcw, Search, Shield, Square, SquareTerminal, Trash2, Unlink, Upload, X
  } from '@lucide/svelte';
  import { Popover } from 'bits-ui';
  import {
    createSortedRowModel, createTable, functionalUpdate, rowSelectionFeature, rowSortingFeature,
    sortFn_alphanumeric, sortFn_basic, tableFeatures, type ColumnDef
  } from '@tanstack/svelte-table';
  import Badge from './Badge.svelte';
  import Copy from './Copy.svelte';
  import { columns, display, referencedName, references, type Field } from './columns';
  import { consoleUnavailable } from './consoleAvailability';
  import { keyOf, nameOf, templateState, title, views, type Data, type Kind, type RequestAction, type Row } from './model';
  import { roleLabel } from './roles';

  let { kind, rows, data, memory, toolbar, inspect, request }: {
    kind: Kind;
    rows: Row[];
    data: Data;
    memory: InventoryMemory;
    toolbar?: Snippet;
    inspect: (row: Row, tab?: 'Console') => void;
    request: RequestAction;
  } = $props();

  const pageSizes = [10, 20, 50, 100] as const;
  const pageSizeStorageKey = 'lattice-inventory-page-size';

  function loadPageSize(): number {
    try {
      const saved = Number(localStorage.getItem(pageSizeStorageKey));
      if (pageSizes.includes(saved as (typeof pageSizes)[number])) return saved;
    } catch { /* Storage may be disabled. */ }
    return 20;
  }

  // Shell keys the inventory by scope. Initialize from that scope's session state.
  let search = $state(untrack(() => memory.search ?? ''));
  let filter = $state(untrack(() => memory.filter ?? ''));
  let zoneFilter = $state(untrack(() => memory.zoneFilter ?? ''));
  let sorting = $state.raw<SortingState>(untrack(() => memory.sorting ?? []));
  let hidden = $state.raw<string[]>(untrack(() => loadHidden(kind)));
  let pageSize = $state(untrack(() => loadPageSize()));
  let pageIndex = $state(untrack(() => memory.pageIndex ?? 0));
  let viewport: HTMLDivElement | undefined = $state();
  let grid: HTMLTableElement | undefined = $state();
  let horizontalOverflow = $state(false);
  let atActions = $state(false);
  const view = $derived(views[kind][0]);
  const ResourceIcon = $derived(views[kind][1]);
  const recordLabel = $derived(kind === 'jobs' ? 'job' : 'record');
  const fields = $derived(columns[kind]);
  const visibleFields = $derived(fields.filter((field, i) => i === 0 || !hidden.includes(field.key)));
  const names = $derived(references(fields, data));
  const filterKey = $derived(kind === 'members' ? 'role' : fields.find((field) => field.format === 'state')?.key);
  const zoneOptions = $derived(data.zones.filter(zone => rows.some(row => row.zone_id === zone.id)));
  const hasZoneFilter = $derived(zoneOptions.length > 1);
  const activeZoneFilter = $derived(hasZoneFilter && zoneOptions.some(zone => zone.id === zoneFilter) ? zoneFilter : '');
  const stateValue = (row: Row) => (kind === 'templates' || kind === 'isos') ? templateState(row) : (filterKey ? row[filterKey] : undefined);
  const options = $derived.by(() => {
    if (!filterKey) return [];
    const values = new Set<string>();
    for (const row of rows) {
      const value = stateValue(row);
      if (typeof value === 'string' && value) values.add(value);
    }
    if (filter) values.add(filter);
    return Array.from(values).sort();
  });

  // Search all inventory fields, even hidden columns, and the full underlying keys.
  const query = $derived(search.trim().toLowerCase());
  function matches(row: Row) {
    if (filterKey && filter && stateValue(row) !== filter) return false;
    if (activeZoneFilter && row.zone_id !== activeZoneFilter) return false;
    if (!query || keyOf(row).toLowerCase().includes(query)) return true;
    return fields.some((field) => {
      const value = row[field.key];
      const label = referencedName(field, row, names, data) ?? display(field, row);
      if ((value == null || value === '') && label === '—') return false;
      if (value != null && String(value).toLowerCase().includes(query)) return true;
      return label.toLowerCase().includes(query);
    });
  }
  const filtered = $derived(query || filter || activeZoneFilter ? rows.filter(matches) : rows);
  const numeric = (field: Field) => field.format === 'number' || field.format === 'bytes';
  const features = tableFeatures({
    rowSelectionFeature,
    rowSortingFeature,
    sortedRowModel: createSortedRowModel(),
    sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic }
  });
  const definitions = $derived(fields.map<ColumnDef<typeof features, Row>>((field) => ({
    id: field.key,
    header: field.label,
    accessorFn: (row) => {
      const value = row[field.key];
      const ref = referencedName(field, row, names, data);
      if (value == null || value === '') return ref || undefined;
      if (field.format === 'date') return Date.parse(value);
      return ref ?? value;
    },
    sortFn: numeric(field) || field.format === 'date' || field.format === 'boolean' ? 'basic' : 'alphanumeric',
    sortUndefined: 'last',
    sortDescFirst: field.format === 'date'
  })));
  const table = createTable({
    features,
    get columns() { return definitions; },
    get data() { return filtered; },
    state: { get sorting() { return sorting; } },
    onSortingChange: (next) => {
      sorting = functionalUpdate(next, sorting);
      memory.sorting = sorting;
    },
    getRowId: keyOf,
    enableMultiSort: false
  });
  const visible = $derived(table.getRowModel().rows);
  const totalRows = $derived(visible.length);
  const pageCount = $derived(Math.max(1, Math.ceil(totalRows / pageSize)));
  const safePage = $derived(Math.min(Math.max(0, pageIndex), pageCount - 1));
  const pageStart = $derived(safePage * pageSize);
  const pageEnd = $derived(Math.min(totalRows, pageStart + pageSize));
  const pageRows = $derived(visible.slice(pageStart, pageEnd));

  const selected = $derived(table.getSelectedRowModel().rows.map((item) => item.original));
  const pageSelectedCount = $derived(pageRows.filter((item) => item.getIsSelected()).length);
  const allPageSelected = $derived(pageRows.length > 0 && pageSelectedCount === pageRows.length);
  let partial = $derived(pageSelectedCount > 0 && pageSelectedCount < pageRows.length);
  const bulk = $derived.by(() => {
    if (kind !== 'vms' || !selected.length) return;
    const state = selected[0].state;
    if (!selected.every((vm) => vm.state === state && vm.observed_generation === vm.desired_generation)) return;
    if (state === 'stopped') return 'start';
    if (state === 'running') return 'stop';
  });

  function canDeleteRow(k: Kind, row: Row): boolean {
    switch (k) {
      case 'vms':
        return row.observed_generation === row.desired_generation && ['running', 'stopped', 'error'].includes(row.state);
      case 'clusters':
        return !['deleted', 'deleting'].includes(row.state);
      case 'instance-types':
      case 'templates':
      case 'ssh-keys':
      case 'instance-groups':
      case 'affinity-groups':
      case 'autoscale-groups':
      case 'zones':
      case 'projects':
        return true;
      case 'isos':
        return row.state !== 'deleting' && !row.attached_vm_id;
      case 'volumes':
        return row.state !== 'deleting' && row.state !== 'attached';
      case 'volume-snapshots':
      case 'vm-snapshots':
      case 'vpcs':
      case 'networks':
      case 'security-groups':
      case 'floating-ips':
      case 'load-balancers':
      case 'vpc-peerings':
      case 'port-forwarding':
      case 'vpn-tunnels':
      case 'bgp-peers':
        return row.state !== 'deleting';
      case 'invites':
        return row.state === 'pending';
      case 'api-keys':
        return row.state === 'active';
      default:
        return false;
    }
  }

  const deletableSelected = $derived(selected.filter((row) => canDeleteRow(kind, row)));
  const deleteVerb = $derived(kind === 'floating-ips' ? 'Release' : (kind === 'invites' || kind === 'api-keys') ? 'Revoke' : 'Delete');

  function columnStorageKey(k: Kind) {
    return `lattice-inventory-columns-${k}`;
  }

  function defaultHiddenColumns(k: Kind): string[] {
    return columns[k].filter((f, i) => i > 0 && f.defaultHidden).map((f) => f.key);
  }

  function loadHidden(k: Kind): string[] {
    try {
      const raw = localStorage.getItem(columnStorageKey(k));
      if (raw === null) return defaultHiddenColumns(k);
      const saved: unknown = JSON.parse(raw);
      if (Array.isArray(saved)) {
        const valid = new Set(columns[k].map((f) => f.key));
        return saved.filter((key): key is string => typeof key === 'string' && valid.has(key));
      }
    } catch { /* Storage may be disabled. */ }
    return defaultHiddenColumns(k);
  }

  function saveHidden(next: string[]) {
    hidden = next;
    try { localStorage.setItem(columnStorageKey(kind), JSON.stringify(next)); }
    catch { /* Keep the preference for this mount when storage is disabled. */ }
  }

  function toggleColumn(key: string) {
    saveHidden(hidden.includes(key) ? hidden.filter((value) => value !== key) : [...hidden, key]);
  }

  function showAllColumns() {
    saveHidden([]);
  }

  function resetColumns() {
    hidden = defaultHiddenColumns(kind);
    try { localStorage.removeItem(columnStorageKey(kind)); }
    catch { /* Keep the preference for this mount when storage is disabled. */ }
  }

  function goToPage(next: number) {
    const clamped = Math.max(0, Math.min(pageCount - 1, next));
    pageIndex = clamped;
    memory.pageIndex = clamped;
    if (viewport) viewport.scrollTop = 0;
  }

  function setPageSize(next: number) {
    pageSize = next;
    pageIndex = 0;
    memory.pageIndex = 0;
    try { localStorage.setItem(pageSizeStorageKey, String(next)); }
    catch { /* Ignore when storage is disabled. */ }
    if (viewport) viewport.scrollTop = 0;
  }

  function togglePageSelection() {
    const next = !allPageSelected;
    for (const item of pageRows) item.toggleSelected(next);
  }

  function updateScrollCue(node: HTMLDivElement) {
    const range = node.scrollWidth - node.clientWidth;
    horizontalOverflow = range > 1;
    atActions = range > 1 && node.scrollLeft >= range - 1;
  }

  $effect(() => {
    const node = viewport;
    const tableNode = grid;
    if (!node || !tableNode) return;
    node.scrollTop = memory.scrollTop ?? 0;
    node.scrollLeft = memory.scrollLeft ?? 0;
    updateScrollCue(node);
    const observer = new ResizeObserver(() => updateScrollCue(node));
    observer.observe(node);
    observer.observe(tableNode);
    return () => observer.disconnect();
  });

  function rememberScroll(node: HTMLDivElement) {
    memory.scrollTop = node.scrollTop;
    memory.scrollLeft = node.scrollLeft;
    updateScrollCue(node);
  }

  function jumpColumns() {
    if (viewport) viewport.scrollLeft = atActions ? 0 : viewport.scrollWidth;
  }

  function openDetail(row: Row, tab?: 'Console') {
    if (viewport) rememberScroll(viewport);
    inspect(row, tab);
  }

  function clearSelection() {
    table.resetRowSelection(true);
  }

  function setSearch(value: string) {
    memory.search = search = value;
    pageIndex = 0;
    memory.pageIndex = 0;
    clearSelection();
  }

  function setFilter(value: string) {
    memory.filter = filter = value;
    pageIndex = 0;
    memory.pageIndex = 0;
    clearSelection();
  }

  function setZoneFilter(value: string) {
    memory.zoneFilter = zoneFilter = value;
    pageIndex = 0;
    memory.pageIndex = 0;
    clearSelection();
  }

  function clearFilters() {
    memory.search = search = '';
    memory.filter = filter = '';
    memory.zoneFilter = zoneFilter = '';
    pageIndex = 0;
    memory.pageIndex = 0;
    clearSelection();
  }
</script>

<div class="inventory">
  <div class="toolbar">
    {@render toolbar?.()}
    <div class="search">
      <Search size={15} />
      <input class="input" type="search" aria-label={`Search ${view}`} placeholder={`Search ${view}…`}
        value={search} oninput={(event) => setSearch(event.currentTarget.value)} />
    </div>
    {#if hasZoneFilter}
      <div class={['filter', {active:activeZoneFilter !== ''}]}>
        <MapPin size={15} />
        <select class="input" aria-label="Filter by zone" value={activeZoneFilter} onchange={(event) => setZoneFilter(event.currentTarget.value)}>
          <option value="">All zones</option>
          {#each zoneOptions as zone (zone.id)}
            <option value={zone.id}>{zone.name}</option>
          {/each}
        </select>
        <ChevronDown size={14} />
      </div>
    {/if}
    {#if filterKey}
      <div class={['filter', {active:filter !== ''}]}>
        <ListFilter size={15} />
        <select class="input" aria-label={`Filter by ${filterKey}`} value={filter} onchange={(event) => setFilter(event.currentTarget.value)}>
          <option value="">{filterKey === 'status' ? 'All statuses' : filterKey === 'role' ? 'All roles' : 'All states'}</option>
          {#each options as value (value)}
            <option {value}>{filterKey === 'role' ? roleLabel(value) : title(value)}</option>
          {/each}
        </select>
        <ChevronDown size={14} />
      </div>
    {/if}
    <Popover.Root>
      <Popover.Trigger class="btn">
        <Columns3 size={15} /> Columns
        {#if hidden.length}<span class="col-count mono">{visibleFields.length}/{fields.length}</span>{/if}
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content class="floating dropdown" align="end" sideOffset={6} aria-label="Visible columns">
          <fieldset class="column-options">
            <legend class="sr-only">Visible columns</legend>
            {#each fields as field, i (field.key)}
              <label>
                <input type="checkbox" checked={i === 0 || !hidden.includes(field.key)}
                  disabled={i === 0} onchange={() => toggleColumn(field.key)} />
                {field.label}
                {#if i === 0}<span class="muted">(required)</span>
                {:else if sorting[0]?.id === field.key}<span class="muted">({sorting[0].desc ? 'descending' : 'ascending'})</span>{/if}
              </label>
            {/each}
            <p class="muted">Search includes hidden columns.</p>
          </fieldset>
          <div class="column-footer">
            <button type="button" class="btn small" disabled={!hidden.length} onclick={showAllColumns}>Show all</button>
            <button type="button" class="btn small" onclick={resetColumns}>Reset</button>
            <Popover.Close class="btn small primary">Done</Popover.Close>
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
    <span class="count muted" role="status">
      {#if filter || query || activeZoneFilter}{visible.length.toLocaleString()} of{' '}{/if}{rows.length.toLocaleString()}
      {recordLabel}{rows.length === 1 ? '' : 's'}
    </span>
  </div>

  <div class="panel results">
    {#if selected.length}
      <div class="selection" role="group" aria-label="Selection actions">
        <strong aria-live="polite">{selected.length.toLocaleString()} selected</strong>
        <span class="btn small copy-all">
          <Copy value={selected.map(keyOf).join('\n')} />
          {kind === 'agent-ca' ? 'Copy fingerprints' : 'Copy IDs'}
        </span>
        {#if bulk === 'start'}
          <button type="button" class="btn small" onclick={() => request('start', selected)}><Play size={13} /> Start</button>
        {:else if bulk === 'stop'}
          <button type="button" class="btn small" onclick={() => request('stop', selected)}><Square size={13} /> Stop</button>
        {/if}
        {#if deletableSelected.length === selected.length && deletableSelected.length > 0}
          <button type="button" class="btn small danger-outline" onclick={() => request('delete', deletableSelected)}>
            <Trash2 size={13} /> {deleteVerb}{deletableSelected.length > 1 ? ` (${deletableSelected.length})` : ''}
          </button>
        {:else if deletableSelected.length > 0}
          <span class="muted criteria">Some selected items cannot be {deleteVerb.toLowerCase()}d in their current state.</span>
        {:else if kind === 'vms' && !bulk}
          <span class="muted criteria">Start or stop requires all VMs to be stopped or all running, with no pending changes.</span>
        {/if}
        <button type="button" class="icon clear" aria-label="Clear selection" title="Clear selection" onclick={clearSelection}><X size={16} /></button>
      </div>
    {/if}
    {#if visible.length}
      {#if horizontalOverflow}
        <div class="scroll-hint muted">
          <span>Scroll horizontally for more columns</span>
          <button type="button" class="column-jump" onclick={jumpColumns}>{atActions ? 'First column' : 'Row actions'}</button>
        </div>
      {/if}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex (The scroll region must be keyboard-scrollable.) -->
      <div class="scroll" role="region" aria-label={`${view} table`} tabindex="0" bind:this={viewport}
        onscroll={(event) => rememberScroll(event.currentTarget)}>
        <table aria-label={view} bind:this={grid}>
          <thead>
            <tr>
              <th scope="col" class="check">
                <label class="checkbox">
                  <input type="checkbox" aria-label="Select all rows on this page" checked={allPageSelected}
                    bind:indeterminate={partial} onchange={togglePageSelection} />
                </label>
              </th>
              {#each visibleFields as field, i (field.key)}
                {const column = $derived(table.getColumn(field.key))}
                {const sorted = $derived(column?.getIsSorted())}
                <th scope="col" class={{primary:i === 0, number:numeric(field)}}
                  aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : undefined}>
                  <button type="button" class={['sort', {sorted:!!sorted}]} onclick={column?.getToggleSortingHandler()}>
                    {field.label}
                    {#if sorted === 'asc'}<ArrowUp size={13} />
                    {:else if sorted === 'desc'}<ArrowDown size={13} />
                    {:else}<ChevronsUpDown size={13} />{/if}
                  </button>
                </th>
              {/each}
              <th scope="col" class="actions">
                <span class="sr-only">Actions and details</span>
                <span class="compact-actions-heading" aria-hidden="true">Row actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {#each pageRows as item (item.id)}
              {const row = $derived(item.original)}
              <tr class={{selected:item.getIsSelected()}}>
                <td class="check">
                  <label class="checkbox">
                    <input type="checkbox" aria-label={`Select ${nameOf(row)}`} checked={item.getIsSelected()}
                      onchange={item.getToggleSelectedHandler()} />
                  </label>
                </td>
                {#each visibleFields as field, i (field.key)}
                  {const value = $derived(row[field.key])}
                  {const reference = $derived(referencedName(field, row, names, data))}
                  <td class={{primary:i === 0, number:numeric(field)}}>
                    {#if i === 0}
                      <div class="inline-value">
                        <button type="button" class={['inspect', {mono:field.format === 'address' || field.format === 'id'}]}
                          title={nameOf(row)} aria-label={`Inspect ${nameOf(row)}`} onclick={() => openDetail(row)}>
                          <span class="clip">{display(field, row)}</span>
                        </button>
                        {#if field.format === 'id' || field.format === 'address'}<Copy {value} />{/if}
                      </div>
                    {:else if field.format === 'state'}
                      <div class="inline-value">
                        <Badge value={(kind === 'templates' || kind === 'isos') && field.key === 'state' ? templateState(row) : value} />
                        {#if kind === 'vms' && row.desired_generation !== row.observed_generation}
                          <span class="pending" title={`Observed generation ${row.observed_generation}, desired ${row.desired_generation}`}>
                            <Clock3 size={13} /><span class="sr-only">Pending generation</span>
                          </span>
                        {/if}
                      </div>
                    {:else if field.format === 'role'}
                      <Badge {value} />
                    {:else if (value == null || value === '') && !reference}
                      <span class="muted">—</span>
                    {:else if field.format === 'address' || field.format === 'id'}
                      <div class="inline-value">
                        <span class={['clip', {mono:!reference}]} title={value || reference}>{reference ?? display(field, row)}</span>
                        {#if value && (field.format === 'address' || !reference)}<Copy {value} />{/if}
                      </div>
                    {:else}
                      <span class={['clip', {mono:numeric(field) || field.format === 'mono' || field.format === 'date',
                        muted:field.format === 'date' || value === false}]} title={String(value)}>{display(field, row)}</span>
                    {/if}
                  </td>
                {/each}
                <td class="actions">
                  <span class="compact-action-name" title={nameOf(row)} aria-hidden="true">{nameOf(row)}</span>
                  <div class="row-actions">
                    {#if kind === 'vms'}
                      {const reason = $derived(consoleUnavailable({ runtime: row.runtime, state: row.state, host_id: row.host_id }))}
                      {#if row.observed_generation === row.desired_generation}
                        {#if row.state === 'stopped'}
                          <button class="icon" type="button" title="Start VM" aria-label={`Start ${row.name}`} onclick={() => request('start', [row])}><Play size={14}/></button>
                        {:else if row.state === 'running'}
                          <button class="icon" type="button" title="Stop VM" aria-label={`Stop ${row.name}`} onclick={() => request('stop', [row])}><Square size={14}/></button>
                        {/if}
                        {#if row.state === 'running' || row.state === 'stopped' || row.state === 'error'}
                          <button class="icon danger-icon" type="button" title="Delete VM" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                        {/if}
                      {/if}
                      {#if reason}
                        <button class="icon console-info" type="button"
                          aria-label={`Console information for ${row.name}: ${reason}`}
                          onclick={() => openDetail(row, 'Console')}>
                          <CircleHelp size={15} /> Console info
                        </button>
                      {:else}
                        <button class="icon" type="button" title="Open console"
                          aria-label={`Open console for ${row.name}`} onclick={() => openDetail(row, 'Console')}>
                          <SquareTerminal size={15}/>
                        </button>
                      {/if}
                    {:else if kind === 'clusters' && !['deleted', 'deleting'].includes(row.state)}
                      {#if row.kubeconfig_ready}
                        <button class="icon" type="button" title="Download kubeconfig" aria-label={`Kubeconfig for ${row.name}`} onclick={() => request('kubeconfig', [row])}><Download size={14}/></button>
                      {/if}
                      <button class="icon danger-icon" type="button" title="Delete cluster" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'floating-ips' && row.state !== 'deleting'}
                      {#if !row.port_id}
                        <button class="icon" type="button" title="Associate to port" aria-label={`Associate ${row.address}`} onclick={() => request('associate', [row])}><Link2 size={14}/></button>
                      {:else}
                        <button class="icon" type="button" title="Disassociate" aria-label={`Disassociate ${row.address}`} onclick={() => request('disassociate', [row])}><Unlink size={14}/></button>
                      {/if}
                      <button class="icon danger-icon" type="button" title="Release floating IP" aria-label={`Release ${row.address}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'security-groups' && row.state !== 'deleting'}
                      <button class="icon" type="button" title="Add rule" aria-label={`Add rule to ${row.name}`} onclick={() => request('add-rule', [row])}><Plus size={14}/></button>
                      <button class="icon danger-icon" type="button" title="Delete security group" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'vpcs' && row.state !== 'deleting'}
                      <button class="icon" type="button" title="Rename VPC" aria-label={`Rename ${row.name}`} onclick={() => request('edit', [row])}><Pencil size={14}/></button>
                      <button class="icon" type="button" title="Add route" aria-label={`Add route to ${row.name}`} onclick={() => request('add-route', [row])}><Plus size={14}/></button>
                      <button class="icon danger-icon" type="button" title="Delete VPC" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'zones' || kind === 'projects'}
                      <button class="icon" type="button" title={`Rename ${kind === 'zones' ? 'zone' : 'project'}`} aria-label={`Rename ${row.name}`} onclick={() => request('edit', [row])}><Pencil size={14}/></button>
                      <button class="icon danger-icon" type="button" title={`Delete ${kind === 'zones' ? 'zone' : 'project'}`} aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'provider-networks'}
                      {#if row.ipv4_cidr}
                        <button class="icon" type="button" title="Edit IPv4 pool range" aria-label={`Edit pool range for ${row.name}`} onclick={() => request('edit', [row])}><Pencil size={14}/></button>
                      {/if}
                    {:else if kind === 'load-balancers' && row.state !== 'deleting'}
                      <button class="icon" type="button" title="Update backends" aria-label={`Update backends for ${row.name}`} onclick={() => request('update-backends', [row])}><Pencil size={14}/></button>
                      <button class="icon danger-icon" type="button" title="Delete load balancer" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'ports'}
                      <button class="icon" type="button" title="Attach security group" aria-label={`Attach security group to ${row.mac_address}`} onclick={() => request('attach-sg', [row])}><Shield size={14}/></button>
                    {:else if (kind === 'networks' || kind === 'vpc-peerings' || kind === 'port-forwarding' || kind === 'vpn-tunnels' || kind === 'bgp-peers') && row.state !== 'deleting'}
                      <button class="icon danger-icon" type="button" title="Delete" aria-label={`Delete ${nameOf(row)}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'ssh-keys'}
                      <button class="icon danger-icon" type="button" title="Delete SSH key" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'volumes' && row.state !== 'deleting'}
                      {#if row.state === 'available'}
                        <button class="icon" type="button" title="Attach volume" aria-label={`Attach ${row.name}`} onclick={() => request('attach', [row])}><Link2 size={14}/></button>
                      {:else if row.state === 'attached'}
                        <button class="icon" type="button" title="Detach volume" aria-label={`Detach ${row.name}`} onclick={() => request('detach', [row])}><Unlink size={14}/></button>
                      {/if}
                      <button class="icon" type="button" title="Resize volume" aria-label={`Resize ${row.name}`} onclick={() => request('resize', [row])}><Expand size={14}/></button>
                      {#if row.state !== 'attached'}
                        <button class="icon danger-icon" type="button" title="Delete volume" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                      {/if}
                    {:else if kind === 'volume-snapshots' && row.state !== 'deleting'}
                      <button class="icon danger-icon" type="button" title="Delete snapshot" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'vm-snapshots' && row.state !== 'deleting'}
                      <button class="icon" type="button" title="Revert instance to snapshot" aria-label={`Revert ${row.name}`} onclick={() => request('revert', [row])}><RotateCcw size={14}/></button>
                      <button class="icon danger-icon" type="button" title="Delete snapshot" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'instance-groups' || kind === 'affinity-groups'}
                      <button class="icon" type="button" title="Add instance" aria-label={`Add instance to ${row.name}`} onclick={() => request('attach', [row])}><Plus size={14}/></button>
                      <button class="icon danger-icon" type="button" title="Delete group" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'autoscale-groups'}
                      <button class="icon" type="button" title="Scale AutoScale group" aria-label={`Scale ${row.name}`} onclick={() => request('scale', [row])}><Pencil size={14}/></button>
                      <button class="icon danger-icon" type="button" title="Delete AutoScale group" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'instance-types'}
                      <button class="icon danger-icon" type="button" title="Delete instance type" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'templates'}
                      {#if row.state === 'preparing' && !row.importing}
                        <button class="icon" type="button" title="Upload raw image" aria-label={`Upload image for ${row.name}`} onclick={() => request('import', [row])}><Upload size={14}/></button>
                      {/if}
                      <button class="icon danger-icon" type="button" title="Delete template" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'isos' && row.state !== 'deleting'}
                      {#if row.state === 'preparing' && !row.importing}
                        <button class="icon" type="button" title="Upload ISO image" aria-label={`Upload image for ${row.name}`} onclick={() => request('import', [row])}><Upload size={14}/></button>
                      {/if}
                      {#if !row.attached_vm_id}
                        {#if row.state === 'ready' && row.stored}
                          <button class="icon" type="button" title="Attach ISO" aria-label={`Attach ${row.name}`} onclick={() => request('attach', [row])}><Link2 size={14}/></button>
                        {/if}
                        <button class="icon danger-icon" type="button" title="Delete ISO" aria-label={`Delete ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                      {:else}
                        <button class="icon" type="button" title="Detach ISO" aria-label={`Detach ${row.name}`} onclick={() => request('detach', [row])}><Unlink size={14}/></button>
                      {/if}
                    {:else if kind === 'invites' && row.state === 'pending'}
                      <button class="icon danger-icon" type="button" title="Revoke invite" aria-label={`Revoke ${row.email}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'api-keys' && row.state === 'active'}
                      <button class="icon danger-icon" type="button" title="Revoke API key" aria-label={`Revoke ${row.name}`} onclick={() => request('delete', [row])}><Trash2 size={14}/></button>
                    {:else if kind === 'alerts'}
                      {#if row.state === 'open'}
                        <button class="icon" type="button" title="Acknowledge alert" aria-label={`Acknowledge ${row.title}`} onclick={() => request('acknowledge', [row])}><Check size={14}/></button>
                      {/if}
                      {#if row.state !== 'resolved'}
                        <button class="icon" type="button" title="Resolve alert" aria-label={`Resolve ${row.title}`} onclick={() => request('resolve', [row])}><CircleCheckBig size={14}/></button>
                      {/if}
                    {:else if kind === 'members'}
                      <button class="icon" type="button" title="Change role" aria-label={`Change role for ${row.subject}`} onclick={() => request('edit', [row])}><Pencil size={14}/></button>
                      <button class="icon danger-icon" type="button" title="Revoke access" aria-label={`Revoke ${row.subject}`} onclick={() => request('revoke', [row])}><Trash2 size={14}/></button>
                    {/if}
                    <button type="button" class="icon" aria-label={`View details for ${nameOf(row)}`} title="View details"
                      onclick={() => openDetail(row)}><ChevronRight size={15} /></button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <div class="pagination" role="navigation" aria-label="Table pagination">
        <span class="page-summary muted text-xs">
          Showing <span class="mono">{(pageStart + 1).toLocaleString()}–{pageEnd.toLocaleString()}</span> of <span class="mono">{totalRows.toLocaleString()}</span>
          {#if filter || query} · filtered from {rows.length.toLocaleString()}{/if}
        </span>
        <div class="page-controls">
          <label class="page-size muted text-xs">Rows
            <select class="input" aria-label="Rows per page" value={String(pageSize)} onchange={(e) => setPageSize(Number(e.currentTarget.value))}>
              {#each pageSizes as size (size)}
                <option value={String(size)}>{size}</option>
              {/each}
            </select>
          </label>
          <div class="page-buttons">
            <button type="button" class="icon" aria-label="First page" title="First page" disabled={safePage === 0} onclick={() => goToPage(0)}><ChevronsLeft size={15}/></button>
            <button type="button" class="icon" aria-label="Previous page" title="Previous page" disabled={safePage === 0} onclick={() => goToPage(safePage - 1)}><ChevronLeft size={15}/></button>
            <span class="page-indicator mono text-xs">Page {safePage + 1} / {pageCount}</span>
            <button type="button" class="icon" aria-label="Next page" title="Next page" disabled={safePage >= pageCount - 1} onclick={() => goToPage(safePage + 1)}><ChevronRight size={15}/></button>
            <button type="button" class="icon" aria-label="Last page" title="Last page" disabled={safePage >= pageCount - 1} onclick={() => goToPage(pageCount - 1)}><ChevronsRight size={15}/></button>
          </div>
        </div>
      </div>
    {:else}
      <div class="empty">
        <span class="empty-icon">{#if query || filter || activeZoneFilter}<Search size={21} />{:else}<ResourceIcon size={21} />{/if}</span>
        {#if query || filter || activeZoneFilter}
          <strong>No matches</strong>
          <p>{filterKey || activeZoneFilter ? `Try another search or clear the active filters.` : 'Try another search or clear the search field.'}</p>
          <button type="button" class="btn small" onclick={clearFilters}>{filterKey || activeZoneFilter ? 'Clear filters' : 'Clear search'}</button>
        {:else if kind === 'jobs'}
          <strong>No jobs in this project</strong>
          <p>Recent jobs saved by the controller will appear here. You can also track a job by ID.</p>
        {:else if kind === 'members'}
          <strong>No role assignments in this scope</strong>
          <p>Use Assign role to grant a principal access to this project or account.</p>
        {:else if kind === 'invites'}
          <strong>No invites in this scope</strong>
          <p>Create an invite to add a member with a one-time token.</p>
        {:else if kind === 'accounts'}
          <strong>No accounts yet</strong>
          <p>Create an account to start a tenant and add projects.</p>
        {:else if kind === 'api-keys'}
          <strong>No API keys yet</strong>
          <p>Create an API key for automation and CLI access.</p>
        {:else}
          <strong>No records in this scope</strong>
          <p>{view} will appear here when available.</p>
        {/if}
      </div>
    {/if}
  </div>
</div>

<style>
  .inventory { min-width: 0; width: 100%; container: inventory / inline-size; }
  .toolbar, .selection { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
  .toolbar { margin-bottom: 12px; }
  .search, .filter { position: relative; color: var(--muted); min-width: 0; }
  .search { flex: 1 1 16rem; max-width: 24rem; }
  .search :global(svg), .filter :global(svg) { position: absolute; left: 10px; top: 50%; transform: translateY(-50%); pointer-events: none; }
  .search .input, .filter .input { padding-left: 32px; color: var(--fg); height: 34px; font-size: 13px; }
  .filter .input { appearance: none; padding-right: 30px; cursor: pointer; }
  .filter :global(svg:last-child) { left: auto; right: 9px; }
  .filter.active .input { border-color: var(--accent); }
  .column-options { min-width: 0; }
  .column-options label { display: flex; align-items: center; gap: 8px; min-height: 36px; padding: 4px 8px; border-radius: 5px; cursor: pointer; }
  .column-options label:has(:disabled) { cursor: default; }
  .column-options label:not(:has(:disabled)):hover { background: var(--hover); }
  .column-options p { padding: 4px 8px; font-size: 12px; }
  .column-footer { display: flex; justify-content: flex-end; gap: 6px; padding: 6px 8px; border-top: 1px solid var(--line); }
  .col-count { font-size: 11px; padding: 1px 6px; border-radius: 999px; background: var(--raised); border: 1px solid var(--line); color: var(--muted); }
  .count { margin-left: auto; white-space: nowrap; font-size: 12px; font-variant-numeric: tabular-nums; }
  .results { overflow: hidden; padding: 0; }
  .selection { padding: 6px 10px 6px 15px; background: color-mix(in srgb, var(--accent) 7%, var(--panel)); border-bottom: 1px solid var(--line); font-size: 12px; }
  .selection strong { margin-right: 6px; font-weight: 600; }
  .criteria { flex: 1 1 18rem; }
  .copy-all { position: relative; gap: 3px; }
  .copy-all :global(button) { position: static; }
  .copy-all :global(button)::after { content: ''; position: absolute; inset: 0; cursor: pointer; }
  .clear { margin-left: auto; }
  .scroll-hint { display: flex; align-items: center; flex-wrap: wrap; gap: 4px 10px; min-height: 28px; padding: 0 10px; border-bottom: 1px solid var(--line); font-size: 12px; }
  .column-jump { display: none; margin-left: auto; min-height: 44px; color: var(--accent); }
  .scroll {
    --check-width: 44px;
    --name-limit: clamp(8rem, 15cqi, 16rem);
    overflow: auto;
    max-height: max(180px, calc(100dvh - 255px));
    scroll-padding-top: 44px;
  }
  .scroll:focus-visible { outline-offset: -2px; }
  table { border-collapse: separate; border-spacing: 0; width: 100%; white-space: nowrap; font-size: 13px; line-height: 18px; }
  th, td { text-align: left; padding: 0 10px; vertical-align: middle; }
  th { position: sticky; top: 0; z-index: 3; height: 44px; background: var(--raised); border-bottom: 1px solid var(--line); }
  .sort { display: flex; align-items: center; gap: 4px; min-height: 40px; font-size: 12px; font-weight: 600; color: var(--fg); cursor: pointer; }
  .sort:not(.sorted) :global(svg) { opacity: .45; }
  .sort:hover, .sort.sorted { color: var(--accent); }
  .sort.sorted :global(svg) { color: var(--accent); }
  .number { text-align: right; }
  .number .sort { margin-left: auto; }
  tbody tr { --row-bg: var(--panel); background: var(--row-bg); }
  tbody tr:hover, tbody tr:focus-within { --row-bg: var(--hover); }
  tbody tr.selected { --row-bg: var(--active); }
  td { height: 48px; }
  tbody tr + tr td { border-top: 1px solid var(--line); }
  .check { width: var(--check-width); min-width: var(--check-width); max-width: var(--check-width); padding: 0; }
  .checkbox { display: grid; place-items: center; width: var(--check-width); min-height: 44px; cursor: pointer; }
  .check input { width: 15px; height: 15px; cursor: pointer; accent-color: var(--accent); }
  .actions { width: 1%; padding-inline: 4px 8px; }
  .compact-action-name, .compact-actions-heading { display: none; }
  .row-actions { display: flex; align-items: center; justify-content: flex-end; gap: 2px; }
  .row-actions > button { flex: none; }
  .row-actions > button.danger-icon:hover { color: var(--danger); }
  .row-actions .console-info { width: auto; padding-inline: 6px; gap: 4px; font-size: 11px; }
  .inline-value { display: flex; align-items: center; gap: 4px; }
  .clip { display: inline-block; vertical-align: middle; max-width: 19rem; overflow: hidden; text-overflow: ellipsis; }
  .inline-value .clip { max-width: clamp(10rem, 18cqi, 19rem); }
  .primary .clip { max-width: var(--name-limit); }
  td .mono { font: 12px/18px var(--mono); font-variant-numeric: tabular-nums; }
  .inspect { min-height: 24px; color: var(--fg); font-weight: 550; text-align: left; }
  .inspect:hover { text-decoration: underline; }
  td :global(.icon.copy) { width: 24px; height: 24px; color: var(--muted); }
  td :global(.copy:hover) { color: var(--fg); }
  .pending { color: var(--warning); }
  .empty { display: grid; justify-items: center; gap: 7px; text-align: center; padding: 56px 20px; }
  .empty strong { font-size: 14px; font-weight: 550; }
  .empty p { color: var(--muted); max-width: 42ch; margin: 0; font-size: 13px; }
  .empty-icon { display: grid; place-items: center; width: 42px; height: 42px; border: 1px solid var(--line); background: var(--raised); color: var(--muted); border-radius: 12px; margin-bottom: 5px; }
  .empty button { margin-top: 9px; }
  .pagination {
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    padding: 9px 14px; border-top: 1px solid var(--line); background: color-mix(in srgb, var(--raised) 45%, var(--panel));
  }
  .page-controls, .page-buttons { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .page-size { display: inline-flex; align-items: center; gap: 6px; }
  .page-size .input { width: auto; min-height: 30px; padding: 2px 8px; font-size: 12px; }
  .page-indicator { padding-inline: 4px; color: var(--soft); white-space: nowrap; }
  .page-buttons .icon { width: 30px; height: 30px; border: 1px solid var(--line); border-radius: 7px; background: var(--panel); }
  .page-buttons .icon:disabled { opacity: .4; cursor: default; }
  @container inventory (width > 640px) {
    .scroll { scroll-padding-inline: calc(var(--check-width) + var(--name-limit) + 48px) 12rem; }
    .check, .primary, .actions { position: sticky; }
    .check { left: 0; }
    .primary { left: var(--check-width); box-shadow: 1px 0 var(--line); }
    .actions { right: 0; box-shadow: -1px 0 var(--line); }
    td:is(.check, .primary, .actions) { z-index: 2; background: var(--row-bg); }
    th:is(.check, .primary, .actions) { z-index: 4; }
  }
  @container inventory (width <= 640px) {
    .search { flex-basis: 100%; max-width: none; }
    .column-jump { display: inline-block; }
    .sort { min-height: 44px; }
    th:not(.check), td:not(.check) { padding-inline: 7px; }
    .inspect { min-height: 36px; }
    .criteria { order: 1; flex-basis: 100%; }
    .selection { padding-inline: 8px; gap: 4px; }
    .compact-actions-heading { display: inline; color: var(--muted); font-size: 12px; }
    .compact-action-name { display: block; max-width: min(11rem, 65cqi); padding-top: 4px; color: var(--soft); font-size: 12px; overflow: hidden; text-overflow: ellipsis; }
    .row-actions > button { min-width: 44px; min-height: 44px; }
    td :global(.icon.copy) { width: 36px; height: 32px; }
  }
  @media (pointer: coarse) {
    .row-actions > button { min-width: 44px; min-height: 44px; }
    .column-options label, .column-footer :global(.btn) { min-height: 44px; }
  }
</style>
