<script lang="ts">
  import {
    Activity, Bell, ChevronsUpDown, Check, ChevronDown, ChevronRight, FolderKanban, Globe,
    KeyRound, KeySquare, LayoutDashboard, LogOut, Menu, Moon, PanelLeftClose, PanelLeftOpen, Search, Sun, UserCog, Users, X
  } from '@lucide/svelte';
  import { Dialog, DropdownMenu } from 'bits-ui';
  import { untrack } from 'svelte';
  import { hiddenNavKinds, nestedNetworkKinds, networkParentKind, sections, sectionIcons, sectionOf, systemOnlyKinds, teamAccessKinds, type Kind, type Scope } from './model';
  import { scopedHref } from './scopeLinks';
  import ActivityDrawer from './ActivityDrawer.svelte';
  import type { Catalog } from './catalog.svelte';
  import type { Principal } from './api';

  let { current, catalog, me, collapsed = false, onToggleCollapsed, onSelectScope, onChangePassword, signOut, search }: {
    current?: Kind; catalog: Catalog; me: Principal;
    collapsed?: boolean; onToggleCollapsed?: () => void;
    onSelectScope?: (next: Partial<Scope>) => void;
    onChangePassword?: () => void;
    signOut: () => void; search: () => void;
  } = $props();

  let mobile = $state(false);
  let activityOpen = $state(false);
  let dark = $state(document.documentElement.dataset.theme === 'dark');
  const searchShortcut = /Mac|iPhone|iPad|iPod/.test(navigator.platform) ? '⌘ K' : 'Ctrl K';
  const canViewSystem = $derived(!me.capabilities || me.capabilities.system_view);
  const profileRole = $derived(
    me.capabilities?.system_admin
      ? 'System admin'
      : me.capabilities?.system_view
        ? 'System reader'
        : 'Member'
  );
  const profileSource = $derived.by(() => {
    if (me.local_user) return 'Local account';
    if (me.issuer === 'urn:latticeve:local') return 'Break-glass CLI';
    try { return new URL(me.issuer).host; } catch { return me.issuer || 'SSO'; }
  });
  const openAlerts = $derived(catalog.data.alerts.filter(a => a.state === 'open').length);
  const activityCount = $derived(catalog.active + (canViewSystem ? openAlerts : 0));
  const visible = (route: string) => !hiddenNavKinds.has(route as Kind) && (!systemOnlyKinds.has(route as Kind) || canViewSystem);
  function navEntries(group: string, items: Record<string, readonly [string, typeof Activity, string]>) {
    const raw = Object.entries(items).filter(([route]) => visible(route) && (group !== 'Network' || !nestedNetworkKinds.has(route as Kind)));
    if (group !== 'Accounts') {
      return raw.map(([route, [name, Icon]]) => ({
        route,
        name,
        Icon,
        active: route === current || (!!current && networkParentKind[current] === route)
      }));
    }
    const out: { route: string; name: string; Icon: typeof Activity; active: boolean }[] = [];
    let addedTeam = false;
    for (const [route, [name, Icon]] of raw) {
      if (teamAccessKinds.includes(route as Kind)) {
        if (!addedTeam) {
          addedTeam = true;
          out.push({
            route: 'members',
            name: 'Team & access',
            Icon: Users,
            active: !!current && teamAccessKinds.includes(current)
          });
        }
      } else {
        out.push({ route, name, Icon, active: route === current });
      }
    }
    return out;
  }

  function loadOpenGroups(): Record<string, boolean> {
    try {
      const raw = localStorage.getItem('lattice-nav-groups');
      if (raw) return JSON.parse(raw) as Record<string, boolean>;
    } catch { /* ignore storage errors */ }
    return {};
  }

  let openGroups = $state<Record<string, boolean>>(loadOpenGroups());

  $effect(() => {
    const activeGroup = sectionOf(current);
    if (!activeGroup) return;
    // Reveal the current route on navigation, not when the user toggles a group.
    untrack(() => {
      if (!openGroups[activeGroup]) openGroups = { ...openGroups, [activeGroup]: true };
    });
  });

  $effect(() => {
    const desktop = matchMedia('(width > 1050px)');
    const closeDrawer = () => { if (desktop.matches) mobile = false; };
    const syncTheme = (e: Event) => {
      const next = (e as CustomEvent<string>).detail;
      if (next === 'dark' || next === 'light') dark = next === 'dark';
    };
    desktop.addEventListener('change', closeDrawer);
    window.addEventListener('lattice-theme-change', syncTheme);
    return () => {
      desktop.removeEventListener('change', closeDrawer);
      window.removeEventListener('lattice-theme-change', syncTheme);
    };
  });

  function toggleGroup(group: string) {
    openGroups = { ...openGroups, [group]: !openGroups[group] };
    try {
      localStorage.setItem('lattice-nav-groups', JSON.stringify(openGroups));
    } catch { /* ignore storage errors */ }
  }

  const dividerBefore = new Set<string>(['Compute', 'Projects', 'Events']);

  function toggleTheme() {
    dark = !dark;
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    localStorage.setItem('lattice-theme', document.documentElement.dataset.theme);
  }
</script>

{#snippet sidebar(isMobile: boolean)}
  {const isCollapsed = $derived(!isMobile && collapsed)}
  <div class={['brand', { collapsed: isCollapsed }]}>
    <a href={scopedHref('/', catalog.scope)} class="brand-link" aria-label="LatticeVE Dashboard" title="LatticeVE Dashboard" onclick={() => mobile = false}>
      <img src="/mark.svg" width="28" alt=""/>
      {#if !isCollapsed}<span>LatticeVE</span>{/if}
    </a>
    {#if isMobile}
      <span class="spacer"></span>
      <button class="icon side-close" aria-label="Close navigation" onclick={() => mobile = false}><X size={18}/></button>
    {/if}
  </div>
  <nav aria-label="Main navigation" class={{ collapsed: isCollapsed }}>
    <a href={scopedHref('/', catalog.scope)} class={['nav-item', { active: !current }]} aria-current={!current ? 'page' : undefined} aria-label="Dashboard" title={isCollapsed ? 'Dashboard' : undefined} onclick={() => mobile = false}>
      <LayoutDashboard size={17}/>
      {#if !isCollapsed}<span>Dashboard</span>{/if}
    </a>

    {#each Object.entries(sections) as [group, items]}
      {const entries = $derived(navEntries(group, items))}
      {#if entries.length}
        {#if dividerBefore.has(group)}<div class="nav-divider" aria-hidden="true"></div>{/if}
        {const GroupIcon = $derived(sectionIcons[group as keyof typeof sections])}
        {const hasActive = $derived(entries.some((e) => e.active))}
        {#if entries.length === 1 && group !== 'Configuration'}
          {const single = $derived(entries[0])}
          {const SingleIcon = $derived(single.Icon)}
          <a href={scopedHref('/' + single.route, catalog.scope)} class={['nav-item', { active: single.active }]} aria-current={single.active ? 'page' : undefined} title={isCollapsed ? single.name : undefined} onclick={() => mobile = false}>
            <SingleIcon size={17}/>
            {#if !isCollapsed}<span>{single.name}</span>{/if}
          </a>
        {:else if isCollapsed}
          <DropdownMenu.Root>
            <DropdownMenu.Trigger>
              {#snippet child({ props })}
                <button {...props} class={['nav-item group-rail', { active: hasActive }]} title={group} aria-label={group}>
                  <GroupIcon size={17}/>
                  {#if hasActive}<span class="rail-dot" aria-hidden="true"></span>{/if}
                </button>
              {/snippet}
            </DropdownMenu.Trigger>
            <DropdownMenu.Portal>
              <DropdownMenu.Content class="floating dropdown min-w-48" side="right" align="start" sideOffset={8}>
                <p class="text-xs muted px-2.5 py-1.5 font-medium">{group}</p>
                {#each entries as { route, name, Icon, active }}
                  <DropdownMenu.Item class={['option', { 'text-primary bg-(--active)': active }]} onSelect={() => { location.hash = scopedHref('/' + route, catalog.scope); }}>
                    <Icon size={15} class={active ? '' : 'muted'}/>
                    <span>{name}</span>
                  </DropdownMenu.Item>
                {/each}
              </DropdownMenu.Content>
            </DropdownMenu.Portal>
          </DropdownMenu.Root>
        {:else}
          {const isOpen = $derived(!!openGroups[group])}
          <div class="group">
            <button type="button" class={['group-toggle', { 'has-active': hasActive && !isOpen }]} aria-expanded={isOpen} onclick={() => toggleGroup(group)}>
              <GroupIcon size={16} class="group-icon"/>
              <span>{group}</span>
              <span class="spacer"></span>
              {#if isOpen}<ChevronDown size={14}/>{:else}<ChevronRight size={14}/>{/if}
            </button>
            {#if isOpen}
              <div class="group-items">
                {#each entries as { route, name, Icon, active }}
                  <a href={scopedHref('/' + route, catalog.scope)} class={['nav-item child', { active }]} aria-current={active ? 'page' : undefined} onclick={() => mobile = false}>
                    <Icon size={15}/><span>{name}</span>
                    {#if route === 'jobs' && catalog.active}<span class="spacer"></span><span class="side-badge">{catalog.active}</span>
                    {:else if route === 'alerts' && openAlerts}<span class="spacer"></span><span class="side-badge warn">{openAlerts}</span>{/if}
                  </a>
                {/each}
              </div>
            {/if}
          </div>
        {/if}
      {/if}
    {/each}
  </nav>
{/snippet}

{#snippet context(k: 'zones'|'projects')}
  {const project = $derived(k === 'projects')}
  {const selected = $derived(project ? catalog.project : catalog.zone)}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger class="scope-trigger" title={selected?.name} aria-label={'Switch ' + (project ? 'project' : 'zone') + ': ' + (selected?.name ?? 'none')}>
      <span class="scope-icon" aria-hidden="true">
        {#if project}<FolderKanban size={18}/>{:else}<Globe size={18}/>{/if}
      </span>
      <span class="scope-stack">
        <span class="scope-label">{project ? 'Project' : 'Zone'}</span>
        <span class="scope-value truncate">{selected?.name ?? (project ? 'Select project' : 'Select zone')}</span>
      </span>
      <ChevronDown size={14} class="scope-chevron"/>
    </DropdownMenu.Trigger>
    <DropdownMenu.Portal>
      <DropdownMenu.Content class="floating dropdown scope-dropdown" align="start" sideOffset={8}>
        <p class="text-xs muted px-2 py-1">{project?'Project':'Zone'} context</p>
        {#each catalog.data[k] as item (item.id)}
          <DropdownMenu.Item class="option" onSelect={()=>{const next = project ? { projectID: item.id } : { zoneID: item.id }; if (onSelectScope) onSelectScope(next); else void catalog.selectScope(next);}}>
            <span class="scope-item">
              <span>{item.name}</span>
            </span>
            {#if selected?.id===item.id}<Check size={14} color="var(--accent)"/><span class="sr-only">Current selection</span>{/if}
          </DropdownMenu.Item>
        {:else}<p class="scope-item text-xs muted p-2">{catalog.busy[k] ? `Loading ${k}…` : catalog.errors[k] ?? `No ${k} available`}</p>{/each}
        {#if project || canViewSystem}
          <DropdownMenu.Item class="option border-t border-border" onSelect={()=>{location.hash = scopedHref('/' + k, catalog.scope)}}>Manage {k}</DropdownMenu.Item>
        {/if}
      </DropdownMenu.Content>
    </DropdownMenu.Portal>
  </DropdownMenu.Root>
{/snippet}
<aside class={{ collapsed }}>{@render sidebar(false)}</aside>
<header>
  <div class="contexts">
    {#if onToggleCollapsed}
      <button class="icon collapse-btn" type="button" aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} onclick={onToggleCollapsed}>
        {#if collapsed}<PanelLeftOpen size={18}/>{:else}<PanelLeftClose size={18}/>{/if}
      </button>
    {/if}
    <Dialog.Root bind:open={mobile}>
      <Dialog.Trigger class="icon mobile-menu" aria-label="Open navigation"><Menu size={20}/></Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay class="overlay"/>
        <Dialog.Content class="mobile-nav"><Dialog.Title class="sr-only">Navigation</Dialog.Title><Dialog.Description class="sr-only">Browse LatticeVE</Dialog.Description>{@render sidebar(true)}</Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
    <div class="context-divider" aria-hidden="true"></div>
    <div class="scope-switches" aria-label="Zone and project context">
      {@render context('zones')}
      {@render context('projects')}
    </div>
  </div>
  <div class="header-actions">
    <button class="search" onclick={search} aria-label="Search resources and pages" aria-keyshortcuts="Control+K Meta+K"><Search size={15}/><span>Search resources…</span><kbd class="key" aria-hidden="true">{searchShortcut}</kbd></button>
    <div class="divider"></div>
    <button class="jobs activity-trigger" type="button" aria-label={`Activity, ${catalog.active} active jobs, ${openAlerts} open alerts`} title="Activity" onclick={() => activityOpen = true}>
      <Bell size={16}/><span>Activity</span>{#if activityCount}<span class={['activity', { warn: canViewSystem && openAlerts > 0 }]}>{activityCount}</span>{/if}
    </button>
    <button class="icon theme" aria-label={dark?'Use light mode':'Use dark mode'} aria-pressed={dark} title={dark?'Light mode':'Dark mode'} onclick={toggleTheme}>{#if dark}<Sun size={17}/>{:else}<Moon size={17}/>{/if}</button>
    <DropdownMenu.Root>
      <DropdownMenu.Trigger class="profile" aria-label={`Profile: ${me.subject}`} title={me.subject}>
        <span class="avatar">{me.subject.slice(0,2).toUpperCase()}</span>
        <span class="profile-name truncate">{me.subject}</span>
        <ChevronsUpDown size={14} class="muted profile-chevron"/>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content class="floating dropdown min-w-52 max-w-xs" align="end" side="bottom" sideOffset={8}>
          <div class="p-2 break-all">
            <p class="font-medium">{me.subject}</p>
            <p class="text-xs muted">{profileRole} · {profileSource}</p>
          </div>
          <DropdownMenu.Item class="option border-t border-border" onSelect={() => { location.hash = scopedHref('/profile', catalog.scope); }}><UserCog size={15}/>Profile &amp; settings</DropdownMenu.Item>
          <DropdownMenu.Item class="option" onSelect={() => { location.hash = scopedHref('/api-keys', catalog.scope); }}><KeySquare size={15}/>API keys</DropdownMenu.Item>
          {#if me.local_user && onChangePassword}
            <DropdownMenu.Item class="option" onSelect={onChangePassword}><KeyRound size={15}/>Change password</DropdownMenu.Item>
          {/if}
          <DropdownMenu.Item class="option border-t border-border" onSelect={signOut}><LogOut size={15}/>Sign out</DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  </div>
</header>
<ActivityDrawer bind:open={activityOpen} {catalog} {canViewSystem}/>
<style>
  aside,:global(.mobile-nav){position:fixed;inset:0 auto 0 0;width:var(--rail);display:flex;flex-direction:column;background:var(--side);color:var(--side-fg);border-right:1px solid var(--side-line);z-index:20;transition:width .16s ease}
  :global(.mobile-nav){z-index:61;width:min(280px,90vw)}
  .brand{height:60px;flex:none;padding:0 16px 0 20px;display:flex;gap:8px;align-items:center;background:var(--side-head);border-bottom:1px solid var(--side-line);box-shadow:var(--header-shadow)}
  .brand.collapsed{padding:0;justify-content:center}
  .brand-link{display:flex;gap:10px;align-items:center;font-weight:650;letter-spacing:-.025em;font-size:18px;min-width:0;color:var(--side-brand-fg)}
  .side-close{color:var(--side-fg)}
  .side-close:hover{background:var(--side-hover);color:var(--side-hover-fg)}
  nav{padding:12px 0 16px;overflow-y:auto;flex:1;scrollbar-width:thin}
  nav.collapsed{padding:10px 0 16px;display:flex;flex-direction:column;align-items:stretch;gap:2px}
  .nav-item{color:var(--side-fg);font-size:13.5px;font-weight:450;display:flex;align-items:center;gap:10px;padding:0 20px;min-height:40px;transition:background .15s,color .15s}
  .nav-item.child{padding-left:44px;min-height:38px;font-size:13px}
  nav.collapsed .nav-item{width:100%;height:42px;min-height:42px;padding:0;justify-content:center;position:relative}
  .nav-item :global(svg){color:var(--side-muted)}
  .nav-item:hover,.group-toggle:hover{background:var(--side-hover);color:var(--side-hover-fg)}
  .nav-item:hover :global(svg),.group-toggle:hover :global(svg){color:var(--side-hover-icon)}
  .nav-item.active{color:var(--side-active-fg);background:var(--side-active-bg);font-weight:530;box-shadow:inset -3px 0 0 var(--side-active-border)}
  .nav-item.active :global(svg){color:var(--side-active-fg)}
  .group{margin-top:2px}
  .nav-divider{height:1px;margin:8px 16px;background:var(--side-line)}
  nav.collapsed .nav-divider{margin:6px 12px}
  .group-toggle{width:100%;display:flex;align-items:center;gap:10px;padding:0 20px;min-height:40px;font-size:13.5px;font-weight:500;color:var(--side-fg);transition:background .15s,color .15s}
  .group-toggle :global(svg){color:var(--side-muted)}
  .group-toggle.has-active{color:var(--side-active-fg)}
  .group-toggle.has-active :global(svg){color:var(--side-active-fg)}
  .group-items{background:var(--side-sub);padding:4px 0}
  .side-badge{border-radius:999px;padding:0 6px;font-size:11px;font-weight:600;line-height:18px;background:var(--primary);color:#fff}
  .side-badge.warn{background:var(--warning);color:#111}
  .rail-dot{position:absolute;top:9px;right:16px;width:6px;height:6px;border-radius:50%;background:var(--primary)}
  header{position:sticky;top:0;min-height:60px;z-index:10;display:flex;align-items:center;padding:0 calc(var(--gutter) - 4px);gap:10px;border-bottom:1px solid var(--line);background:var(--header-bg);box-shadow:var(--header-shadow)}
  .contexts,.header-actions{display:flex;align-items:center;gap:8px}
  .contexts{flex:1;min-width:0}
  .header-actions{flex:none}
  .context-divider{height:22px;width:1px;background:var(--line);margin:0 4px 0 2px;flex:none}
  .scope-switches{display:flex;align-items:center;gap:6px;min-width:0}
  .collapse-btn{color:var(--soft)}
  :global(.scope-trigger){display:inline-flex;align-items:center;gap:9px;padding:4px 10px;min-width:0;max-width:min(16rem,28vw);border-radius:6px;background:transparent;border:1px solid transparent;text-align:left;transition:background .14s ease,border-color .14s ease}
  :global(.scope-trigger:hover),:global(.scope-trigger[data-state="open"]){background:var(--hover);border-color:color-mix(in srgb,var(--line) 80%,transparent)}
  :global(.scope-trigger .scope-icon){display:inline-flex;align-items:center;color:var(--muted);flex:none}
  :global(.scope-trigger .scope-stack){display:grid;min-width:0;gap:1px}
  :global(.scope-trigger .scope-label){font-size:11px;line-height:1.15;color:var(--muted);font-weight:450}
  :global(.scope-trigger .scope-value){font-size:13.5px;line-height:1.25;color:var(--fg);font-weight:600;max-width:clamp(5.5rem,12vw,12rem)}
  :global(.scope-trigger .scope-chevron){color:var(--muted);flex:none;margin-left:2px}
  :global(.scope-dropdown){width:min(24rem,calc(100vw - 24px));min-width:0}
  .scope-item{display:grid;gap:2px;flex:1;min-width:0;overflow-wrap:anywhere}
  .search{display:flex;align-items:center;gap:8px;background:var(--raised);border:1px solid var(--line);border-radius:4px;padding:5px 8px 5px 10px;color:var(--muted);width:clamp(160px,15vw,220px);font-size:12.5px}
  .search:hover{border-color:var(--accent);color:var(--fg)}.key{margin-left:auto}
  .divider{height:20px;width:1px;background:var(--line);margin:0 2px}
  .jobs{margin:0;display:inline-flex;align-items:center;gap:6px;color:var(--soft);padding:5px 8px;border-radius:4px;font-size:13px;font-weight:500;background:none;border:0}
  .jobs:hover,:global(.profile:hover){background:var(--hover);color:var(--fg)}
  .activity-trigger:active{background:var(--active);color:var(--accent)}
  .activity{border-radius:999px;color:#fff;background:var(--primary);font-size:11px;font-weight:600;min-width:18px;padding:0 5px;line-height:18px;text-align:center}
  .activity.warn{background:var(--warning);color:#111}
  :global(.profile){display:inline-flex;align-items:center;gap:8px;padding:4px 8px;border-radius:4px;max-width:14rem}
  .avatar{background:var(--primary);color:#fff;border-radius:50%;width:28px;height:28px;flex:none;display:grid;place-items:center;font-size:11.5px;font-weight:600}
  .profile-name{font-size:13px;font-weight:500;color:var(--fg);min-width:0}
  :global(.mobile-menu){display:none}
  @media (max-width: 1050px) {
    aside, .collapse-btn { display: none; }
    :global(.mobile-menu) { display: inline-flex; }
  }
  @media(max-width:760px){
    header{gap:6px;min-height:54px}
    .contexts,.header-actions{gap:4px}
    .context-divider{display:none}
    .scope-switches{flex:1;min-width:0;gap:2px}
    :global(.scope-trigger){padding:4px 6px;gap:5px;max-width:48%}
    :global(.scope-trigger .scope-icon){display:none}
    :global(.scope-trigger .scope-value){font-size:12.5px;max-width:clamp(4rem,22vw,8rem)}
    .search span,.jobs span:not(.activity),.key,.divider,.profile-name,:global(.profile-chevron){display:none}
    .search,.jobs,.theme,:global(.mobile-menu){width:auto;min-width:40px;min-height:40px;justify-content:center;padding-inline:6px}
    .search{background:none;border:none}
    .jobs{gap:3px}
  }
  @media(max-width:480px){
    header{display:grid;grid-template-columns:minmax(0,1fr);gap:0;padding-block:3px}
    .contexts{justify-content:space-between}
    .scope-switches{flex:1;justify-content:flex-end}
    :global(.scope-trigger){flex:1;max-width:none}
    :global(.scope-trigger .scope-chevron){margin-left:auto}
    :global(.mobile-menu){margin-right:auto}
  }
  @media(pointer:coarse){
    .nav-item,.nav-item.child,.group-toggle,.jobs,.theme,.search,:global(.scope-trigger),:global(.mobile-menu),.brand .icon{min-height:40px}
    .theme,.brand .icon{min-width:40px}
  }
</style>
