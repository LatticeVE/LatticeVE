<script lang="ts">
  import { afterNavigate, goto } from '$app/navigation';
  import { untrack } from 'svelte';
  import { ArrowLeft, ChevronRight, Globe, Home, KeyRound, LoaderCircle, Plus, RefreshCw, Shield, X } from '@lucide/svelte';
  import { Dialog } from 'bits-ui';
  import VpcHeader from './VpcHeader.svelte';
  import type { Client, Principal } from './api';
  import { unwrap } from './api';
  import type { components } from './schema';
  import type { ConsoleClient } from './consoleClient';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { bytes, keyOf, projectKinds, sectionOf, teamAccessKinds, zoneKinds, views } from './model';
  import type { Action, Kind, Row, Scope } from './model';
  import { otherPoolIPUsages } from './providerIPs';
  import { scopedHref } from './scopeLinks';
  import Badge from './Badge.svelte';
  import Copy from './Copy.svelte';
  import Navigation from './Navigation.svelte';
  import Overview from './Overview.svelte';
  import Inventory, { type InventoryMemory } from './Inventory.svelte';
  import Palette from './Palette.svelte';
  import Detail from './Detail.svelte';
  import DeployInstanceWizard from './DeployInstanceWizard.svelte';
  import DeployClusterWizard from './DeployClusterWizard.svelte';
  import SetupWizard from './SetupWizard.svelte';
  import OIDCSettings from './OIDCSettings.svelte';
  import BackupTargetsSettings from './BackupTargetsSettings.svelte';
  import BackupsView from './BackupsView.svelte';
  import LocalUsersSettings from './LocalUsersSettings.svelte';
  import K3sCatalogDrawer from './K3sCatalogDrawer.svelte';
  import ProfileSettings from './ProfileSettings.svelte';
  import SMTPSettings from './SMTPSettings.svelte';
  import WebhookSettings from './WebhookSettings.svelte';
  import Roles from './Roles.svelte';
  import Operation from './Operation.svelte';
  import ConsoleFooter from './ConsoleFooter.svelte';

  let { current, setup = false, profile = false, resourceID, routeScope, initialTab, catalog, client, upload, consoleClient, me, signOut }: {
    current?: Kind; setup?: boolean; profile?: boolean; resourceID?: string; routeScope?: Partial<Scope>; initialTab?: string;
    catalog: Catalog; client: Client;
    upload: (path: string, file: File, onProgress?: (loaded: number, total: number) => void) => Promise<Record<string, unknown>>;
    consoleClient: ConsoleClient; me: Principal; signOut: () => Promise<void>;
  } = $props();

  let palette = $state(false);
  let operation = $state<{ kind: Kind; action: Action; rows: Row[]; prefill?: Record<string, string>; scope: Scope }>();
  let toast = $state('');
  let timer: ReturnType<typeof setTimeout>;
  let detailTick = $state(0);
  let openOIDCCreate = $state(false);
  let openBackupTargetCreate = $state(false);
  let openBackupCreate = $state(false);
  let openLocalUserCreate = $state(false);
  let k3sCatalogOpen = $state(false);
  let changePWOpen = $state(false);
  let changePWCurrent = $state('');
  let changePWNew = $state('');
  let changePWConfirm = $state('');
  let changePWBusy = $state(false);
  let changePWError = $state('');

  async function submitChangePassword(e: Event) {
    e.preventDefault();
    changePWError = '';
    if (changePWNew.length < 12) {
      changePWError = 'New password must be at least 12 characters.';
      return;
    }
    if (changePWNew !== changePWConfirm) {
      changePWError = 'New passwords do not match.';
      return;
    }
    changePWBusy = true;
    try {
      await unwrap(client.POST('/auth/change-password', {
        body: { current_password: changePWCurrent, new_password: changePWNew }
      }));
      changePWOpen = false;
      changePWCurrent = '';
      changePWNew = '';
      changePWConfirm = '';
      notify('Password updated. Other browser sessions and API keys were revoked.');
    } catch (err) {
      changePWError = message(err);
    } finally {
      changePWBusy = false;
    }
  }
  const activeRow = $derived(current && resourceID ? catalog.data[current].find(r => keyOf(r) === resourceID) : undefined);
  const vpcInventory = $derived(current === 'vpcs' && !resourceID && initialTab === 'List');
  const activeVPC = $derived(current === 'vpcs' && !vpcInventory
    ? resourceID ? activeRow : catalog.data.vpcs.find(v => v.zone_id === catalog.scope.zoneID) ?? catalog.data.vpcs[0]
    : undefined);
  const vpcBlocked = $derived(activeVPC?.state === 'deleting' ? 'VPC deletion is in progress.'
    : catalog.stale.vpcs ? 'Refresh VPCs before making changes.' : undefined);
  const inventories = new Map<string, InventoryMemory>();
  const scopedOfferings: Kind[] = ['templates', 'instance-types', 'network-profiles'];

  function inventoryMemory(kind: Kind, scope: Scope): InventoryMemory {
    const key = JSON.stringify([
      kind,
      (kind === 'members' || kind === 'invites') && scope.memberScope === 'account'
        ? ['account', scope.accountID]
        : projectKinds.includes(kind) || scopedOfferings.includes(kind)
          ? ['project', scope.projectID, ...(kind === 'ports' ? [scope.networkID] : [])]
          : zoneKinds.includes(kind) ? ['zone', scope.zoneID] : []
    ]);
    let memory = inventories.get(key);
    if (!memory) inventories.set(key, memory = {});
    return memory;
  }

  let collapsed = $state(
    (() => {
      try { return localStorage.getItem('lattice-sidebar-collapsed') === '1'; }
      catch { return false; }
    })()
  );
  function toggleCollapsed() {
    collapsed = !collapsed;
    try { localStorage.setItem('lattice-sidebar-collapsed', collapsed ? '1' : '0'); }
    catch { /* ignore storage errors */ }
  }

  const canViewSystem = $derived(!me.capabilities || me.capabilities.system_view);
  type LocalUser = components['schemas']['LocalUser'];
  const inheritedSystemAccess = $derived.by(() => {
    const items: { id: string; subject: string; displayName: string; role: string; source: string }[] = [];
    const localUsers = (catalog.data['local-users'] ?? []) as LocalUser[];
    for (const u of localUsers) {
      if (u.state === 'active' && (u.system_role === 'system_admin' || u.system_role === 'system_reader')) {
        items.push({
          id: u.id,
          subject: u.username,
          displayName: u.display_name || '',
          role: u.system_role,
          source: 'Local account'
        });
      }
    }
    const meSystemRole = me.capabilities?.system_admin ? 'system_admin' : me.capabilities?.system_view ? 'system_reader' : '';
    if (meSystemRole && !me.local_user && !items.some(i => i.subject === me.subject)) {
      let source = me.issuer === 'urn:latticeve:local' ? 'Break-glass CLI' : me.issuer || 'SSO';
      if (me.issuer && me.issuer !== 'urn:latticeve:local') {
        try { source = new URL(me.issuer).host; } catch { /* keep raw */ }
      }
      items.push({
        id: `self:${me.subject}`,
        subject: me.subject,
        displayName: '',
        role: meSystemRole,
        source
      });
    }
    return items;
  });
  const otherPoolIPs = $derived(current === 'floating-ips' ? otherPoolIPUsages(catalog.data) : []);
  let welcomeDismissed = $state(
    (() => {
      try { return localStorage.getItem('lattice-welcome-dismissed') === '1'; }
      catch { return false; }
    })()
  );
  function dismissWelcome() {
    welcomeDismissed = true;
    try { localStorage.setItem('lattice-welcome-dismissed', '1'); }
    catch { /* ignore storage errors */ }
  }
  const showWelcome = $derived(
    !setup && !current && !resourceID && canViewSystem &&
    Boolean(catalog.updated) && !catalog.busy.zones && !catalog.errors.zones &&
    catalog.data.zones.length === 0 && !welcomeDismissed
  );
  const focusedMode = $derived(setup || showWelcome);
  const healthy = $derived(catalog.health.controller === '' && catalog.health.database === '');
  const healthLabel = $derived(
    catalog.health.controller === undefined ? 'Checking controller…'
      : healthy ? 'Controller ready'
        : catalog.health.controller === '' ? 'Database not ready'
          : 'Controller unreachable'
  );
  const healthTitle = $derived(
    catalog.health.controller === undefined ? 'Checking controller liveness and database readiness'
      : healthy ? 'Controller liveness (/healthz) and database readiness (/readyz) passed.'
        : catalog.health.controller === '' ? `Database readiness (/readyz) failed: ${catalog.health.database}`
          : `Controller liveness (/healthz) failed: ${catalog.health.controller}`
  );
  const unavailable = $derived(current && catalog.missing(current));
  const pageLabel = $derived(current ? views[current][0] : 'Dashboard');
  const sectionLabel = $derived(current ? sectionOf(current) : undefined);
  const accountLabel = $derived(catalog.data.accounts.find(a => a.id === catalog.scope.accountID)?.name ?? (catalog.scope.accountID || 'None selected'));
  const context = $derived.by(() => {
    if (!current) return '';
    if (current === 'members' || current === 'invites') {
      return catalog.scope.memberScope === 'account'
        ? `Account · ${accountLabel}`
        : `Project · ${catalog.project?.name ?? 'None selected'}`;
    }
    if (projectKinds.includes(current)) return `Project · ${catalog.project?.name ?? 'None selected'}`;
    if (zoneKinds.includes(current)) return `Zone · ${catalog.zone?.name ?? 'None selected'}`;
    if (current === 'projects' || current === 'accounts') return 'Tenancy';
    if (current === 'oidc-providers' || current === 'backup-targets') return 'Cluster';
    if (current === 'local-users') return 'System accounts';
    if (current === 'roles') return 'Access control';
    if (current === 'api-keys') return 'Personal';
    return 'Infrastructure';
  });

  afterNavigate(() => { palette = false; });

  $effect(() => {
    const next = routeScope;
    if (next) untrack(() => void catalog.selectScope(next));
  });

  $effect(() => {
    if (current === 'jobs' && resourceID && !activeRow) {
      void catalog.lookupJob(resourceID);
    }
  });

  function navigateAccess(kind: 'members' | 'invites', memberScope: Scope['memberScope'], accountID?: string) {
    void goto(scopedHref(`/${kind}`, { ...catalog.scope, memberScope, accountID }), { reset: false });
  }

  function switchMemberScope(kind: 'members' | 'invites', next: Scope['memberScope']) {
    if (catalog.scope.memberScope === next) return;
    const accountID = next === 'account'
      ? catalog.scope.accountID || catalog.project?.account_id || catalog.data.accounts[0]?.id
      : undefined;
    navigateAccess(kind, next, accountID);
  }

  function selectScope(next: Partial<Scope>) {
    void catalog.selectScope(next);
    const path = current
      ? (resourceID && current !== 'vpcs' ? `/${current}/${encodeURIComponent(resourceID)}` : `/${current}`)
      : '/';
    void goto(scopedHref(path, { ...catalog.scope, ...next }, initialTab), {
      replace: true, reset: false
    });
  }

  function notify(value: string) {
    toast = value;
    clearTimeout(timer);
    timer = setTimeout(() => toast = '', 6500);
  }

  function inspect(kind: Kind, item: Row, tab?: 'Console') {
    const itemScope: Partial<Scope> = {
      ...catalog.scope,
      ...(item.project_id ? { projectID: item.project_id } : {}),
      ...(item.zone_id ? { zoneID: item.zone_id } : {}),
      ...(item.network_id ? { networkID: item.network_id } : {})
    };
    void goto(scopedHref(`/${kind}/${encodeURIComponent(keyOf(item))}`, itemScope, tab));
  }

  function request(action: Action, rows: Row[] = [], prefill?: Record<string, string>) {
    // A background refresh must never retarget a pending write to another tenant.
    operation = { kind: current ?? 'vms', action, rows, prefill, scope: { ...catalog.scope } };
  }

  function requestKind(kind: Kind, action: Action, rows: Row[] = [], prefill?: Record<string, string>) {
    operation = { kind, action, rows, prefill, scope: { ...catalog.scope } };
  }

  function handleOperationRefresh() {
    if (operation?.action === 'delete') {
      if (operation.kind === 'zones' && operation.rows.some(r => keyOf(r) === catalog.scope.zoneID)) {
        void catalog.selectScope({ zoneID: '' });
      }
      if (operation.kind === 'projects' && operation.rows.some(r => keyOf(r) === catalog.scope.projectID)) {
        void catalog.selectScope({ projectID: '', networkID: '' });
      }
    }
    void catalog.refresh();
    detailTick++;
    if (
      current && resourceID && operation &&
      (operation.action === 'delete' || operation.action === 'revoke') &&
      operation.rows.some(r => keyOf(r) === resourceID)
    ) {
      void goto(scopedHref(`/${current}`, catalog.scope));
    }
  }

  function shortcut(e: KeyboardEvent) {
    if (operation || !(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== 'k') return;
    e.preventDefault();
    if (!e.repeat) palette = !palette;
  }
</script>
<svelte:window onkeydown={shortcut}/>
<div class={['shell', { collapsed, focused: focusedMode }]}>
  {#if !focusedMode}
    <Navigation {current} {catalog} {me} {collapsed} onToggleCollapsed={toggleCollapsed} onSelectScope={selectScope} onChangePassword={() => { changePWError = ''; changePWCurrent = ''; changePWNew = ''; changePWConfirm = ''; changePWOpen = true; }} signOut={()=>signOut().catch(e=>notify(message(e)))} search={()=>palette=true}/>
  {/if}
  <main>
    {#if setup}
      <SetupWizard {catalog} {client} {upload} scope={catalog.scope} back={() => { dismissWelcome(); void goto(scopedHref('/', catalog.scope)); }} {notify}/>
    {:else if profile}
      <div class="heading panel">
        <div class="heading-left">
          <nav class="crumbs page-crumbs muted text-xs" aria-label="Breadcrumb">
            <a href={scopedHref('/', catalog.scope)} class="crumb-home"><Home size={12}/>Dashboard</a>
            <ChevronRight size={12}/>
            <span class="crumb-current">Profile &amp; settings</span>
          </nav>
          <div class="heading-title">
            <h1>Profile &amp; settings</h1>
            <span class="context muted text-xs">Personal</span>
          </div>
        </div>
      </div>
      <ProfileSettings {me} {catalog} {client} {notify}/>
    {:else if showWelcome}
      <section class="welcome-gate" aria-labelledby="welcome-heading">
        <div class="welcome-card panel">
          <img class="welcome-mark" src="/mark.svg" width="44" height="44" alt=""/>
          <h1 id="welcome-heading">Welcome to LatticeVE</h1>
          <p class="welcome-subtitle">No compute zones are configured yet. Follow the guided setup wizard to create your workspace, configure networking, register your first compute host and storage, and launch everything in one step.</p>
          <p class="welcome-note">Default instance types (<code>small</code>, <code>medium</code>, <code>large</code>) are already ready.</p>
          <div class="welcome-actions">
            <a class="welcome-primary" href={scopedHref('/setup', catalog.scope)}>Continue with Initial Setup</a>
            <button type="button" class="welcome-secondary" onclick={dismissWelcome}>I have used LatticeVE before, skip to Overview</button>
          </div>
        </div>
      </section>
    {:else if current === 'vms' && resourceID === 'new'}
      <DeployInstanceWizard {catalog} {client} scope={catalog.scope} back={() => goto(scopedHref('/vms', catalog.scope))} track={(id: string) => catalog.track(catalog.scope.projectID, id)} {notify}/>
    {:else if current === 'clusters' && resourceID === 'new'}
      <DeployClusterWizard {catalog} {client} scope={catalog.scope} back={() => goto(scopedHref('/clusters', catalog.scope))} {notify}/>
    {:else if current && resourceID && (current !== 'vpcs' || !activeVPC)}
      {#if activeRow}
        <Detail
          kind={current}
          row={activeRow}
          {initialTab}
          refreshTick={detailTick}
          {canViewSystem}
          {catalog}
          {client}
          {consoleClient}
          {request}
          createResource={(targetKind, prefill) => requestKind(targetKind, 'create', [], prefill)}
          {notify}
          back={() => goto(scopedHref(`/${current}`, catalog.scope))}
        />
      {:else if catalog.busy[current] || !catalog.updated || (current === 'jobs' && catalog.jobBusy[resourceID])}
        <div class="panel row p-8 justify-center muted" role="status"><LoaderCircle size={16} class="animate-spin"/>Loading {views[current][0]}…</div>
      {:else}
        <div class="panel p-8 stack justify-items-center text-center">
          {#if current === 'jobs' && catalog.jobErrors[resourceID]}
            <p class="error" role="alert">{catalog.jobErrors[resourceID]}</p>
          {:else if catalog.errors[current]}<p class="error" role="alert">{catalog.errors[current]}</p>
          {:else if unavailable}<p class="muted">{unavailable}</p>
          {:else}<p class="muted wrap-anywhere">Resource <span class="mono">{resourceID}</span> was not found in the current scope.</p>{/if}
          <div class="row flex-wrap justify-center">
            {#if current === 'jobs' && catalog.jobErrors[resourceID]}
              <button class="btn primary" type="button" onclick={() => catalog.lookupJob(resourceID, true)}>Retry</button>
            {/if}
            <button class="btn" type="button" onclick={() => goto(scopedHref(`/${current}`, catalog.scope))}><ArrowLeft size={14}/>Back to {views[current][0]}</button>
          </div>
        </div>
      {/if}
    {:else}
      {#if current === 'vpcs'}
        <VpcHeader {catalog} active={activeVPC} inventory={vpcInventory} {request} blocked={vpcBlocked}
          select={vpc => inspect('vpcs', vpc)}
          refresh={() => { detailTick++; void catalog.refresh(); }}
        />
      {:else}
      <div class={['heading', 'panel', { 'dashboard-heading': !current }]}>
        <div class="heading-left">
          {#if current}
            <nav class="crumbs page-crumbs muted text-xs" aria-label="Breadcrumb">
              <a href={scopedHref('/', catalog.scope)} class="crumb-home"><Home size={12}/>Dashboard</a>
              {#if sectionLabel && sectionLabel !== pageLabel}
                <ChevronRight size={12}/>
                <span>{sectionLabel}</span>
              {/if}
              <ChevronRight size={12}/>
              <span class="crumb-current">{pageLabel}</span>
            </nav>
          {/if}
          <div class="heading-title">
            <h1>{pageLabel}</h1>
            {#if !current}
              <span class={['health', {healthy, unhealthy:catalog.health.controller !== undefined && !healthy}]} title={healthTitle}>
                <span class="dot"></span>{healthLabel}
              </span>
            {:else}<span class="context muted text-xs">{context}</span>{/if}
          </div>
        </div>
        <div class="actions">
          {#if !current && catalog.updated}<span class="updated muted text-xs">Updated <span class="mono">{catalog.updated.toLocaleTimeString('en-GB')}</span></span>{/if}
          <button class="btn refresh" disabled={catalog.loading} aria-label="Refresh resources" title="Refresh resources" onclick={()=>catalog.refresh()}><RefreshCw size={15} class={catalog.loading ? 'animate-spin' : ''}/>{#if !current}<span>Fetch latest</span>{/if}</button>
          {#if current==='hosts'}<button class="btn" disabled={!!unavailable} onclick={()=>request('join')}>Join host</button>{/if}
          {#if current==='projects' && (!me.capabilities || me.capabilities.system_admin)}<button class="btn" onclick={()=>request('account')}>Create account</button>{/if}
          {#if current==='invites'}<button class="btn" onclick={()=>request('accept-invite')}>Accept invite</button>{/if}
          {#if current==='templates' && canViewSystem}
            <button class="btn" type="button" onclick={() => k3sCatalogOpen = true}>
              Official K3s catalog
            </button>
          {/if}
          {#if current && scopedOfferings.includes(current) && catalog.project && (!me.capabilities || me.capabilities.system_admin)}
            <button class="btn" onclick={()=>request('create-global')}>Create global</button>
          {/if}
          {#if current === 'oidc-providers'}
            {#if !me.capabilities || me.capabilities.system_admin}
              <button class="btn primary" onclick={()=>openOIDCCreate=true}><Plus size={16}/>{views['oidc-providers'][2]}</button>
            {/if}
          {:else if current === 'backup-targets'}
            {#if !me.capabilities || me.capabilities.system_admin}
              <button class="btn primary" onclick={()=>openBackupTargetCreate=true}><Plus size={16}/>{views['backup-targets'][2]}</button>
            {/if}
          {:else if current === 'backups'}
            <button class="btn primary" disabled={!!unavailable} onclick={()=>openBackupCreate=true}><Plus size={16}/>{views.backups[2]}</button>
          {:else if current === 'local-users'}
            {#if !me.capabilities || me.capabilities.system_admin}
              <button class="btn primary" onclick={()=>openLocalUserCreate=true}><Plus size={16}/>{views['local-users'][2]}</button>
            {/if}
          {:else if current === 'smtp'}
            <!-- SMTP settings are edited inline -->
          {:else if current === 'roles'}
            <a class="btn primary" href={scopedHref('/members', catalog.scope)}>Manage members</a>
          {:else if current === 'events'}
            <!-- Events are read-only audit records -->
          {:else if current === 'alerts'}
            {#if !me.capabilities || me.capabilities.system_admin}
              <button class="btn primary" onclick={()=>request('create')}><Plus size={16}/>{views.alerts[2]}</button>
            {/if}
          {:else if !current || current === 'vms'}
            <button class="btn primary" disabled={current ? !!unavailable : !catalog.project} onclick={() => goto(scopedHref('/vms/new', catalog.scope))}><Plus size={16}/>{views.vms[2]}</button>
          {:else if current === 'clusters'}
            <button class="btn primary" disabled={!!unavailable} onclick={() => goto(scopedHref('/clusters/new', catalog.scope))}><Plus size={16}/>{views.clusters[2]}</button>
          {:else}
            <button class="btn primary" disabled={current ? !!unavailable : !catalog.project} onclick={()=>request(current==='jobs'?'track':'create')}><Plus size={16}/>{views[current ?? 'vms'][2]}</button>
          {/if}
        </div>
      </div>
      {/if}
      {#if !current}
        {#if !healthy && catalog.health.controller !== undefined}
          <div class="error mb-4" role="alert">{catalog.health.controller ? `Controller liveness (/healthz) failed: ${catalog.health.controller}` : `Controller is reachable, but database readiness (/readyz) failed: ${catalog.health.database}`}</div>
        {/if}
        <Overview {catalog} {canViewSystem} createFirstResource={me.capabilities?.system_admin ? kind=>requestKind(kind, 'create') : undefined}/>
      {:else if current === 'oidc-providers'}
        <OIDCSettings {catalog} {client} {me} {notify} bind:openCreate={openOIDCCreate}/>
      {:else if current === 'backup-targets'}
        <BackupTargetsSettings {catalog} {client} {me} {notify} bind:openCreate={openBackupTargetCreate}/>
      {:else if current === 'backups'}
        <BackupsView {catalog} {client} {notify} bind:openCreate={openBackupCreate}/>
      {:else if current === 'smtp'}
        <SMTPSettings {client} {me} {notify}/>
        <WebhookSettings {client} {me} {notify}/>
      {:else if current === 'vpcs' && !vpcInventory}
        {#if !catalog.project}
          <div class="panel p-8 text-center muted">Select a project to view VPCs.</div>
        {:else if catalog.errors.vpcs && !catalog.data.vpcs.length}
          <div role="alert" class="error mb-4">{catalog.errors.vpcs}</div>
        {:else if !catalog.data.vpcs.length && (catalog.busy.vpcs || !catalog.updated)}
          <div class="panel row p-8 justify-center muted" role="status"><LoaderCircle size={16} class="animate-spin"/>Loading VPCs…</div>
        {:else if !activeVPC}
          <div class="panel p-8 text-center stack justify-items-center">
            <p class="font-medium">No VPCs in this project yet</p>
            <p class="text-xs muted">Create a VPC and attach routed subnets to visualize routing, load balancers, security groups, and instances.</p>
          </div>
        {:else}
          <Detail
            kind="vpcs"
            row={activeVPC}
            embedded
            {initialTab}
            mutationBlocked={vpcBlocked}
            refreshTick={detailTick}
            {canViewSystem}
            {catalog}
            {client}
            {consoleClient}
            request={(action, rows, prefill) => requestKind('vpcs', action, rows, prefill)}
            createResource={(targetKind, prefill) => requestKind(targetKind, 'create', [], prefill)}
            {notify}
            back={() => goto(scopedHref('/vpcs', catalog.scope, 'List'))}
          />
        {/if}
      {:else}
        {#if teamAccessKinds.includes(current)}
          <nav class="access-tabs" aria-label="Team and access sections">
            <a href={scopedHref('/members', catalog.scope)} class={['access-tab', { active: current === 'members' }]}>Members <span class="tab-count">{catalog.data.members.length}</span></a>
            {#if canViewSystem}
              <a href={scopedHref('/local-users', catalog.scope)} class={['access-tab', { active: current === 'local-users' }]}>Local users <span class="tab-count">{catalog.data['local-users'].length}</span></a>
            {/if}
            <a href={scopedHref('/invites', catalog.scope)} class={['access-tab', { active: current === 'invites' }]}>Invites <span class="tab-count">{catalog.data.invites.filter(i => i.state === 'pending').length}</span></a>
            <a href={scopedHref('/roles', catalog.scope)} class={['access-tab', { active: current === 'roles' }]}>Role catalog</a>
          </nav>
        {/if}
        {#if current === 'roles'}
          <Roles/>
        {:else if current === 'local-users'}
          <LocalUsersSettings {catalog} {client} {me} {notify} bind:openCreate={openLocalUserCreate}/>
        {:else}
          {const kind = $derived(current)}
          {#if kind === 'members' || kind === 'invites'}
            <div class="panel scope-bar">
              <span class="text-xs muted font-medium">Managing access for</span>
              <div class="scope-switch" role="group" aria-label="Assignment scope">
                <button type="button" class={['scope-option', { active: catalog.scope.memberScope === 'project' }]}
                  aria-pressed={catalog.scope.memberScope === 'project'} onclick={() => switchMemberScope(kind, 'project')}>Project</button>
                <button type="button" class={['scope-option', { active: catalog.scope.memberScope === 'account' }]}
                  aria-pressed={catalog.scope.memberScope === 'account'} onclick={() => switchMemberScope(kind, 'account')}>Account</button>
              </div>
              {#if catalog.scope.memberScope === 'project'}
                <span class="scope-pill">{catalog.project?.name ?? 'No project selected'}</span>
              {:else if catalog.data.accounts.length}
                <select class="input scope-select" aria-label="Account" value={catalog.scope.accountID} onchange={e => navigateAccess(kind, 'account', e.currentTarget.value)}>
                  <option value="" disabled>Select account</option>
                  {#each catalog.data.accounts as acc (acc.id)}
                    <option value={acc.id}>{acc.name}</option>
                  {/each}
                </select>
              {:else}
                {#key catalog.scope.accountID}
                  <form class="row flex-wrap" onsubmit={e => { e.preventDefault(); navigateAccess(kind, 'account', String(new FormData(e.currentTarget).get('accountID'))); }}>
                    <input class="input mono scope-select sm:!w-72" name="accountID" aria-label="Account ID" placeholder="Account UUID" value={catalog.scope.accountID} required pattern="[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"/>
                    <button class="btn small">Load</button>
                  </form>
                {/key}
              {/if}
              <span class="spacer"></span>
              <span class="text-xs muted">
                {#if kind === 'members'}
                  Explicit bindings for this {catalog.scope.memberScope}. System administrators inherit access across all accounts and projects.
                {:else}
                  One-time tokens — no email is sent; share through a trusted channel.
                {/if}
              </span>
            </div>
          {:else if kind === 'api-keys'}
            <div class="panel scope-bar">
              <span class="text-xs muted">Personal API keys for <strong class="text-ink">{me.subject}</strong> — authenticate automation via <code class="mono">X-API-Key</code> or <code class="mono">Authorization: Bearer</code>.</span>
            </div>
          {:else if kind === 'jobs'}
            <p class="text-xs muted mb-4">Recent operations in this project (persisted on the controller).</p>
          {:else if kind === 'storage-pools' && catalog.secondaryStorage}
            {const ss = $derived(catalog.secondaryStorage!)}
            {const ssPct = $derived(ss.total_bytes > 0 ? Math.min(100, Math.round((ss.used_bytes / ss.total_bytes) * 100)) : 0)}
            <section class="panel p-4 mb-4" aria-label="Secondary storage">
              <div class="row justify-between flex-wrap gap-3 mb-2">
                <div class="row gap-2 flex-wrap">
                  <h2 class="text-sm font-semibold">Secondary storage (Templates, ISOs &amp; Kernels)</h2>
                  <Badge value={ss.state}/>
                  {#if ss.configured && ss.filesystem_type}
                    <span class="badge">{ss.remote ? `Remote · ${ss.filesystem_type}` : `Local · ${ss.filesystem_type}`}</span>
                  {/if}
                </div>
                <div class="row gap-3 text-xs">
                  <a class="link" href={scopedHref('/templates', catalog.scope)}>Templates ({ss.templates_count})</a>
                  <a class="link" href={scopedHref('/isos', catalog.scope)}>ISOs ({ss.isos_count})</a>
                </div>
              </div>
              {#if ss.configured && ss.state === 'ready'}
                <div class="row justify-between flex-wrap gap-2 text-xs muted mb-2">
                  <span>Controller path: <code class="mono text-ink">{ss.path}</code></span>
                  <span>{bytes(ss.used_bytes)} used · {bytes(ss.available_bytes)} free · {bytes(ss.total_bytes)} total ({ssPct}%)</span>
                </div>
                <div class="h-1.5 w-full rounded bg-border/60 overflow-hidden mb-2" aria-hidden="true">
                  <div class="h-full bg-accent transition-all" style:width={ssPct + '%'}></div>
                </div>
                <div class="row flex-wrap gap-4 text-xs muted">
                  <span>Templates: <strong class="text-ink">{ss.templates_count}</strong> ({bytes(ss.templates_bytes)})</span>
                  <span>ISOs: <strong class="text-ink">{ss.isos_count}</strong> ({bytes(ss.isos_bytes)})</span>
                  <span>Firecracker kernels: <strong class="text-ink">{ss.kernels_count}</strong> ({bytes(ss.kernels_bytes)})</span>
                  <span>Total artifacts: <strong class="text-ink">{bytes(ss.artifacts_bytes)}</strong></span>
                </div>
              {:else if !ss.configured}
                <p class="text-xs muted">Not configured. Set <code class="mono">LATTICEVE_TEMPLATE_STORE_DIR</code> on the controller (for example, an NFS mount of <code class="mono">/export/secondary</code>) to enable template and ISO storage.</p>
              {:else}
                <p class="text-xs text-error">{ss.error || 'Secondary storage filesystem is unreachable.'}</p>
              {/if}
            </section>
          {/if}
          {#if catalog.errors[kind]}
            {#if catalog.stale[kind] && catalog.data[kind].length}
              <div role="status" class="panel p-3 mb-4 text-xs text-warning">Showing last reported {views[kind][0].toLowerCase()}. Refresh failed: {catalog.errors[kind]}</div>
            {:else}
              <div role="alert" class="error mb-4">{catalog.errors[kind]}</div>
            {/if}
          {/if}
          {#if !catalog.data[kind].length && (catalog.busy[kind] || !catalog.updated)}
            <div class="panel row p-8 justify-center muted" role="status"><LoaderCircle size={16} class="animate-spin"/>Loading {views[kind][0]}…</div>
          {:else if unavailable}<div class="panel p-8 text-center muted">{unavailable}</div>
          {:else if !catalog.errors[kind] || catalog.data[kind].length}
            {const memory = $derived(inventoryMemory(kind, catalog.scope))}
            {#key memory}
              {#snippet scopedToolbar()}
                {#if kind === 'ports'}
                  <label class="row muted text-xs">Network
                    <select class="input scope-select" value={catalog.scope.networkID} onchange={e=>selectScope({ networkID: e.currentTarget.value })}>
                      {#each catalog.data.networks as network}<option value={network.id}>{network.name}</option>{/each}
                    </select>
                  </label>
                {/if}
              {/snippet}
              <Inventory {kind} {memory} rows={catalog.data[kind]} data={catalog.data} toolbar={kind === 'ports' ? scopedToolbar : undefined} {request} inspect={(item,tab)=>inspect(kind,item,tab)}/>
            {/key}
          {/if}
          {#if kind === 'floating-ips' && otherPoolIPs.length}
            <section class="panel mt-4 overflow-hidden">
              <div class="row justify-between px-4 py-3 border-b border-border bg-canvas/50">
                <div class="row gap-2">
                  <Globe size={15} class="muted"/>
                  <h2 class="text-sm font-semibold">Other pool IPs in use</h2>
                  <span class="badge">{otherPoolIPs.length}</span>
                </div>
                <span class="text-xs muted">Managed by their owning VPC, load balancer, or VM</span>
              </div>
              <div class="overflow-x-auto">
                <table class="w-full text-sm">
                  <thead>
                    <tr class="border-b border-border text-left text-xs muted">
                      <th class="p-3">IP address</th>
                      <th class="p-3">Usage</th>
                      <th class="p-3">Resource</th>
                      <th class="p-3">Provider network</th>
                      <th class="p-3">State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each otherPoolIPs as item (item.id)}
                      <tr class="border-b border-border last:border-b-0">
                        <td class="p-3">
                          <div class="row gap-1.5">
                            <span class="mono font-medium">{item.address}</span>
                            <Copy value={item.address} />
                          </div>
                        </td>
                        <td class="p-3">
                          <span class="badge">{item.usage}</span>
                          {#if item.detail}<span class="text-xs muted mono ml-1.5">{item.detail}</span>{/if}
                        </td>
                        <td class="p-3">
                          <a class="underline hover:text-primary font-medium" href={scopedHref(`/${item.resourceKind}/${encodeURIComponent(item.resourceID)}`, catalog.scope)}>
                            {item.resourceName}
                          </a>
                        </td>
                        <td class="p-3 text-xs muted">{item.providerNetworkName || '—'}</td>
                        <td class="p-3"><Badge value={item.state} /></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            </section>
          {/if}
          {#if kind === 'members' && canViewSystem && inheritedSystemAccess.length}
            <section class="panel mt-4 overflow-hidden">
              <div class="row justify-between px-4 py-3 border-b border-border bg-canvas/50">
                <div class="row gap-2">
                  <Shield size={15} class="muted"/>
                  <h2 class="text-sm font-semibold">Inherited system access</h2>
                  <span class="badge">{inheritedSystemAccess.length}</span>
                </div>
                <a class="text-xs underline muted hover:text-ink" href={scopedHref('/local-users', catalog.scope)}>Manage local users</a>
              </div>
              <div class="overflow-x-auto">
                <table class="w-full text-sm">
                  <thead>
                    <tr class="border-b border-border text-left text-xs muted">
                      <th class="p-3">Principal</th>
                      <th class="p-3">System role</th>
                      <th class="p-3">Sign-in method</th>
                      <th class="p-3">Effective scope</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each inheritedSystemAccess as principal (principal.id)}
                      <tr class="border-b border-border last:border-b-0">
                        <td class="p-3">
                          <span class="mono font-medium">{principal.subject}</span>
                          {#if principal.displayName}<span class="text-xs muted ml-2">{principal.displayName}</span>{/if}
                        </td>
                        <td class="p-3"><span class="badge mono">{principal.role}</span></td>
                        <td class="p-3 text-xs muted">{principal.source}</td>
                        <td class="p-3 text-xs muted">All accounts &amp; projects (inherited)</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            </section>
          {/if}
        {/if}
      {/if}
    {/if}
    <ConsoleFooter />
  </main>
</div>
{#if palette}<Palette data={catalog.data} scope={catalog.scope} {canViewSystem} {inspect} close={()=>palette=false}/>{/if}
{#if operation}
  {const target = $derived(operation.scope.projectID)}
  <Operation {...operation} data={catalog.data} {client} {upload} issuer={me.issuer} close={()=>operation=undefined} refresh={handleOperationRefresh} track={(id,job)=>catalog.track(target,id,job)} {notify}/>
{/if}
{#if toast}<div class="floating toast row" role="status">{toast}<button class="icon" aria-label="Dismiss notification" onclick={()=>toast=''}><X size={15}/></button></div>{/if}
{#if k3sCatalogOpen}
  <K3sCatalogDrawer
    onClose={() => k3sCatalogOpen = false}
    {client}
    canImport={!me.capabilities || me.capabilities.system_admin}
    {notify}
    onImported={() => void catalog.refresh()}
  />
{/if}
<Dialog.Root bind:open={changePWOpen}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content class="modal panel stack max-w-md w-full p-6">
      <Dialog.Title class="text-lg font-semibold row"><KeyRound size={18}/>Change password</Dialog.Title>
      <p class="text-xs muted">Updating your password immediately revokes all other active browser sessions and active API keys.</p>
      {#if changePWError}<p class="error" role="alert">{changePWError}</p>{/if}
      <form class="stack" onsubmit={submitChangePassword}>
        <label class="label">Current password
          <input class="input mt-1" type="password" bind:value={changePWCurrent} required autocomplete="current-password"/>
        </label>
        <label class="label">New password (min 12 characters)
          <input class="input mt-1" type="password" bind:value={changePWNew} required minlength="12" maxlength="128" autocomplete="new-password"/>
        </label>
        <label class="label">Confirm new password
          <input class="input mt-1" type="password" bind:value={changePWConfirm} required minlength="12" maxlength="128" autocomplete="new-password"/>
        </label>
        <div class="row justify-end gap-2 mt-2">
          <button class="btn" type="button" onclick={() => changePWOpen = false}>Cancel</button>
          <button class="btn primary" disabled={changePWBusy}>{changePWBusy ? 'Saving…' : 'Change password'}</button>
        </div>
      </form>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
<style>
  .shell{--rail:256px;--gutter:clamp(18px,2vw,28px);padding-left:var(--rail);transition:padding-left .16s ease;min-height:100dvh;display:flex;flex-direction:column}
  .shell.collapsed{--rail:64px}
  .shell.focused{--rail:0px}
  main{width:100%;max-width:1720px;margin:0 auto;padding:20px var(--gutter) 0;flex:1 0 auto;display:flex;flex-direction:column}
  main > :global(*){flex-shrink:0}
  .heading,.heading-title,.actions{display:flex;align-items:center;flex-wrap:wrap;gap:12px}
  .heading{justify-content:space-between;margin-bottom:18px;padding:14px 20px}
  .heading.dashboard-heading{background:transparent;border-color:transparent;box-shadow:none;padding:0}
  .heading-left{display:grid;gap:4px;min-width:0}
  .crumbs{display:flex;align-items:center;flex-wrap:wrap;gap:5px}
  .crumb-home{display:inline-flex;align-items:center;gap:4px;color:var(--muted)}
  .crumb-home:hover{color:var(--accent)}
  .crumb-current{color:var(--soft);font-weight:500}
  .heading-title{min-width:0}
  .context{max-width:min(100%,32rem);overflow-wrap:anywhere;border-left:1px solid var(--line);padding-left:12px}
  .actions{gap:9px}
  .health{display:flex;align-items:center;gap:6px;border:1px solid color-mix(in srgb,currentColor 17%,transparent);border-radius:999px;font-size:11.5px;font-weight:500;padding:2px 9px;background:color-mix(in srgb,currentColor 7%,transparent);color:var(--muted)}
  .health.healthy{color:var(--success)}.health.unhealthy{color:var(--danger)}
  .updated{margin-right:5px}
  .refresh{padding:0;width:34px;background:var(--panel);color:var(--soft)}
  .dashboard-heading .refresh{width:auto;padding:0 12px;gap:7px}
  .scope-select{min-height:36px;padding-block:4px;font-size:13px;max-width:min(15rem,65vw)}
  .access-tabs{display:flex;align-items:center;gap:4px;border-bottom:1px solid var(--line);margin-bottom:14px}
  .access-tab{display:inline-flex;align-items:center;gap:7px;padding:9px 14px;color:var(--muted);font-weight:520;border-bottom:2px solid transparent;margin-bottom:-1px}
  .access-tab:hover{color:var(--fg)}
  .access-tab.active{color:var(--accent);border-color:var(--accent)}
  .tab-count{font:11px/16px var(--mono);padding:0 6px;border-radius:999px;background:var(--raised);color:var(--muted);border:1px solid var(--line)}
  .scope-bar{display:flex;align-items:center;flex-wrap:wrap;gap:10px 12px;padding:11px 16px;margin-bottom:14px}
  .scope-pill{font-size:13px;font-weight:550;color:var(--fg);padding:3px 10px;border-radius:4px;background:var(--raised);border:1px solid var(--line)}
  .scope-switch{display:inline-flex;align-items:center;gap:2px;padding:2px;border:1px solid var(--line);border-radius:6px;background:var(--raised)}
  .scope-option{min-height:28px;padding:4px 11px;border-radius:4px;font-size:12.5px;font-weight:500;color:var(--muted);background:transparent}
  .scope-option:hover{color:var(--fg)}
  .scope-option.active{background:var(--panel);color:var(--accent);box-shadow:0 1px 2px rgba(0,0,0,.08)}
  .toast{position:fixed;right:18px;bottom:20px;padding:8px 9px 8px 16px;max-width:min(500px,90vw);overflow-wrap:anywhere}
  .toast .icon{flex:none}
  @media(pointer:coarse){.refresh,.toast .icon{width:40px;min-height:40px}}
  @media(max-width:1200px){.shell{--rail:208px}.shell.focused{--rail:0px}}
  @media(max-width:1050px){.shell,.shell.collapsed,.shell.focused{--rail:0px}}
  @media(max-width:760px){.shell{--gutter:16px}main{padding-top:20px}.heading{margin-bottom:16px}.updated{display:none}h1{font-size:22px}.heading-title{gap:8px}.health{padding-inline:7px;font-size:11px}.actions{gap:6px}.actions .btn{font-size:12px;padding-inline:9px}}
  .welcome-gate{flex:1 0 auto;display:grid;place-items:center;padding:24px 0}
  .welcome-card{max-width:560px;width:100%;padding:32px;display:grid;gap:14px;justify-items:start}
  .welcome-mark{display:block}
  .welcome-card h1{margin:0;font-size:1.5rem;color:var(--fg)}
  .welcome-subtitle,.welcome-note{margin:0;color:var(--muted);font-size:0.92rem;line-height:1.55}
  .welcome-note{padding:10px 12px;border-radius:8px;background:var(--raised);border:1px solid var(--line);width:100%}
  .welcome-actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:6px}
  .welcome-primary{display:inline-flex;align-items:center;padding:9px 16px;border-radius:6px;background:var(--accent);color:#fff;font-size:0.9rem;font-weight:550;text-decoration:none}
  .welcome-secondary{display:inline-flex;align-items:center;padding:9px 14px;border-radius:6px;border:1px solid var(--line);background:var(--panel);color:var(--fg);font-size:0.875rem;cursor:pointer}
</style>
