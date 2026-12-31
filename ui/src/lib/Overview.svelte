<script lang="ts">
  import {
    ArrowRight, Bell, Boxes, Building2, CalendarClock, Check, CircleHelp, Cloud, Globe,
    HardDrive, LoaderCircle, MapPin, Monitor as MonitorIcon, Network, Server, Shield,
    TriangleAlert, UserRound
  } from '@lucide/svelte';
  import type { Catalog } from './catalog.svelte';
  import type { Kind, Row } from './model';
  import { views, title, bytes, time, keyOf } from './model';
  import { countUsedProviderIPs, ipv4PoolSize } from './providerIPs';
  import Badge from './Badge.svelte';
  import LaunchReadiness, { launchChecks } from './LaunchReadiness.svelte';
  import { scopedHref } from './scopeLinks';

  const firstRunSteps = [
    { kind: 'accounts', name: 'Account', detail: 'An account owns projects and organizes access.' },
    { kind: 'projects', name: 'Project', detail: 'A project holds workloads, networks, and quotas.' },
    { kind: 'zones', name: 'Zone', detail: 'A zone groups hosts, storage, and provider networks.' }
  ] as const;
  type FirstRunKind = (typeof firstRunSteps)[number]['kind'];

  let { catalog, canViewSystem = true, createFirstResource }: {
    catalog: Catalog; canViewSystem?: boolean; createFirstResource?: (kind: FirstRunKind) => void;
  } = $props();

  const data = $derived(catalog.data);
  const loaded = (kind: FirstRunKind) => catalog.busy[kind] === false && !catalog.errors[kind];
  const needsFirstResources = $derived(!!createFirstResource && firstRunSteps.some(({ kind }) => loaded(kind) && !data[kind].length));
  const showLaunchReadiness = $derived(!!catalog.project && !catalog.scopeProblem('projects') &&
    catalog.busy.vms === false && !catalog.errors.vms && !data.vms.some(vm => vm.state !== 'deleted'));
  const checks = $derived(showLaunchReadiness ? launchChecks(catalog, canViewSystem) : undefined);
  const launchBlocked = $derived(checks?.some(check => check.state === 'Action needed'));
  const loading = (k: Kind) => catalog.busy[k] || (!catalog.updated && !!catalog.missing(k));

  function pct(part: number, total: number) {
    return total > 0 ? Math.round(part / total * 100) : undefined;
  }

  const capacity = $derived.by(() => {
    let cpus = 0, memory = 0, enabledCPUs = 0, enabledMemory = 0, usedMemory = 0, cpuWeighted = 0, enabledHosts = 0;
    for (const host of data.hosts) {
      cpus += host.cpus;
      memory += host.memory_bytes;
      if (host.state === 'enabled') {
        enabledHosts++;
        enabledCPUs += host.cpus;
        enabledMemory += host.memory_bytes;
        usedMemory += host.memory_used_bytes ?? 0;
        cpuWeighted += (host.cpu_percent ?? 0) * host.cpus;
      }
    }
    const cpuAvg = enabledCPUs > 0 ? cpuWeighted / enabledCPUs : 0;
    let available = 0, storage = 0, totalPools = 0, enabledPools = 0;
    for (const pool of data['storage-pools']) {
      totalPools++;
      if (pool.state !== 'enabled') continue;
      enabledPools++;
      available += pool.available_bytes;
      storage += pool.capacity_bytes;
    }
    const usedStorage = Math.max(0, storage - available);
    const totalProviders = data['provider-networks'].length;
    const enabledProviders = data['provider-networks'].filter(p => p.state === 'enabled');
    const poolTotal = enabledProviders.reduce((sum, pn) => sum + ipv4PoolSize(pn), 0);
    const zoneID = catalog.scope.zoneID;
    const zoneFIPs = data['floating-ips'].filter(f => f.state !== 'deleting' && (!zoneID || f.zone_id === zoneID)).length;
    const usedIPs = countUsedProviderIPs(data, zoneID);
    return {
      cpus, memory, enabledCPUs, enabledMemory, usedMemory, cpuAvg, enabledHosts,
      available, storage, usedStorage, totalPools, enabledPools,
      memPct: pct(usedMemory, enabledMemory),
      cpuPct: enabledCPUs > 0 ? Math.min(100, Math.round(cpuAvg)) : undefined,
      hostPct: pct(enabledHosts, data.hosts.length),
      storagePct: pct(usedStorage, storage),
      storageAvailPct: pct(available, storage),
      poolPct: pct(enabledPools, totalPools),
      totalProviders, enabledProviders, poolTotal, zoneFIPs, usedIPs,
      ipPct: poolTotal > 0 ? Math.min(100, pct(usedIPs, poolTotal) ?? 0) : undefined
    };
  });

  const infraStats = $derived(canViewSystem ? [
    { label: 'Hosts', value: data.hosts.length, icon: Server, href: scopedHref('/hosts', catalog.scope), kind: 'hosts' as Kind },
    { label: 'Hosts in alert state', value: data.hosts.filter(h => h.state === 'unreachable' || h.state === 'maintenance').length, icon: TriangleAlert, href: scopedHref('/hosts', catalog.scope), kind: 'hosts' as Kind },
    { label: 'Zones', value: data.zones.length, icon: MapPin, href: scopedHref('/zones', catalog.scope), kind: 'zones' as Kind },
    { label: 'Instances', value: data.vms.length, icon: MonitorIcon, href: scopedHref('/vms', catalog.scope), kind: 'vms' as Kind },
    { label: 'Running instances', value: data.vms.filter(vm => vm.state === 'running').length, icon: MonitorIcon, href: scopedHref('/vms', catalog.scope), kind: 'vms' as Kind },
    { label: 'Storage pools', value: data['storage-pools'].length, icon: HardDrive, href: scopedHref('/storage-pools', catalog.scope), kind: 'storage-pools' as Kind },
    { label: 'Kubernetes clusters', value: data.clusters.length, icon: Boxes, href: scopedHref('/clusters', catalog.scope), kind: 'clusters' as Kind },
    { label: 'Networks', value: data.networks.length, icon: Network, href: scopedHref('/networks', catalog.scope), kind: 'networks' as Kind }
  ] : [
    { label: 'Instances', value: data.vms.length, icon: MonitorIcon, href: scopedHref('/vms', catalog.scope), kind: 'vms' as Kind },
    { label: 'Running instances', value: data.vms.filter(vm => vm.state === 'running').length, icon: MonitorIcon, href: scopedHref('/vms', catalog.scope), kind: 'vms' as Kind },
    { label: 'Kubernetes clusters', value: data.clusters.length, icon: Boxes, href: scopedHref('/clusters', catalog.scope), kind: 'clusters' as Kind },
    { label: 'Networks', value: data.networks.length, icon: Network, href: scopedHref('/networks', catalog.scope), kind: 'networks' as Kind },
    { label: 'VPCs', value: data.vpcs.length, icon: Cloud, href: scopedHref('/vpcs', catalog.scope), kind: 'vpcs' as Kind },
    { label: 'Floating IPs', value: data['floating-ips'].length, icon: Globe, href: scopedHref('/floating-ips', catalog.scope), kind: 'floating-ips' as Kind },
    { label: 'Volumes', value: data.volumes.length, icon: HardDrive, href: scopedHref('/volumes', catalog.scope), kind: 'volumes' as Kind },
    { label: 'Security groups', value: data['security-groups'].length, icon: Shield, href: scopedHref('/security-groups', catalog.scope), kind: 'security-groups' as Kind }
  ]);

  const computeMetrics = $derived([
    { label: 'Memory', percent: capacity.memPct, bar: true, detail: capacity.enabledMemory > 0 ? `${bytes(capacity.usedMemory)} used | ${bytes(capacity.enabledMemory)} total` : 'No host memory reported' },
    { label: 'CPU', percent: capacity.cpuPct, bar: true, detail: capacity.enabledCPUs > 0 ? `${capacity.cpuAvg.toFixed(1)}% avg | ${capacity.enabledCPUs} cores` : 'No host CPU reported' },
    { label: 'Hosts enabled', percent: capacity.hostPct, bar: true, detail: data.hosts.length > 0 ? `${capacity.enabledHosts} enabled | ${data.hosts.length} total` : 'No hosts registered' }
  ]);

  const storageMetrics = $derived.by(() => {
    const items: { label: string; percent?: number; bar?: boolean; detail: string }[] = [
      { label: 'Primary storage used', percent: capacity.storagePct, bar: true, detail: capacity.storage > 0 ? `${bytes(capacity.usedStorage)} used | ${bytes(capacity.storage)} total` : 'No storage capacity reported' },
      { label: 'Primary storage available', percent: capacity.storageAvailPct, bar: true, detail: capacity.storage > 0 ? `${bytes(capacity.available)} available | ${bytes(capacity.storage)} total` : 'No storage capacity reported' },
      { label: 'Storage pools enabled', percent: capacity.poolPct, bar: true, detail: capacity.totalPools > 0 ? `${capacity.enabledPools} enabled | ${capacity.totalPools} total` : 'No storage pools registered' }
    ];
    const ss = catalog.secondaryStorage;
    if (ss) {
      if (ss.configured && ss.state === 'ready') {
        const fsLabel = ss.filesystem_type ? `${ss.remote ? 'remote ' : ''}${ss.filesystem_type}` : (ss.remote ? 'remote' : 'local');
        items.push({
          label: 'Secondary storage used',
          percent: pct(ss.used_bytes, ss.total_bytes),
          bar: true,
          detail: `${bytes(ss.used_bytes)} used | ${bytes(ss.total_bytes)} total · ${fsLabel} (${ss.templates_count} templates, ${ss.isos_count} ISOs)`
        });
      } else if (!ss.configured) {
        items.push({ label: 'Secondary storage', bar: false, detail: 'Not configured (set LATTICEVE_TEMPLATE_STORE_DIR)' });
      } else {
        items.push({ label: 'Secondary storage', bar: false, detail: ss.error || 'Filesystem unreachable' });
      }
    }
    return items;
  });

  const networkMetrics = $derived([
    {
      label: 'Public IPv4 addresses',
      percent: capacity.ipPct,
      bar: true,
      detail: capacity.poolTotal > 0
        ? `${capacity.usedIPs} allocated | ${capacity.poolTotal} total`
        : canViewSystem
          ? `${capacity.enabledProviders.length} enabled | ${capacity.totalProviders} provider networks`
          : `${data['floating-ips'].length} floating IPs allocated`
    },
    { label: 'Floating IPs', bar: false, detail: `${capacity.zoneFIPs} allocated${catalog.zone ? ` in ${catalog.zone.name}` : ''}` },
    { label: 'VPCs', bar: false, detail: `${data.vpcs.length} in project` },
    { label: 'Networks', bar: false, detail: `${data.networks.length} in project` }
  ]);

  const recentAlerts = $derived(
    [...data.alerts]
      .sort((a, b) => Number(a.state !== 'open') - Number(b.state !== 'open') || b.created_at.localeCompare(a.created_at))
      .slice(0, 4)
  );
  const recentEvents = $derived([...data.events].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 4));
  const vmNames = $derived(new Map(data.vms.map(vm => [vm.id, vm.name])));
  const projectLabel = $derived(catalog.project?.name ?? (catalog.scope.projectID || 'No project selected'));
  const quota = $derived(catalog.quota);
  const quotaLabels: Record<string, string> = {
    instances: 'Instances', vcpus: 'vCPUs', memory_bytes: 'Memory', storage_bytes: 'Storage', public_ipv4: 'Public IPv4'
  };
  const fmtQuota = (res: string, n: number) => res.endsWith('_bytes') ? bytes(n) : String(n);
  const alertTone = (alert: Row) => {
    if (alert.state === 'resolved') return 'var(--success)';
    if (alert.state === 'acknowledged') return 'var(--accent)';
    return alert.severity === 'critical' ? 'var(--danger)' : alert.severity === 'warning' ? 'var(--warning)' : 'var(--accent)';
  };
  const eventTone = (level: string) => level === 'error' ? 'var(--danger)' : level === 'warning' ? 'var(--warning)' : 'var(--success)';
</script>

{#snippet loadingText(label = 'Loading…')}
  <span class="loading-label"><LoaderCircle size={15} class="animate-spin" aria-hidden="true"/>{label}</span>
{/snippet}
{#snippet unavailable(k: Kind)}
  {#if loading(k)}<span class="muted">{@render loadingText()}</span>
  {:else if catalog.errors[k]}<span class="text-error" title={catalog.errors[k]}>Unavailable · {catalog.errors[k]?.split(' · ')[0]}</span>
  {:else}<span class="muted">{catalog.missing(k) || 'No reports'}</span>{/if}
{/snippet}
{#snippet metricList(items: { label: string; percent?: number; bar?: boolean; detail: string }[])}
  <div class="cs-metrics">
    {#each items as item (item.label)}
      <div class="cs-metric">
        <div class="cs-metric-label">{item.label}</div>
        {#if item.bar !== false}
          <div class="cs-metric-line">
            <div class="cs-track" aria-hidden="true">
              <div class="cs-fill" style:width={Math.max(0, Math.min(100, item.percent ?? 0)) + '%'}></div>
            </div>
            <span class="cs-percent">{item.percent !== undefined ? `${item.percent}%` : '—'}</span>
          </div>
        {/if}
        <div class="cs-metric-detail">{item.detail}</div>
      </div>
    {/each}
  </div>
{/snippet}

<div class="dashboard">
  {#if needsFirstResources}
    <section class="panel" aria-labelledby="first-run-heading">
      <div class="panel-heading">
        <h2 id="first-run-heading">Get started</h2>
        {#if canViewSystem}
          <a class="setup-wizard-btn" href={scopedHref('/setup', catalog.scope)}>Open Setup Wizard</a>
        {/if}
      </div>
      <ul class="first-run">
        {#each firstRunSteps as { kind, name, detail } (kind)}
          {#if loaded(kind)}
            <li>
              <div>
                <h3>{name}</h3>
                <p class="muted text-xs">{detail}</p>
                {#if kind === 'projects' && !data.projects.length && !data.accounts.length}
                  <p class="muted text-xs">{catalog.errors.accounts ? 'Account inventory is unavailable.' : loaded('accounts') ? 'Create an account first.' : 'Checking accounts…'}</p>
                {/if}
              </div>
              {#if data[kind].length}
                <span class="row muted text-xs"><Check size={15} aria-hidden="true"/>Ready</span>
              {:else}
                <button type="button" class="btn" disabled={kind === 'projects' && !data.accounts.length} onclick={() => createFirstResource?.(kind)}>{views[kind][2]}</button>
              {/if}
            </li>
          {/if}
        {/each}
      </ul>
    </section>
  {/if}

  {#if checks && launchBlocked}
    {#if !needsFirstResources && canViewSystem}
      <div class="setup-banner">
        <span>Complete initial infrastructure setup to unblock instance and cluster launches.</span>
        <a class="setup-wizard-btn" href={scopedHref('/setup', catalog.scope)}>Open Setup Wizard</a>
      </div>
    {/if}
    <LaunchReadiness {catalog} {canViewSystem} {checks}/>
  {/if}

  <div class="cs-grid">
    <section class="panel cs-panel" aria-labelledby="infra-heading">
      <header class="cs-panel-head"><Building2 size={18}/><h2 id="infra-heading">Infrastructure</h2></header>
      <div class="infra-grid">
        {#each infraStats as { label, value, icon: Icon, href, kind } (label)}
          <a class="infra-stat" {href} title={catalog.errors[kind] ?? undefined}>
            <span class="infra-label">{label}</span>
            <span class="infra-value">
              <Icon size={20} aria-hidden="true"/>
              {#if loading(kind) && !data[kind].length}
                <span class="infra-skeleton" aria-hidden="true"></span>
              {:else if catalog.missing(kind) && !data[kind].length}
                <strong class="muted">—</strong>
              {:else}
                <strong>{value}</strong>
              {/if}
            </span>
          </a>
        {/each}
      </div>
    </section>

    <section class="panel cs-panel" aria-labelledby="compute-heading">
      <header class="cs-panel-head"><Cloud size={18}/><h2 id="compute-heading">Compute</h2></header>
      {#if !canViewSystem}
        <p class="cs-empty">Compute host capacity requires infrastructure access.</p>
      {:else if loading('hosts') && !data.hosts.length}
        <p class="cs-empty">{@render loadingText('Loading compute capacity…')}</p>
      {:else if catalog.errors.hosts && !data.hosts.length}
        <p class="cs-empty text-error">{@render unavailable('hosts')}</p>
      {:else if catalog.missing('hosts') && !data.hosts.length}
        <p class="cs-empty">{catalog.missing('hosts')}</p>
      {:else}
        {@render metricList(computeMetrics)}
      {/if}
    </section>

    <section class="panel cs-panel" aria-labelledby="storage-heading">
      <header class="cs-panel-head"><Server size={18}/><h2 id="storage-heading">Storage</h2></header>
      {#if !canViewSystem}
        <p class="cs-empty">Storage capacity requires infrastructure access.</p>
      {:else if loading('storage-pools') && !data['storage-pools'].length}
        <p class="cs-empty">{@render loadingText('Loading storage capacity…')}</p>
      {:else if catalog.errors['storage-pools'] && !data['storage-pools'].length}
        <p class="cs-empty text-error">{@render unavailable('storage-pools')}</p>
      {:else if catalog.missing('storage-pools') && !data['storage-pools'].length}
        <p class="cs-empty">{catalog.missing('storage-pools')}</p>
      {:else}
        {@render metricList(storageMetrics)}
      {/if}
    </section>

    <section class="panel cs-panel" aria-labelledby="network-heading">
      <header class="cs-panel-head"><Network size={18}/><h2 id="network-heading">Network</h2></header>
      {@render metricList(networkMetrics)}
    </section>

    <section class="panel cs-panel" aria-labelledby="alerts-heading">
      <header class="cs-panel-head"><Bell size={18}/><h2 id="alerts-heading">Alerts</h2></header>
      {#if !canViewSystem}
        <p class="cs-empty">Alerts require infrastructure access.</p>
      {:else if loading('alerts') && !data.alerts.length}
        <p class="cs-empty">{@render loadingText('Loading alerts…')}</p>
      {:else if catalog.errors.alerts && !data.alerts.length}
        <p class="cs-empty text-error">{@render unavailable('alerts')}</p>
      {:else if !recentAlerts.length}
        <p class="cs-empty">No alerts reported.</p>
      {:else}
        <ol class="timeline">
          {#each recentAlerts as alert (keyOf(alert))}
            <li class={{ 'is-resolved': alert.state === 'resolved' }} style:--dot={alertTone(alert)}>
              <a class="timeline-link" href={scopedHref('/alerts/' + encodeURIComponent(keyOf(alert)), catalog.scope)}>
                <div class="timeline-meta">
                  <span class="mono">{time(alert.created_at)}</span>
                  <span class="timeline-type">{title(alert.category || 'alert').toUpperCase()}</span>
                  {#if alert.state === 'resolved'}
                    <span class="timeline-state resolved"><Check size={10} aria-hidden="true"/>Resolved</span>
                  {:else if alert.state === 'acknowledged'}
                    <span class="timeline-state ack">Acknowledged</span>
                  {:else}
                    <span class={['timeline-state', alert.severity === 'critical' ? 'critical' : 'open']}>Open</span>
                  {/if}
                </div>
                <div class="timeline-title">{alert.title}</div>
                {#if alert.message}<div class="timeline-message" title={alert.message}>{alert.message}</div>{/if}
              </a>
            </li>
          {/each}
        </ol>
      {/if}
    </section>

    <section class="panel cs-panel" aria-labelledby="events-heading">
      <header class="cs-panel-head"><CalendarClock size={18}/><h2 id="events-heading">Events</h2></header>
      {#if loading('events') && !data.events.length}
        <p class="cs-empty">{@render loadingText('Loading events…')}</p>
      {:else if catalog.errors.events && !data.events.length}
        <p class="cs-empty text-error">{@render unavailable('events')}</p>
      {:else if !recentEvents.length}
        <p class="cs-empty">{catalog.missing('events') || 'No recent audit events in this scope.'}</p>
      {:else}
        <ol class="timeline">
          {#each recentEvents as event (event.id)}
            <li style:--dot={eventTone(event.level)}>
              <a class="timeline-link" href={scopedHref('/events/' + encodeURIComponent(keyOf(event)), { ...catalog.scope, projectID: event.project_id ?? catalog.scope.projectID })}>
                <div class="timeline-meta">
                  <span class="mono">{time(event.created_at)}</span>
                  <span class="timeline-type">{title(event.action).toUpperCase()}</span>
                </div>
                <div class="timeline-actor"><UserRound size={12} aria-hidden="true"/><span>{event.actor_subject}</span></div>
                {#if event.message}<div class="timeline-message" title={event.message}>{event.message}</div>{/if}
              </a>
            </li>
          {/each}
        </ol>
      {/if}
    </section>
  </div>

  {#if checks && !launchBlocked}
    <LaunchReadiness {catalog} {canViewSystem} {checks}/>
  {/if}

  <div class="lower-grid">
    <section class="panel quota-panel" aria-labelledby="project-quota-heading">
      <div class="panel-heading"><h2 id="project-quota-heading">Project quotas</h2><span class="scope-label">{projectLabel}</span></div>
      {#if quota.status === 'ready'}
        <div class="meters quota-meters">
          {#each quota.rows as q (q.resource)}
            {const ratio = $derived(q.limit !== undefined && q.limit > 0 ? Math.round(q.used / q.limit * 100) : undefined)}
            <div class="meter">
              <div class="meter-heading">
                <span>{quotaLabels[q.resource] ?? title(q.resource)}</span>
                <span class="meter-values">
                  <span>
                    <span class="mono text-ink">{fmtQuota(q.resource, q.used)}</span>
                    {#if q.limit !== undefined} / <span class="mono">{fmtQuota(q.resource, q.limit)}</span>{:else} · Unlimited{/if}
                  </span>
                  {#if ratio !== undefined}<span class="mono meter-percent">{ratio}%</span>{/if}
                </span>
              </div>
              {#if ratio !== undefined}<div class="track" aria-hidden="true"><div style:width={Math.min(ratio, 100) + '%'} style:background={ratio >= 90 ? 'var(--danger)' : ratio >= 75 ? 'var(--warning)' : 'var(--meter)'}></div></div>{/if}
            </div>
          {/each}
        </div>
      {:else}
        <div class="empty quota-message" role="status">
          {#if quota.status === 'loading' || (quota.status === 'idle' && !catalog.updated && !catalog.errors.projects)}
            {@render loadingText('Loading project quotas…')}
          {:else if quota.status === 'idle'}
            {catalog.errors.projects ?? 'Select or create a project first.'}
          {:else if quota.status === 'empty'}
            No quota usage reported for this project.
          {:else if quota.status === 'forbidden'}
            You don’t have permission to view quotas for this project.
          {:else if quota.status === 'error'}
            <span class="text-error">Couldn’t load project quotas. {quota.detail}</span>
          {/if}
        </div>
      {/if}
    </section>

    <section class="panel recent-jobs overflow-hidden" aria-labelledby="recent-jobs-heading">
      <div class="panel-heading">
        <div class="row"><h2 id="recent-jobs-heading">Recent jobs</h2><span class="muted" title="Recent operations persisted on the controller for this project."><CircleHelp size={14}/></span></div>
        <a href={scopedHref('/jobs', catalog.scope)} class="link">View all <ArrowRight size={14}/></a>
      </div>
      {#if !data.jobs.length}
        <div class="empty" role="status">
          {#if catalog.errors.jobs}<span class="text-error">Couldn’t load recent jobs. {catalog.errors.jobs}</span>
          {:else if loading('jobs')}{@render loadingText('Loading recent jobs…')}
          {:else if catalog.missing('jobs')}{catalog.missing('jobs')}
          {:else}<span>No recent jobs in this project. <a class="link" href={scopedHref('/jobs', catalog.scope)}>Track a job</a></span>{/if}
        </div>
      {:else}
        {#if catalog.errors.jobs}<p class="error mx-4 mb-3" role="status">Couldn’t refresh recent jobs. Showing the last loaded results. {catalog.errors.jobs}</p>{/if}
        <div class="overflow-auto">
          <table>
            <thead><tr><th>Operation</th><th>Resource</th><th>Status</th><th>Attempts</th><th>Updated</th></tr></thead>
            <tbody>
              {#each data.jobs.slice(0, 5) as job (job.id)}
                <tr>
                  <td><a class="row job-link" href={scopedHref('/jobs/' + encodeURIComponent(keyOf(job)), { projectID: job.project_id })}><span class="job-icon"><MonitorIcon size={15} aria-hidden="true"/></span>{title(job.action)} VM</a></td>
                  <td class="resource">{vmNames.get(job.resource_id) ?? job.resource_id}</td>
                  <td><Badge value={job.status}/></td>
                  <td class="mono text-xs muted">{job.attempts} / {job.max_attempts}</td>
                  <td class="mono text-xs muted">{time(job.updated_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  </div>
</div>

<style>
  .dashboard{container:overview / inline-size;display:grid;gap:18px;grid-template-columns:minmax(0,1fr)}
  .cs-grid{display:grid;gap:18px;grid-template-columns:minmax(0,1fr)}
  .cs-panel{display:flex;flex-direction:column;min-block-size:340px;padding:18px 22px 20px;border-radius:2px;box-shadow:none}
  .cs-panel-head{display:flex;flex-direction:column;align-items:center;gap:7px;margin-bottom:16px;text-align:center}
  .cs-panel-head h2{font-size:16px;font-weight:600;letter-spacing:-.01em}
  .cs-panel-head > :global(svg){color:var(--soft)}
  .infra-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 20px;padding:2px 4px}
  .infra-stat{display:grid;gap:7px;min-width:0;border-radius:4px;padding:2px;color:inherit}
  .infra-stat:hover .infra-label{color:var(--accent)}
  .infra-label{font-size:12px;color:var(--soft);font-weight:450;overflow-wrap:anywhere}
  .infra-value{display:flex;align-items:center;gap:10px;min-height:28px;color:var(--primary);font-size:23px;line-height:1.1;font-weight:500;font-variant-numeric:tabular-nums}
  .infra-value :global(svg){color:var(--primary)}
  .infra-skeleton{width:42px;height:20px;border-radius:4px;background:var(--line)}
  .cs-metrics{display:grid;gap:18px;padding:2px 4px 0}
  .cs-metric{display:grid;gap:6px}
  .cs-metric-label{font-size:12px;font-weight:600;color:var(--soft)}
  .cs-metric-line{display:flex;align-items:center;gap:10px}
  .cs-track{height:6px;flex:1;border-radius:999px;background:var(--line);overflow:hidden}
  .cs-fill{height:100%;border-radius:999px;background:var(--success);transition:width .3s ease}
  .cs-percent{font-size:11px;color:var(--soft);min-width:4.5ch;text-align:right;font-variant-numeric:tabular-nums}
  .cs-metric-detail{font-size:11.5px;color:var(--soft);text-align:center;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
  .cs-empty{display:flex;align-items:center;justify-content:center;flex:1;min-height:180px;padding:12px;color:var(--muted);font-size:12px;text-align:center}
  .timeline{list-style:none;margin:0;padding:0 0 0 4px;display:grid;gap:0;min-width:0;overflow:auto}
  .timeline li{position:relative;min-width:0;padding:0 0 14px 20px;margin-left:5px;border-left:1px solid var(--line)}
  .timeline li:last-child{padding-bottom:0;border-left-color:transparent}
  .timeline li::before{content:'';position:absolute;left:-4px;top:4px;width:7px;height:7px;border-radius:50%;background:var(--dot,var(--accent));box-shadow:0 0 0 3px var(--panel)}
  .timeline-link{display:grid;gap:3px;min-width:0;color:inherit}
  .timeline-link:hover .timeline-title,.timeline-link:hover .timeline-message{color:var(--accent)}
  .timeline-meta{display:flex;flex-wrap:wrap;align-items:center;gap:4px 8px;font-size:11px;color:var(--muted);font-variant-numeric:tabular-nums}
  .timeline-type{color:var(--primary);font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.02em;overflow-wrap:anywhere}
  .timeline-state{display:inline-flex;align-items:center;gap:3px;padding:1px 6px;border-radius:999px;font-size:10px;font-weight:600;line-height:1.4;border:1px solid transparent}
  .timeline-state.resolved{color:var(--success);background:color-mix(in srgb,var(--success) 12%,transparent);border-color:color-mix(in srgb,var(--success) 28%,transparent)}
  .timeline-state.ack{color:var(--accent);background:color-mix(in srgb,var(--accent) 12%,transparent);border-color:color-mix(in srgb,var(--accent) 28%,transparent)}
  .timeline-state.open{color:var(--warning);background:color-mix(in srgb,var(--warning) 12%,transparent);border-color:color-mix(in srgb,var(--warning) 28%,transparent)}
  .timeline-state.critical{color:var(--danger);background:color-mix(in srgb,var(--danger) 12%,transparent);border-color:color-mix(in srgb,var(--danger) 28%,transparent)}
  .timeline li.is-resolved .timeline-title{color:var(--muted)}
  .timeline li.is-resolved .timeline-message{opacity:.8}
  .timeline-title{font-size:12px;font-weight:500;color:var(--fg);overflow-wrap:anywhere}
  .timeline-message{font-size:11.5px;color:var(--muted);overflow-wrap:anywhere;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .timeline-actor{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;color:var(--soft);min-width:0;overflow-wrap:anywhere}
  .lower-grid{display:grid;gap:18px;grid-template-columns:minmax(0,1fr)}
  .panel-heading{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;padding:14px 20px;gap:4px 14px;border-bottom:1px solid var(--line)}
  .scope-label{flex:1 1 12ch;min-width:0;max-width:100%;color:var(--muted);font-size:12px;text-align:right;overflow-wrap:anywhere}
  .first-run{padding:0 21px 8px}
  .first-run li{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 20px;padding:8px 0;border-top:1px solid var(--line)}
  .first-run h3{font-size:13px;font-weight:550}
  .loading-label{display:inline-flex;align-items:center;gap:6px}
  .meters{display:grid;align-content:start;gap:16px;padding:16px 22px 22px}
  .meter{display:grid;grid-template-rows:auto 10px;gap:8px;font-weight:500}
  .meter-heading{display:grid;grid-template-columns:auto minmax(0,1fr);align-items:start;gap:4px 12px;overflow-wrap:anywhere}
  .meter-values{display:flex;justify-content:flex-end;flex-wrap:wrap;align-items:baseline;gap:2px 10px;text-align:right;color:var(--muted);font-size:12px;font-weight:400;min-width:0}
  .meter-percent{min-width:4ch}
  .track{height:10px;background:var(--line);border-radius:2px;mask-image:repeating-linear-gradient(to right,black 0 5px,transparent 5px 7px)}
  .track div{height:100%;background:var(--meter)}
  .empty{display:flex;justify-content:center;align-items:center;min-block-size:145px;color:var(--muted);padding:20px;text-align:center;overflow-wrap:anywhere}
  .quota-message,.quota-meters{min-block-size:180px}
  table{width:100%;white-space:nowrap;text-align:left}
  th,td{padding:10px 21px;border-top:1px solid var(--line)}
  th{font-size:12px;font-weight:490;background:color-mix(in srgb,var(--raised) 65%,transparent);color:var(--muted);padding-block:8px}
  td:last-child,th:last-child{text-align:right}
  tbody tr:hover{background:var(--hover)}
  .job-link:hover,.job-link:focus-visible{color:var(--accent);text-decoration:underline}
  .job-icon{color:var(--muted)}
  .resource{color:var(--soft);max-width:250px;overflow:hidden;text-overflow:ellipsis}

  @container overview (width >= 720px){
    .cs-grid,.lower-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  }
  @container overview (width >= 1020px){
    .cs-grid{grid-template-columns:repeat(3,minmax(0,1fr))}
  }
  @container overview (width < 520px){
    .cs-grid,.lower-grid{gap:12px}
    .cs-panel{padding:16px;min-block-size:0}
    .cs-panel-head{margin-bottom:14px}
    .infra-grid{gap:14px 12px}
    .infra-value{font-size:20px}
    .panel-heading{padding:14px 15px}
    .meters{padding:14px 15px 18px}
  }
  @container overview (width < 300px){
    .infra-grid{grid-template-columns:minmax(0,1fr)}
  }
  .setup-banner{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 18px;border:1px solid var(--line);border-radius:8px;background:var(--surface)}
  .setup-wizard-btn{display:inline-flex;align-items:center;padding:6px 12px;border-radius:6px;background:var(--accent);color:#fff;font-size:12.5px;font-weight:550;text-decoration:none}
</style>
