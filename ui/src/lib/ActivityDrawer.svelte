<script lang="ts">
  import { Activity, ArrowRight, Bell, CircleAlert, X } from '@lucide/svelte';
  import { Dialog } from 'bits-ui';
  import Badge from './Badge.svelte';
  import type { Catalog } from './catalog.svelte';
  import { keyOf, time, title, type Row } from './model';
  import { scopedHref } from './scopeLinks';

  let { open = $bindable(false), catalog, canViewSystem = true }: {
    open?: boolean;
    catalog: Catalog;
    canViewSystem?: boolean;
  } = $props();

  const activeJob = (job: Row) => job.status === 'queued' || job.status === 'running';
  const jobs = $derived(
    [...catalog.data.jobs]
      .sort((a, b) => Number(activeJob(b)) - Number(activeJob(a)) || b.updated_at.localeCompare(a.updated_at))
      .slice(0, 6)
  );
  const activeJobs = $derived(catalog.data.jobs.filter(activeJob).length);
  const openAlerts = $derived(catalog.data.alerts.filter(alert => alert.state === 'open').slice(0, 6));
  const openAlertCount = $derived(catalog.data.alerts.filter(alert => alert.state === 'open').length);
</script>

<Dialog.Root bind:open>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content class="activity-drawer" aria-describedby="activity-drawer-description">
      <header class="drawer-head">
        <div class="row">
          <span class="drawer-icon"><Bell size={17}/></span>
          <div>
            <Dialog.Title class="drawer-title">Activity</Dialog.Title>
            <Dialog.Description id="activity-drawer-description" class="text-xs muted">Active jobs and open alerts for the selected project.</Dialog.Description>
          </div>
        </div>
        <button class="icon" type="button" aria-label="Close activity" onclick={() => open = false}><X size={18}/></button>
      </header>

      <div class="drawer-body">
        <section aria-labelledby="drawer-jobs-heading">
          <div class="section-head">
            <h2 id="drawer-jobs-heading">Jobs</h2>
            {#if activeJobs}<span class="count active-count">{activeJobs} active</span>{/if}
            <span class="spacer"></span>
            <a class="link" href={scopedHref('/jobs', catalog.scope)} onclick={() => open = false}>View all <ArrowRight size={13}/></a>
          </div>
          {#if jobs.length}
            <ul class="activity-list">
              {#each jobs as job (keyOf(job))}
                <li>
                  <a class="activity-row" href={scopedHref('/jobs/' + encodeURIComponent(keyOf(job)), { ...catalog.scope, projectID: job.project_id ?? catalog.scope.projectID })} onclick={() => open = false}>
                    <span class="activity-copy">
                      <span class="row"><Activity size={14} class="muted"/><span class="font-medium">{title(job.action)} {job.resource_type}</span></span>
                      <span class="text-xs muted mono">{time(job.updated_at)}</span>
                    </span>
                    <Badge value={job.status}/>
                  </a>
                </li>
              {/each}
            </ul>
          {:else}
            <p class="drawer-empty">No recent jobs in this project.</p>
          {/if}
        </section>

        {#if canViewSystem}
          <section aria-labelledby="drawer-alerts-heading">
            <div class="section-head">
              <h2 id="drawer-alerts-heading">Open alerts</h2>
              {#if openAlertCount}<span class="count warn-count">{openAlertCount}</span>{/if}
              <span class="spacer"></span>
              <a class="link" href={scopedHref('/alerts', catalog.scope)} onclick={() => open = false}>View all <ArrowRight size={13}/></a>
            </div>
            {#if openAlerts.length}
              <ul class="activity-list">
                {#each openAlerts as alert (keyOf(alert))}
                  <li>
                    <a class="activity-row" href={scopedHref('/alerts/' + encodeURIComponent(keyOf(alert)), catalog.scope)} onclick={() => open = false}>
                      <span class="activity-copy">
                        <span class="row"><CircleAlert size={14} class="muted"/><span class="font-medium">{alert.title}</span></span>
                        <span class="text-xs muted">{alert.category} · <span class="mono">{time(alert.created_at)}</span></span>
                      </span>
                      <Badge value={alert.severity}/>
                    </a>
                  </li>
                {/each}
              </ul>
            {:else}
              <p class="drawer-empty">No open alerts.</p>
            {/if}
          </section>
        {/if}
      </div>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<style>
  :global(.activity-drawer) {
    position: fixed;
    inset: 0 0 0 auto;
    width: min(420px, 100vw);
    z-index: 70;
    display: flex;
    flex-direction: column;
    background: var(--cs-bg-elevated, var(--panel));
    border-left: 1px solid var(--line);
    box-shadow: var(--cs-shadow-drawer);
    outline: none;
  }
  .drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    min-height: var(--cs-header-height, 60px);
    padding: 12px 16px 12px 20px;
    border-bottom: 1px solid var(--line);
    background: var(--header-bg);
    flex: none;
  }
  .drawer-icon {
    width: 32px;
    height: 32px;
    border-radius: 8px;
    display: grid;
    place-items: center;
    flex: none;
    color: var(--accent);
    background: var(--active);
  }
  :global(.drawer-title) { font-size: 16px; font-weight: 600; letter-spacing: -.01em; }
  .drawer-body { padding: 16px 20px 28px; overflow-y: auto; display: grid; gap: 24px; align-content: start; }
  .section-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
  .section-head h2 { font-size: 13px; font-weight: 600; color: var(--soft); }
  .count { border-radius: 999px; padding: 0 7px; line-height: 18px; font-size: 11px; font-weight: 600; }
  .active-count { background: var(--active); color: var(--accent); }
  .warn-count { background: color-mix(in srgb, var(--warning) 16%, transparent); color: var(--warning); }
  .activity-list { display: grid; gap: 1px; margin: 0; padding: 0; list-style: none; border: 1px solid var(--line); border-radius: var(--cs-radius-panel); overflow: hidden; background: var(--line); }
  .activity-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; background: var(--panel); min-height: 54px; }
  .activity-row:hover { background: var(--hover); }
  .activity-copy { display: grid; gap: 2px; min-width: 0; }
  .activity-copy .row { min-width: 0; }
  .activity-copy .font-medium { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .drawer-empty { margin: 0; padding: 18px 12px; border: 1px dashed var(--line); border-radius: var(--cs-radius-panel); color: var(--muted); font-size: 12px; text-align: center; }
  @media (max-width: 520px) {
    .drawer-head { padding-inline: 14px 10px; }
    .drawer-body { padding-inline: 14px; }
  }
</style>
