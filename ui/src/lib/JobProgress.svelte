<script lang="ts">
  import { time, type Row } from './model';

  let { job }: { job: Row } = $props();

  let now = $state(Date.now());
  const finished = $derived(job.status === 'succeeded' || job.status === 'failed');
  const retryAt = $derived(job.status === 'queued' ? job.retry_at : undefined);
  const phase = $derived.by(() => {
    switch (job.status) {
      case 'queued': return retryAt ? 'Waiting for automatic retry' : 'Waiting for an executor';
      case 'running': return 'Attempt in progress';
      case 'succeeded': return 'Completed';
      case 'failed': return 'Failed';
      default: return 'Status unavailable';
    }
  });
  const elapsed = $derived(duration(Date.parse(job.created_at), finished ? Date.parse(job.updated_at) : now));
  const reason = $derived(job.failure_reason ?? (job.status === 'failed' ? 'No public failure details are available.' : ''));
  const nextStep = $derived.by(() => {
    if (retryAt) return 'The next attempt can begin at or after this time when an executor is available.';
    if (job.status !== 'failed') return '';
    switch (job.failure_category) {
      case 'lease_expired': return 'Ask your cloud administrator to check host availability using this job ID.';
      case 'configuration': return 'Ask your cloud administrator to check the host runtime configuration using this job ID.';
      case 'template': return 'Check that the template is ready. Ask your cloud administrator to verify it using this job ID.';
      default: return 'Check the VM’s current state and share this job ID with your cloud administrator.';
    }
  });

  $effect(() => {
    if (finished) return;
    now = Date.now();
    const timer = setInterval(() => { now = Date.now(); }, 1000);
    return () => clearInterval(timer);
  });

  function duration(start: number, end: number) {
    if (!Number.isFinite(start) || !Number.isFinite(end)) return '—';
    const seconds = Math.max(0, Math.floor((end - start) / 1000));
    if (seconds >= 86400) return `${Math.floor(seconds / 86400)}d ${Math.floor(seconds / 3600) % 24}h`;
    if (seconds >= 3600) return `${Math.floor(seconds / 3600)}h ${Math.floor(seconds / 60) % 60}m`;
    if (seconds >= 60) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
    return `${seconds}s`;
  }
</script>

<section class="job-progress" aria-label="Job progress">
  <h2 class="label">Job progress</h2>
  <p class="phase" aria-live="polite">{phase}</p>
  <dl>
    <div><dt class="muted">Elapsed</dt><dd class="mono">{elapsed}</dd></div>
    <div><dt class="muted">Attempts started</dt><dd class="mono">{job.attempts} / {job.max_attempts}</dd></div>
    {#if finished}
      <div><dt class="muted">Finished</dt><dd><time datetime={job.updated_at}>{time(job.updated_at)}</time></dd></div>
    {/if}
    {#if retryAt}
      <div><dt class="muted">Next retry eligible at</dt><dd><time datetime={retryAt}>{time(retryAt)}</time></dd></div>
    {/if}
  </dl>
  {#if reason || nextStep}
    <div class={['guidance', { failed: job.status === 'failed' }]}>
      {#if reason}<p><strong>{job.status === 'failed' ? 'Failure' : 'Last attempt'}:</strong> {reason}</p>{/if}
      {#if nextStep}<p><strong>Next step:</strong> {nextStep}</p>{/if}
    </div>
  {/if}
</section>

<style>
  .job-progress { display: grid; gap: 10px; margin-bottom: 20px; padding-bottom: 20px; border-bottom: 1px solid var(--line); }
  .phase { font-weight: 600; }
  dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 9rem), 1fr)); gap: 12px 18px; font-size: 12.5px; }
  dd { margin-top: 4px; }
  .guidance { display: grid; gap: 5px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 7px; background: var(--bg); font-size: 12.5px; line-height: 1.5; }
  .guidance.failed { border-color: color-mix(in srgb, var(--danger) 40%, var(--line)); }
</style>
