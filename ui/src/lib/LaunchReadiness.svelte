<script module lang="ts">
  import type { Catalog } from './catalog.svelte';
  import type { Kind } from './model';
  import { scopedHref } from './scopeLinks';

  type Result = { state: 'Ready' | 'Action needed' | 'Optional' | 'Checking' | 'Needs image' | 'Unavailable'; detail: string; href?: string; action?: string };
  type Check = Result & { label: string };

  export function launchChecks(catalog: Catalog, canViewSystem: boolean): Check[] {
    const { data, scope, busy, errors, stale } = catalog;
    const results: Check[] = [];
    const href = (kind: Kind, id?: string) => scopedHref(`/${kind}${id ? '/' + encodeURIComponent(id) : ''}`, scope);
    function check(label: string, kind: Kind, inspect: () => Result) {
      if (errors[kind] || stale[kind]) {
        results.push({ label, state: 'Unavailable', detail: 'Could not verify the current inventory.', href: href(kind), action: 'Open inventory' });
      } else if (busy[kind] !== false && !data[kind].length) {
        results.push({ label, state: 'Checking', detail: 'Loading inventory…' });
      } else {
        results.push({ label, ...inspect() });
      }
    }

    if (canViewSystem) {
      const zoneProblem = catalog.scopeProblem('zones');
      if (zoneProblem) {
        results.push({ label: 'Infrastructure zone', state: catalog.errors.zones ? 'Unavailable' : 'Action needed', detail: zoneProblem, href: href('zones'), action: 'View zones' });
      } else {
        check('Compute host', 'hosts', () => data.hosts.some(host => host.state === 'enabled' && host.kvm_available)
          ? { state: 'Ready', detail: 'An enabled KVM host reports to the controller.' }
          : { state: 'Action needed', detail: 'Join a host and wait for it to report usable KVM.', href: href('hosts'), action: 'View hosts' });
        check('Storage pool', 'storage-pools', () => data['storage-pools'].some(pool => pool.state === 'enabled' && pool.available_bytes > 0)
          ? { state: 'Ready', detail: 'An enabled pool reports available space.' }
          : { state: 'Action needed', detail: 'Register a pool and wait for an agent to report available space.', href: href('storage-pools'), action: 'View storage pools' });
      }
    }

    let readyImages: typeof data.templates | undefined;
    check('Boot image', 'templates', () => {
      readyImages = data.templates.filter(template => template.state === 'ready' && template.raw_size_bytes > 0);
      if (readyImages.length) return { state: 'Ready', detail: 'A verified boot image is visible to this project.' };
      const pending = data.templates.find(template => template.state === 'preparing');
      return pending
        ? { state: 'Action needed', detail: 'Import and verify the disk image for a registered template.', href: href('templates', pending.id), action: 'Open template' }
        : { state: 'Action needed', detail: 'Register a template and import its image.', href: href('templates'), action: 'View templates' };
    });
    check('Instance type', 'instance-types', () => {
      const enabled = data['instance-types'].filter(offering => offering.state === 'enabled');
      if (!enabled.length) return { state: 'Action needed', detail: 'Create or enable an instance type.', href: href('instance-types'), action: 'View instance types' };
      const images = readyImages;
      if (!images?.length) return { state: 'Needs image', detail: 'An enabled instance type exists. Add a verified image to check the fit.' };
      const fits = enabled.some(offering => images.some(template =>
        offering.cpus >= template.minimum_cpus && offering.memory_bytes >= template.minimum_memory_bytes &&
        offering.root_disk_bytes >= template.raw_size_bytes && offering.root_disk_bytes % 512 === 0));
      return fits
        ? { state: 'Ready', detail: 'An enabled instance type meets an available image’s CPU, memory, and disk requirements.' }
        : { state: 'Action needed', detail: 'No enabled instance type fits a verified image. Review CPU, memory, and disk size.', href: href('instance-types'), action: 'View instance types' };
    });
    check('Project network', 'networks', () => data.networks.some(network => network.state === 'ready' && (!scope.zoneID || network.zone_id === scope.zoneID))
      ? { state: 'Ready', detail: 'A ready network is available in this context.' }
      : { state: 'Optional', detail: 'No ready network in this context. Create one if the instance needs connectivity.', href: href('networks'), action: 'View networks' });
    return results;
  }
</script>

<script lang="ts">
  import { ArrowRight } from '@lucide/svelte';

  let { catalog, canViewSystem, checks }: { catalog: Catalog; canViewSystem: boolean; checks: Check[] } = $props();
</script>

<section class="panel launch-panel" aria-labelledby="launch-readiness-title">
  <header>
    <h2 id="launch-readiness-title">Launch readiness</h2>
    <p class="muted">Checks for {catalog.project?.name ?? 'this project'}{#if canViewSystem && catalog.zone}{' in '}{catalog.zone.name}{/if}. The controller verifies placement and capacity when scheduling.</p>
    {#if !canViewSystem}<p class="muted">Host and storage checks require infrastructure access.</p>{/if}
  </header>
  <ul>
    {#each checks as item (item.label)}
      <li>
        <div class="check-description">
          <h3>{item.label} <span class={['check-state', {ready:item.state === 'Ready'}]}>{item.state}</span></h3>
          <p class="muted">{item.detail}</p>
        </div>
        {#if item.href}<a class="btn small" href={item.href}>{item.action}<ArrowRight size={14} aria-hidden="true"/></a>{/if}
      </li>
    {/each}
  </ul>
</section>

<style>
  .launch-panel{padding:16px clamp(14px,2.5cqi,21px) 8px;overflow-wrap:anywhere}
  header{margin-bottom:10px}
  p{font-size:12px;margin-top:3px}
  li{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 18px;padding:9px 0;border-top:1px solid var(--line)}
  .check-description{flex:1 1 16rem;min-width:0}
  h3{display:flex;align-items:center;flex-wrap:wrap;gap:4px 8px;font-size:13px;font-weight:550}
  .check-state{color:var(--muted);font-size:12px;font-weight:400}
  .check-state.ready{color:var(--success)}
</style>
