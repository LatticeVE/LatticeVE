<script lang="ts">
  import { tick, untrack } from 'svelte';
  import { Dialog } from 'bits-ui';
  import { ArrowLeft, ArrowRight, Check, CircleCheck, Download, LoaderCircle, TriangleAlert, X } from '@lucide/svelte';
  import { bytes, keyOf, nameOf, projectKinds, templateState, views, zoneKinds, type Action, type Data, type Kind, type Row, type Scope } from './model';
  import type { Client } from './api';
  import { allNetworkRuleWarning, initialValues, networkDHCP4Default, storagePoolFieldVisible, workflow } from './operationFields';
  import { preview, validationError, vpcCIDROverlapWarning, type InputContext } from './operationInput';
  import { queueVMAction, submit, type Receipt, type Track } from './operations';
  import { scopedHref } from './scopeLinks';
  import Field from './Field.svelte';
  import Copy from './Copy.svelte';
  import { addressPlan } from './vpcAddressing';
  import Badge from './Badge.svelte';

  let { kind, action, rows, prefill, data, scope, client, upload, issuer, close, refresh, track, notify }: {
    kind: Kind;
    action: Action;
    rows: Row[];
    prefill?: Record<string, string>;
    data: Data;
    scope: Scope;
    client: Client;
    upload: (path: string, file: File, onProgress?: (loaded: number, total: number) => void) => Promise<Record<string, unknown>>;
    issuer: string;
    close: () => void;
    refresh: () => void;
    track: Track;
    notify: (message: string) => void;
  } = $props();

  const plan = $derived(workflow(kind, action, rows, scope, prefill));
  const Icon = $derived(views[kind][1]);
  const values = $state(untrack(() => {
    const init = { ...initialValues(plan, action, scope, rows[0], issuer), ...prefill };
    if (kind === 'networks' && action === 'create') {
      if (prefill?.vpc_id) {
        init.topology = 'routed';
        const vpc = data.vpcs.find(v => v.id === init.vpc_id);
        if (vpc && !init.ipv4_cidr) {
          const subnets = data.networks.filter(s => s.vpc_id === vpc.id);
          init.ipv4_cidr = addressPlan(vpc.cidr, subnets).suggestion ?? '';
        }
      } else if (!init.topology) {
        init.topology = 'routed';
      }
      init.dhcp4_enabled = networkDHCP4Default(prefill?.dhcp4_enabled, init.provider_network_id);
      if (init.dhcp6_enabled === undefined || init.dhcp6_enabled === '') init.dhcp6_enabled = 'false';
      if (init.ra_enabled === undefined || init.ra_enabled === '') init.ra_enabled = 'false';
    }
    if (kind === 'storage-pools' && action === 'create' && !init.shared) {
      const backend = init.backend || 'directory';
      init.shared = (backend === 'nfs' || backend === 'ceph') ? 'true' : 'false';
    }
    return init;
  }));
  let dhcp4Touched = $state(false);
  let ipv6Configured = $state(false);
  let step = $state(0);
  let attempted = $state(false);
  let busy = $state(false);
  let error = $state('');
  let file = $state<File>();
  let progress = $state<{ loaded: number; total: number }>();
  let receipt = $state<Receipt>();
  let content: HTMLDivElement;
  const keys = new Map<string, string>();
  const queued = $state<Record<string, boolean>>({});
  const failures = $state<Record<string, string>>({});
  const count = $derived(Object.keys(queued).length);
  const batch = $derived(rows.length > 1 && (action === 'start' || action === 'stop' || action === 'delete') ? action : undefined);
  const current = $derived(plan.steps[step]);
  const last = $derived(step === plan.steps.length - 1);
  const review = $derived(last && step > 0);
  const ruleWarning = $derived(action === 'add-rule' && review ? allNetworkRuleWarning(values) : undefined);
  const vpcOverlapWarning = $derived(kind === 'vpcs' && action === 'create' ? vpcCIDROverlapWarning(values, data.vpcs) : undefined);
  const context: InputContext = $derived({ kind, action, values, data, issuer, row: rows[0], file, confirm: plan.confirm });
  const scopeLabel = $derived.by(() => {
    if (action === 'create-global') return views[kind][0];
    if ((kind === 'members' || kind === 'invites') && scope.memberScope === 'account') {
      return `Account · ${data.accounts.find(row => row.id === scope.accountID)?.name ?? scope.accountID}`;
    }
    if (zoneKinds.includes(kind)) return `Zone · ${data.zones.find(row => row.id === scope.zoneID)?.name ?? scope.zoneID}`;
    if (kind === 'ports' && action === 'create') return `Network · ${data.networks.find(row => row.id === (values.network_id || scope.networkID))?.name ?? (values.network_id || scope.networkID)}`;
    if ((projectKinds.includes(kind) || (['templates', 'instance-types', 'network-profiles'].includes(kind) && scope.projectID && action === 'create')) && scope.projectID) {
      return `Project · ${data.projects.find(row => row.id === scope.projectID)?.name ?? scope.projectID}`;
    }
    return views[kind][0];
  });

  function fieldVisible(field: { key: string }) {
    if ((kind === 'templates' || kind === 'isos') && (action === 'create' || action === 'create-global')) {
      const mode = values.import_source || 'url';
      if (field.key === 'file') return mode === 'file';
      if (field.key === 'source_url' || field.key === 'source_sha256') return mode === 'url';
      if (kind === 'templates' && (field.key === 'firmware' || field.key === 'tpm_enabled')) {
        return (values.format || 'raw') !== 'firecracker_ext4';
      }
    }
    if (kind === 'networks' && action === 'create') {
      const topology = values.topology || 'routed';
      if (field.key === 'vpc_id' && topology === 'l2') return false;
      if (field.key === 'provider_network_id' && (prefill?.vpc_id || topology === 'routed')) return false;
      if (field.key === 'dhcp4_enabled' && !values.ipv4_cidr?.trim() && !!values.ipv6_prefix?.trim()) return false;
      if ((field.key === 'dhcp6_enabled' || field.key === 'ra_enabled') && !values.ipv6_prefix?.trim()) return false;
    }
    if (kind === 'storage-pools' && action === 'create') {
      return storagePoolFieldVisible(field.key, values.backend || 'directory');
    }
    if (kind === 'vm-snapshots' && action === 'create' && (field.key === 'quiesce' || field.key === 'include_memory')) {
      const vm = data.vms.find(v => v.id === values.vm_id);
      if (vm?.runtime === 'firecracker') return false;
    }
    return true;
  }

  function change(key: string, value: string) {
    if (values[key] === value) return;
    values[key] = value;
    if (key === 'owner_type') values.owner_id = '';
    if (kind === 'storage-pools' && action === 'create' && key === 'backend') {
      values.shared = (value === 'nfs' || value === 'ceph') ? 'true' : 'false';
      for (const k of ['path', 'server', 'export_path', 'mount_options', 'volume_group', 'thin_pool', 'monitors', 'ceph_pool', 'ceph_user', 'secret_uuid', 'ceph_secret']) {
        if (!storagePoolFieldVisible(k, value)) values[k] = '';
      }
    }
    if (kind === 'vm-snapshots' && action === 'create' && key === 'vm_id') {
      const vm = data.vms.find(v => v.id === value);
      if (vm?.runtime === 'firecracker') {
        values.quiesce = 'false';
        values.include_memory = 'false';
      }
    }
    if ((kind === 'templates' || kind === 'isos') && (action === 'create' || action === 'create-global') && key === 'import_source') {
      if (value === 'file') {
        values.source_url = '';
        values.source_sha256 = '';
      } else {
        file = undefined;
      }
    }
    if (kind === 'templates' && (action === 'create' || action === 'create-global') && key === 'format' && value === 'firecracker_ext4') {
      values.firmware = 'bios';
      values.tpm_enabled = 'false';
    }
    if (kind === 'networks' && action === 'create') {
      if (key === 'dhcp4_enabled') dhcp4Touched = true;
      if (key === 'topology') {
        if (value === 'l2') {
          values.vpc_id = '';
          if (!dhcp4Touched) values.dhcp4_enabled = values.provider_network_id ? 'false' : 'true';
        }
        if (value === 'routed') {
          values.provider_network_id = '';
          if (!dhcp4Touched) values.dhcp4_enabled = 'true';
        }
      }
      if (key === 'provider_network_id' && !dhcp4Touched) {
        values.dhcp4_enabled = value ? 'false' : 'true';
      }
      if (key === 'ipv4_cidr' && !value.trim()) {
        values.dhcp4_enabled = 'false';
      }
      if (key === 'ipv6_prefix') {
        if (!value.trim()) {
          values.dhcp6_enabled = 'false';
          values.ra_enabled = 'false';
          ipv6Configured = false;
        } else if (!ipv6Configured) {
          ipv6Configured = true;
          values.ra_enabled = (values.topology || 'routed') === 'routed' ? 'true' : 'false';
          values.dhcp6_enabled = values.provider_network_id ? 'false' : 'true';
        }
      }
    }
    if (kind === 'networks' && action === 'create' && key === 'vpc_id' && value && !values.ipv4_cidr) {
      const vpc = data.vpcs.find(v => v.id === value);
      if (vpc) {
        const subnets = data.networks.filter(s => s.vpc_id === vpc.id);
        values.ipv4_cidr = addressPlan(vpc.cidr, subnets).suggestion ?? '';
      }
    }
    if (key === 'zone_id') {
      values.provider_network_id = '';
      values.external_provider_network_id = '';
      values.vpc_id = '';
      values.vpc_a_id = '';
      values.vpc_b_id = '';
    }
    if (action === 'create') keys.clear();
    error = '';
  }

  // Retries of the same intent reuse the key, including failures with no response.
  function requestKey(id: string) {
    let key = keys.get(id);
    if (!key) {
      key = crypto.getRandomValues(new Uint32Array(4)).join('-');
      keys.set(id, key);
    }
    return key;
  }

  function focusEditor() {
    const field = content?.querySelector<HTMLElement>('[aria-invalid="true"], input:not([readonly]), textarea, select:not([disabled])');
    (field ?? content)?.focus();
  }

  async function go(index: number, invalid = false) {
    error = '';
    step = index;
    attempted = invalid;
    await tick();
    content.scrollTop = 0;
    if (invalid) content.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
    else focusEditor();
  }

  function message(err: unknown) {
    return err instanceof Error ? err.message : String(err);
  }

  async function showReceipt(result: Receipt) {
    receipt = result;
    await tick();
    content.scrollTop = 0;
    content.focus();
  }

  async function run() {
    if (busy || receipt) return;
    // Revalidate earlier steps on submit: a poll can change catalog availability.
    for (let index = last ? 0 : step; index <= step; index++) {
      if (plan.steps[index].fields.filter(fieldVisible).some(field => validationError(field, context))) {
        await go(index, true);
        return;
      }
    }
    if (!last) {
      await go(step + 1);
      return;
    }
    busy = true;
    error = '';
    try {
      if (batch) {
        const previous = count;
        for (const row of rows) {
          const id = keyOf(row);
          if (queued[id]) continue;
          delete failures[id];
          try {
            if (batch === 'delete') {
              await submit({
                ...context, row, client, upload, scope, track,
                requestKey: () => requestKey(id)
              });
            } else {
              await queueVMAction(client, scope.projectID, row.id, batch, requestKey(id), track);
            }
            queued[id] = true;
          } catch (err) {
            failures[id] = message(err);
          }
        }
        if (count > previous || Object.keys(failures).length > 0) refresh();
        if (count < rows.length) {
          error = batch === 'delete'
            ? `${count} of ${rows.length} items deleted. Retry attempts only the failed items.`
            : `${count} of ${rows.length} jobs queued. Retry submits only the failed requests.`;
          return;
        }
        if (batch === 'delete' && kind !== 'vms') {
          notify(`Deleted ${count} ${views[kind][0].toLowerCase()}`);
          close();
          return;
        }
        await showReceipt({
          title: `${count} VM ${batch} jobs queued`,
          description: 'The controller accepted all requests. Follow their progress in Jobs.',
          link: { label: 'View jobs', href: scopedHref('/jobs', scope) }
        });
        return;
      }
      const row = rows[0];
      const result = await submit({
        ...context, client, upload, scope, track,
        onProgress: (loaded, total) => { progress = { loaded, total }; },
        requestKey: () => requestKey(row ? keyOf(row) : 'create')
      });
      if (action !== 'track' && action !== 'kubeconfig' && kind !== 'jobs') refresh();
      if (typeof result === 'string') {
        notify(result);
        close();
      } else {
        await showReceipt(result);
      }
    } catch (err) {
      if (action !== 'track' && action !== 'kubeconfig' && kind !== 'jobs') refresh();
      error = message(err);
    } finally {
      busy = false;
      progress = undefined;
    }
  }
</script>

<Dialog.Root open={true} onOpenChange={open => { if (!open) close(); }}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay operation-overlay" />
    <Dialog.Content class="floating operation-modal"
      escapeKeydownBehavior={busy || receipt ? 'ignore' : 'close'}
      interactOutsideBehavior={busy || receipt ? 'ignore' : 'close'}
      onOpenAutoFocus={event => { event.preventDefault(); focusEditor(); }}>
      <header>
        <div class="row context muted">
          {#if receipt}<CircleCheck class="success-mark" size={16} />{:else}<Icon size={16} />{/if}
          <span>{scopeLabel}</span>
          <div class="spacer"></div>
          {#if !receipt}<button type="button" class="icon" aria-label="Close" disabled={busy} onclick={close}><X size={17} /></button>{/if}
        </div>
        <Dialog.Title class="operation-heading">{receipt?.title ?? plan.title}</Dialog.Title>
        <Dialog.Description class="muted operation-description">{receipt?.description ?? plan.description}</Dialog.Description>
      </header>
      {#if plan.steps.length > 1 && !receipt}
        <ol aria-label="Steps">
          {#each plan.steps as s, index}
            <li aria-current={step === index ? 'step' : undefined} class={{complete:index < step}}>
              <button type="button" disabled={busy || index >= step} onclick={() => go(index)}>
                <span class="marker mono">{#if index < step}<Check size={12} />{:else}{index + 1}{/if}</span>
                {s.name}
              </button>
            </li>
          {/each}
        </ol>
      {/if}
      <form novalidate autocomplete="off" aria-busy={busy} onsubmit={event => { event.preventDefault(); void run(); }}>
        <div class="body" tabindex="-1" bind:this={content}>
          {#if receipt}
            {#if receipt.fields}
              <div class="stack">
                {#each Object.entries(receipt.fields) as [label, value]}
                  <div>
                    <div class="label mb-1">{label}</div>
                    <div class="receipt row">
                      {#if value.includes('\n')}
                        <pre class="mono text-xs flex-1 overflow-x-auto whitespace-pre-wrap break-all m-0">{value}</pre>
                      {:else}
                        <code>{value}</code>
                      {/if}
                      <Copy {value} />
                    </div>
                  </div>
                {/each}
              </div>
            {/if}
            {#if receipt.download}
              {const dl = $derived(receipt.download)}
              <div class="row flex-wrap gap-3 pt-1">
                <button type="button" class="btn primary" onclick={() => {
                  const link = document.createElement('a');
                  link.href = URL.createObjectURL(new Blob([dl.content], { type: dl.mime ?? 'text/plain' }));
                  link.download = dl.filename;
                  link.click();
                  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
                }}><Download size={14}/>{dl.label ?? dl.filename}</button>
                <span class="text-xs muted">Run <code class="mono">chmod 600 {dl.filename}</code> before using with <code class="mono">ssh -i</code>.</span>
              </div>
            {/if}
          {:else}
            {#if rows.length}
              <ul class="targets panel">
                {#each rows as row (keyOf(row))}
                  {const id = $derived(keyOf(row))}
                  <li>
                    <div class="row">
                      <strong>{nameOf(row)}</strong><div class="spacer"></div>
                      {#if queued[id]}<Badge value="queued" />
                      {:else if row.state}<Badge value={kind === 'templates' || kind === 'isos' ? templateState(row) : row.state} />{/if}
                    </div>
                    {#if nameOf(row) !== id}<div class="muted mono text-xs">{id}</div>{/if}
                    {#if row.issuer}<div class="muted text-xs">{row.issuer} · {row.principal_type}</div>{/if}
                    {#if failures[id]}<div class="failed">{failures[id]}</div>{/if}
                  </li>
                {/each}
              </ul>
            {/if}
            {#if plan.warning}
              <div class={['warning', {destructive:plan.danger}]}>
                <TriangleAlert size={16} />{plan.warning}
              </div>
            {/if}
            {#if ruleWarning}
              <div class="warning" role="alert"><TriangleAlert size={16} />{ruleWarning}</div>
            {/if}
            {#if vpcOverlapWarning}
              <div class="warning" role="status"><TriangleAlert size={16} />{vpcOverlapWarning}</div>
            {/if}
            {#if plan.confirm}
              <div class="confirmation">Type <code>{plan.confirm}</code> to continue.</div>
            {/if}
            {#if progress && progress.total > 0}
              {const pct = $derived(Math.min(100, Math.round(progress.loaded / progress.total * 100)))}
              <div class="stack" role="status" aria-live="polite">
                <div class="row text-xs"><span class="muted">Uploading image…</span><span class="spacer"></span><span class="mono">{bytes(progress.loaded)} / {bytes(progress.total)} ({pct}%)</span></div>
                <div class="h-2 rounded bg-[var(--line)] overflow-hidden"><div class="h-full bg-[var(--accent)] transition-[width]" style:width={pct + '%'}></div></div>
              </div>
            {/if}
            {#if review}
              {#each plan.steps.slice(0, -1) as section, index}
                <section>
                  <div class="row mb-2">
                    <h3>{section.name}</h3><div class="spacer"></div>
                    <button type="button" class="link" disabled={busy} aria-label={`Edit ${section.name}`} onclick={() => go(index)}>Edit</button>
                  </div>
                  <dl>
                    {#each section.fields.filter(fieldVisible) as field}
                      <div>
                        <dt class="muted">{field.label}</dt>
                        <dd>{preview(field, kind, data, values, file)}</dd>
                      </div>
                    {/each}
                  </dl>
                </section>
              {/each}
            {:else if current.fields.length}
              <fieldset disabled={busy} aria-label={current.name}>
                {#each current.fields.filter(fieldVisible) as field (field.key)}
                  <Field {field} ctx={context} {attempted} {change} chooseFile={value => { file = value; error = ''; }} />
                {/each}
              </fieldset>
            {/if}
          {/if}
        </div>
        {#if error}<div role="alert" class="error">{error}</div>{/if}
        <footer class="row">
          {#if receipt}
            <div class="spacer"></div>
            <button type="button" class={['btn', {primary: !receipt.link}]} onclick={close}>{receipt.secret ? 'I’ve saved the token' : 'Done'}</button>
            {#if receipt.link}
              <a class="btn primary" href={receipt.link.href} onclick={close}>{receipt.link.label} <ArrowRight size={14} /></a>
            {/if}
          {:else}
            {#if step > 0}
              <button type="button" class="btn back" disabled={busy} onclick={() => go(step - 1)}><ArrowLeft size={14} /> Back</button>
            {/if}
            <div class="spacer"></div>
            <button type="button" class="btn" disabled={busy} onclick={close}>Cancel</button>
            <button type="submit" class={['btn', plan.danger ? 'danger' : 'primary']} disabled={busy || (!!plan.confirm && values.confirm !== plan.confirm)}>
              {#if busy}
                <LoaderCircle class="animate-spin" size={15} />
                {batch ? `${count} / ${rows.length} ${batch === 'delete' ? 'deleted' : 'queued'}` : action === 'import' ? 'Uploading…' : 'Submitting…'}
              {:else if !last}Continue <ArrowRight size={14} />
              {:else if batch && error}Retry failed
              {:else}{plan.title}{/if}
            </button>
          {/if}
        </footer>
      </form>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<style>
  :global(.operation-overlay) { z-index: 90; }
  :global(.operation-modal) {
    --gutter: 22px;
    position: fixed; z-index: 91; top: 50%; left: 50%; transform: translate(-50%, -50%);
    width: min(552px, calc(100vw - 24px)); max-height: calc(100dvh - 32px);
    display: flex; flex-direction: column; overflow: hidden; outline: none;
  }
  header { padding: 13px var(--gutter) 0; }
  .context { min-height: 32px; font-size: 12px; font-weight: 520; }
  .context span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .context .icon { margin-right: -7px; flex-shrink: 0; }
  :global(.operation-modal .success-mark) { color: var(--success); }
  :global(.operation-heading) { margin: 5px 0; font-size: 20px; letter-spacing: -.025em; }
  :global(.operation-description) { font-size: 12.5px; line-height: 1.5; }
  ol { display: flex; flex-wrap: wrap; gap: 4px 18px; border-bottom: 1px solid var(--line); margin: 12px var(--gutter) 0; }
  ol button { display: flex; align-items: center; gap: 7px; padding: 8px 0 11px; font-size: 12px; font-weight: 520; color: var(--muted); }
  ol button:disabled { opacity: 1; cursor: default; }
  .marker { display: grid; place-items: center; font-size: 11px; border: 1px solid var(--border-strong); border-radius: 50%; width: 19px; height: 19px; }
  li[aria-current] button { color: var(--fg); box-shadow: 0 1px var(--accent); }
  li[aria-current] .marker { background: var(--primary); color: white; border-color: transparent; }
  .complete .marker { background: var(--active); color: var(--accent); border-color: transparent; }
  .complete button:hover { color: var(--fg); }
  form { display: flex; flex-direction: column; min-height: 0; }
  .body { overflow-y: auto; padding: 20px var(--gutter) 22px; outline: none; overscroll-behavior: contain; }
  .body > * + * { margin-top: 16px; }
  fieldset { display: grid; grid-template-columns: 1fr 1fr; align-items: start; gap: 14px 16px; }
  .targets { max-height: 28dvh; overflow: auto; }
  .targets li { padding: 9px 12px; overflow-wrap: anywhere; }
  .targets li + li { border-top: 1px solid var(--line); }
  strong, h3 { font-weight: 580; }
  .failed { color: var(--danger); margin-top: 4px; }
  .warning { display: flex; gap: 9px; padding: 11px 12px; border-radius: 7px; font-size: 12.5px; line-height: 1.5; color: var(--warning); background: color-mix(in srgb, currentColor 8%, transparent); }
  .warning :global(svg) { margin-top: 2px; }
  .destructive { color: var(--danger); }
  .confirmation code, .receipt code { overflow-wrap: anywhere; user-select: all; font-size: 12px; }
  .confirmation code { color: var(--fg); background: var(--raised); padding: 2px 5px; border-radius: 4px; white-space: pre-wrap; }
  .receipt { justify-content: space-between; border: 1px solid var(--line); background: var(--bg); padding: 6px 10px; border-radius: 6px; }
  section + section { border-top: 1px solid var(--line); padding-top: 12px; }
  dl > div { display: grid; grid-template-columns: 36% 1fr; gap: 12px; padding: 3px 0; font-size: 12.5px; }
  dd { text-align: right; overflow-wrap: anywhere; }
  .error { margin: 0 var(--gutter) 14px; max-height: 20dvh; overflow-y: auto; }
  footer { flex-shrink: 0; padding: 15px var(--gutter); border-top: 1px solid var(--line); background: var(--side); }
  .back { background: transparent; border-color: transparent; padding-left: 0; }
  @media (max-width: 500px) {
    :global(.operation-modal) { --gutter: 15px; }
    ol { column-gap: 11px; }
    ol button { font-size: 11px; gap: 4px; }
    .marker { width: 16px; height: 16px; }
    footer { flex-wrap: wrap; }
    footer .btn { padding: 0 9px; font-size: 12px; }
  }
</style>
