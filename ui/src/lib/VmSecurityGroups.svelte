<script lang="ts">
  import { Plus, Shield, Trash2 } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import { message, type Catalog } from './catalog.svelte';
  import type { Kind, Row } from './model';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type Port = components['schemas']['Port'];
  type SecurityGroup = components['schemas']['SecurityGroup'];
  type SecurityGroupRule = components['schemas']['SecurityGroupRule'];

  let {
    vm,
    ports,
    portsLoading = false,
    portsError = '',
    catalog,
    client,
    refreshTick = 0,
    mutationBlocked,
    resourceHref,
    notify,
    onChanged
  }: {
    vm: Row;
    ports: Port[] | undefined;
    portsLoading?: boolean;
    portsError?: string;
    catalog: Catalog;
    client: Client;
    refreshTick?: number;
    mutationBlocked?: string;
    resourceHref: (target: Kind, id: string, resource?: Row) => string;
    notify: (msg: string) => void;
    onChanged: () => void;
  } = $props();

  let sgDetails = $state<Record<string, SecurityGroup>>({});
  let sgLoading = $state(false);
  let sgError = $state('');
  let busy = $state(false);
  let selectedPortID = $state('');
  let selectedSGID = $state('');
  let fetchSeq = 0;

  const projectSGs = $derived((catalog.data['security-groups'] ?? []).filter(s => s.project_id === vm.project_id));

  $effect(() => {
    refreshTick;
    const projectID = vm.project_id;
    const ids = projectSGs.map(s => s.id);
    if (!ids.length) {
      sgDetails = {};
      sgLoading = false;
      sgError = '';
      return;
    }
    const seq = ++fetchSeq;
    sgLoading = true;
    sgError = '';
    Promise.allSettled(
      ids.map(async securityGroupID => {
        const res = await unwrap(client.GET('/api/v1/projects/{projectID}/security-groups/{securityGroupID}', {
          params: { path: { projectID, securityGroupID } }
        }));
        return [securityGroupID, res.security_group] as const;
      })
    ).then(results => {
      if (seq !== fetchSeq) return;
      const next: Record<string, SecurityGroup> = {};
      let failed = 0;
      for (const r of results) {
        if (r.status === 'fulfilled') next[r.value[0]] = r.value[1];
        else failed++;
      }
      sgDetails = next;
      sgError = failed > 0 ? `Failed to load ${failed} security group${failed === 1 ? '' : 's'}.` : '';
      sgLoading = false;
    });
  });

  const activePortID = $derived(
    selectedPortID && (ports ?? []).some(p => p.id === selectedPortID)
      ? selectedPortID
      : (ports?.[0]?.id ?? '')
  );

  type Binding = { port: Port; sg: SecurityGroup };
  const bindings = $derived.by(() => {
    const out: Binding[] = [];
    const vmPorts = ports ?? [];
    for (const sg of Object.values(sgDetails)) {
      const ids = new Set(sg.port_ids ?? []);
      for (const port of vmPorts) {
        if (ids.has(port.id)) out.push({ port, sg });
      }
    }
    return out.sort((a, b) => a.sg.name.localeCompare(b.sg.name));
  });

  const attachedSGIDsForActivePort = $derived(
    new Set(bindings.filter(b => b.port.id === activePortID).map(b => b.sg.id))
  );

  const attachableSGs = $derived(
    projectSGs.filter(s => s.state !== 'deleting' && !attachedSGIDsForActivePort.has(s.id))
  );

  $effect(() => {
    if (!selectedSGID || !attachableSGs.some(s => s.id === selectedSGID)) {
      selectedSGID = attachableSGs[0]?.id ?? '';
    }
  });

  type EffectiveRule = SecurityGroupRule & { sgName: string; sgID: string };
  const effectiveIngress = $derived.by(() => {
    const seen = new Set<string>();
    const out: EffectiveRule[] = [];
    for (const b of bindings) {
      if (seen.has(b.sg.id)) continue;
      seen.add(b.sg.id);
      for (const r of b.sg.rules ?? []) {
        if (r.direction === 'ingress') out.push({ ...r, sgName: b.sg.name, sgID: b.sg.id });
      }
    }
    return out.sort((a, b) => a.priority - b.priority || a.sgName.localeCompare(b.sgName));
  });

  const effectiveEgress = $derived.by(() => {
    const seen = new Set<string>();
    const out: EffectiveRule[] = [];
    for (const b of bindings) {
      if (seen.has(b.sg.id)) continue;
      seen.add(b.sg.id);
      for (const r of b.sg.rules ?? []) {
        if (r.direction === 'egress') out.push({ ...r, sgName: b.sg.name, sgID: b.sg.id });
      }
    }
    return out.sort((a, b) => a.priority - b.priority || a.sgName.localeCompare(b.sgName));
  });

  function formatRulePort(r: SecurityGroupRule) {
    const proto = (r.protocol || 'any').toUpperCase();
    if (proto === 'ALL' || proto === 'ANY') return 'ALL';
    if (r.port_start != null && r.port_end != null) {
      return r.port_start === r.port_end
        ? `${proto} ${r.port_start}`
        : `${proto} ${r.port_start}-${r.port_end}`;
    }
    if (r.port_start != null) return `${proto} ${r.port_start}`;
    return proto;
  }

  function ruleCounts(sg: SecurityGroup) {
    const rules = sg.rules ?? [];
    return {
      ingress: rules.filter(r => r.direction === 'ingress').length,
      egress: rules.filter(r => r.direction === 'egress').length
    };
  }

  async function attach() {
    if (!activePortID || !selectedSGID || busy || mutationBlocked) return;
    busy = true;
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/ports/{portID}/security-groups', {
        params: { path: { projectID: vm.project_id, portID: activePortID } },
        body: { security_group_id: selectedSGID }
      }));
      notify('Security group attached.');
      onChanged();
    } catch (e) {
      notify(message(e));
    } finally {
      busy = false;
    }
  }

  async function detach(portID: string, sgID: string, sgName: string) {
    if (busy || mutationBlocked) return;
    busy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/ports/{portID}/security-groups/{securityGroupID}', {
        params: { path: { projectID: vm.project_id, portID, securityGroupID: sgID } }
      }));
      notify(`Detached ${sgName}.`);
      onChanged();
    } catch (e) {
      notify(message(e));
    } finally {
      busy = false;
    }
  }
</script>

<div class="stack">
  {#if portsError}
    <p class="error text-xs">{portsError}</p>
  {:else if portsLoading || (sgLoading && !Object.keys(sgDetails).length)}
    <p class="muted text-xs">Loading attached security groups…</p>
  {:else if !(ports ?? []).length}
    <p class="muted text-xs">This instance has no network ports attached yet. Attach a port before assigning security groups.</p>
  {:else}
    {#if sgError}
      <p class="error text-xs">{sgError}</p>
    {/if}

    <!-- Inline Attach Bar -->
    <div class="panel p-3.5 bg-(--raised) row flex-wrap gap-2.5 items-end">
      {#if (ports ?? []).length > 1}
        <label class="grid gap-1 text-xs min-w-44">
          <span class="font-medium muted">Port</span>
          <select class="input" value={activePortID} onchange={e => selectedPortID = e.currentTarget.value} disabled={busy || !!mutationBlocked}>
            {#each ports ?? [] as p (p.id)}
              <option value={p.id}>{p.ip_addresses?.[0] ?? p.mac_address} ({p.mac_address.slice(-8)})</option>
            {/each}
          </select>
        </label>
      {/if}
      <label class="grid gap-1 text-xs flex-1 min-w-48">
        <span class="font-medium muted">Attach security group{(ports ?? []).length === 1 && ports?.[0]?.ip_addresses?.[0] ? ` (${ports[0].ip_addresses[0]})` : ''}</span>
        <select class="input" bind:value={selectedSGID} disabled={busy || !!mutationBlocked || !attachableSGs.length}>
          {#each attachableSGs as sg (sg.id)}
            <option value={sg.id}>{sg.name}</option>
          {:else}
            <option value="">No unattached security groups available</option>
          {/each}
        </select>
      </label>
      <button
        class="btn primary"
        type="button"
        disabled={busy || !!mutationBlocked || !activePortID || !selectedSGID}
        title={mutationBlocked}
        onclick={attach}
      ><Plus size={14}/>{busy ? 'Attaching…' : 'Attach'}</button>
    </div>

    <!-- Attached SGs Table -->
    <section>
      <div class="row mb-3">
        <h3 class="text-sm font-semibold">Attached Security Groups</h3>
        <span class="text-xs muted">{bindings.length}</span>
      </div>
      {#if bindings.length}
        <table class="sub-table">
          <thead><tr><th>Security group</th><th>Port</th><th>Rules</th><th>State</th><th></th></tr></thead>
          <tbody>
            {#each bindings as b (`${b.port.id}:${b.sg.id}`)}
              {const counts = $derived(ruleCounts(b.sg))}
              <tr>
                <td>
                  <a class="link font-medium inline-flex items-center gap-1.5" href={resourceHref('security-groups', b.sg.id, b.sg)}>
                    <Shield size={13}/>{b.sg.name}
                  </a>
                  {#if b.sg.description}<div class="text-xs muted">{b.sg.description}</div>{/if}
                </td>
                <td class="mono text-xs">
                  <a class="link" href={resourceHref('ports', b.port.id, b.port)}>{b.port.ip_addresses?.[0] ?? b.port.mac_address}</a>
                </td>
                <td class="text-xs muted">{counts.ingress} ingress · {counts.egress} egress</td>
                <td><Badge value={b.sg.state}/></td>
                <td class="text-right">
                  <button
                    class="btn small"
                    type="button"
                    disabled={busy || !!mutationBlocked}
                    title={mutationBlocked}
                    onclick={() => detach(b.port.id, b.sg.id, b.sg.name)}
                  ><Trash2 size={12}/>Detach</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <p class="muted text-xs">No security groups attached to this instance's ports. OVN applies default network policy until a security group is attached.</p>
      {/if}
    </section>

    <!-- Effective Firewall Rules -->
    <section class="grid lg:grid-cols-2 gap-4">
      <div class="panel p-4 grid gap-3 content-start">
        <div class="row justify-between">
          <h4 class="text-sm font-semibold">Effective Ingress Rules</h4>
          <span class="text-xs muted mono">{effectiveIngress.length}</span>
        </div>
        {#if effectiveIngress.length}
          <table class="sub-table">
            <thead><tr><th>Action</th><th>Protocol</th><th>Source</th><th>Priority</th><th>Group</th></tr></thead>
            <tbody>
              {#each effectiveIngress as r (`${r.sgID}:${r.id}`)}
                <tr>
                  <td><span class={['rule-pill', r.action === 'allow' ? 'allow' : 'deny']}>{r.action}</span></td>
                  <td class="mono text-xs">{formatRulePort(r)}</td>
                  <td class="mono text-xs">{r.remote_cidr}</td>
                  <td class="mono text-xs">{r.priority}</td>
                  <td class="text-xs"><a class="link" href={resourceHref('security-groups', r.sgID)}>{r.sgName}</a></td>
                </tr>
              {/each}
            </tbody>
          </table>
        {:else}<p class="text-xs muted">No ingress rules from attached security groups.</p>{/if}
      </div>

      <div class="panel p-4 grid gap-3 content-start">
        <div class="row justify-between">
          <h4 class="text-sm font-semibold">Effective Egress Rules</h4>
          <span class="text-xs muted mono">{effectiveEgress.length}</span>
        </div>
        {#if effectiveEgress.length}
          <table class="sub-table">
            <thead><tr><th>Action</th><th>Protocol</th><th>Destination</th><th>Priority</th><th>Group</th></tr></thead>
            <tbody>
              {#each effectiveEgress as r (`${r.sgID}:${r.id}`)}
                <tr>
                  <td><span class={['rule-pill', r.action === 'allow' ? 'allow' : 'deny']}>{r.action}</span></td>
                  <td class="mono text-xs">{formatRulePort(r)}</td>
                  <td class="mono text-xs">{r.remote_cidr}</td>
                  <td class="mono text-xs">{r.priority}</td>
                  <td class="text-xs"><a class="link" href={resourceHref('security-groups', r.sgID)}>{r.sgName}</a></td>
                </tr>
              {/each}
            </tbody>
          </table>
        {:else}<p class="text-xs muted">No egress rules from attached security groups.</p>{/if}
      </div>
    </section>
  {/if}
</div>

<style>
  .rule-pill {
    display: inline-block;
    padding: 1px 7px;
    border-radius: 5px;
    font-size: 11px;
    font-weight: 600;
    text-transform: capitalize;
  }
  .rule-pill.allow {
    color: var(--success);
    background: color-mix(in srgb, var(--success) 13%, transparent);
  }
  .rule-pill.deny {
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 13%, transparent);
  }
</style>
