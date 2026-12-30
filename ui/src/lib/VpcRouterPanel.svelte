<script lang="ts">
  import { ArrowLeftRight, ChevronRight, Cloud, ExternalLink, Pencil, Plus, Route, Scale } from '@lucide/svelte';
  import Copy from './Copy.svelte';
  import type { components } from './schema';
  import type { Kind } from './model';
  import { addressPlan } from './vpcAddressing';

  let { detail, provider, blocked, onRename, onAddRoute, onCreate, showAddSubnet }: {
    detail: components['schemas']['VPCDetail'];
    provider?: { name: string; href: string };
    blocked?: string;
    onRename: () => void;
    onAddRoute: () => void;
    onCreate?: (kind: Kind, prefill?: Record<string, string>) => void;
    showAddSubnet: boolean;
  } = $props();
  const vpc = $derived(detail.vpc);
  const plan = $derived(addressPlan(vpc.cidr, detail.subnets ?? []));
  const percent = $derived(plan.total > 0 ? (100 * plan.allocated) / plan.total : 0);
  const actions = $derived([
    { label: 'Add static route', hint: 'Direct traffic to a next hop', Icon: Route, run: onAddRoute },
    ...(onCreate ? [
      { label: 'Create peering', hint: 'Connect to another VPC', Icon: ArrowLeftRight,
        run: () => onCreate?.('vpc-peerings', { zone_id: vpc.zone_id, vpc_a_id: vpc.id }) },
      { label: 'Create load balancer', hint: 'Distribute traffic across backends', Icon: Scale,
        run: () => onCreate?.('load-balancers', { vpc_id: vpc.id }) }
    ] : [])
  ]);
</script>

<div class="router-title">
  <Cloud size={17}/><h3>VPC router</h3><span class="spacer"></span>
  <button class="icon" type="button" disabled={!!blocked} title={blocked ?? 'Rename VPC'} aria-label="Rename VPC" onclick={onRename}><Pencil size={15}/></button>
</div>
<dl>
  <dt>Name</dt><dd>{vpc.name}</dd>
  <dt>IPv4 CIDR</dt><dd><span class="mono">{vpc.cidr}</span><Copy value={vpc.cidr}/></dd>
  <dt>External SNAT</dt>
  <dd>
    {#if vpc.snat_ip}<span class="mono">{vpc.snat_ip}</span><Copy value={vpc.snat_ip}/>
    {:else}{vpc.external_provider_network_id ? 'Pending' : 'Internal only'}{/if}
  </dd>
  {#if provider}
    <dt>Provider</dt><dd><a class="link" href={provider.href}>{provider.name}<ExternalLink size={13}/></a></dd>
  {/if}
</dl>
<section class="allocation">
  <div class="row justify-between"><h4>Subnet allocation</h4><span>{percent.toLocaleString('en-US',{maximumFractionDigits:2})}%</span></div>
  <div class="track" aria-hidden="true"><div style:width={`${percent}%`}></div></div>
  <p><strong>{plan.allocated.toLocaleString('en-US')} of {plan.total.toLocaleString('en-US')}</strong> addresses assigned to subnets</p>
  {#if showAddSubnet && onCreate}
    <button class="btn small primary" disabled={!!blocked || percent >= 100} title={blocked ?? (percent >= 100 ? 'All IPv4 addresses are assigned.' : undefined)} type="button" onclick={() => onCreate?.('networks',{zone_id:vpc.zone_id,vpc_id:vpc.id})}><Plus size={14}/>Add subnet</button>
  {/if}
</section>
<section>
  <h4>Routing &amp; services</h4>
  {#each actions as action}
    <button class="service" type="button" disabled={!!blocked} title={blocked} onclick={action.run}>
      <span class="symbol"><action.Icon size={17}/></span>
      <span><strong>{action.label}</strong><small>{action.hint}</small></span>
      <ChevronRight size={15} class="muted"/>
    </button>
  {/each}
</section>

<style>
  .router-title,section,dl{padding:17px 20px;border-bottom:1px solid var(--line)}
  .router-title{height:48px;display:flex;align-items:center;gap:9px;padding-block:0}
  .router-title .icon{margin-right:-7px}
  h3{font-size:14px;font-weight:600}h4{font-size:13px;font-weight:600}
  dl{display:grid;grid-template-columns:auto minmax(0,1fr);align-items:center;gap:10px 14px;font-size:12.5px}
  dt,small,p{color:var(--soft)}dd{display:flex;align-items:center;justify-content:flex-end;text-align:right;gap:4px;min-height:22px;overflow-wrap:anywhere}
  dd :global(.copy){margin-right:-5px}dd .mono{font-size:12px}
  .track{margin:13px 0 9px;height:6px;border-radius:2px;background:var(--line);mask-image:repeating-linear-gradient(to right,black 0 6px,transparent 6px 8px)}
  .track div{height:100%;background:var(--primary)}
  .allocation p{font-size:12px}.allocation strong{font-weight:550;color:var(--fg)}.allocation .btn{margin-top:12px;width:100%}
  .service{display:flex;align-items:center;gap:12px;text-align:left;width:100%;padding:10px 0;min-height:58px}
  h4+.service{margin-top:8px}.service+.service{border-top:1px solid var(--line)}
  .symbol{width:31px;height:31px;border-radius:5px;background:var(--active);color:var(--accent);display:grid;place-items:center;flex:none}
  .service strong{display:block;font-size:12.5px;font-weight:530}.service small{display:block;font-size:11.5px;margin-top:2px}
  .service:hover:not(:disabled) strong{color:var(--accent)}.service :global(.lucide-chevron-right){margin-left:auto}
  section:last-child{border-bottom:none}
</style>
