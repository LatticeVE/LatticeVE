<script lang="ts">
  let { kind }: { kind: string } = $props();
</script>

{#snippet cube(x: number, y: number, size: number)}
  <g transform={`translate(${x} ${y}) scale(${size})`}>
    <path d="M0 -13 15 -5 0 3 -15 -5Z" fill="var(--facet)"/>
    <path d="M-15 -5 0 3V20L-15 12Z" fill="var(--raised)"/>
    <path d="M15 -5 0 3V20L15 12Z" fill="var(--panel)"/>
    <path d="m-11 3 5 2.7" stroke="var(--accent)" stroke-width="1.6"/>
  </g>
{/snippet}
<svg viewBox="0 0 118 100" aria-hidden="true" fill="none" stroke="var(--drawing)" stroke-width="1.1" stroke-linejoin="round">
  <g opacity=".21" stroke-width=".8">
    {#each [-48,-32,-16,0,16,32,48] as offset}
      <path d={`M${12 + offset} 42l94 50 M${12 + offset} 92l94 -50`}/>
    {/each}
  </g>
  {#if kind === 'vms'}
    <path d="M59 12 96 32V72L59 92 22 72V32Z M22 32l37 20 37-20 M59 52v40" stroke-dasharray="3 3" opacity=".6"/>
    {@render cube(59, 45, 1.83)}
    <path d="M51 34l8-4 15 8-8 4z" fill="var(--drawing)" opacity=".6"/>
  {:else if kind === 'clusters'}
    {@render cube(59, 35, 1.05)}
    {@render cube(39, 57, 1.05)}
    {@render cube(79, 57, 1.05)}
    <path d="M39 36v-6l20-11 20 11v6M45 80l14 7 14-7" stroke-dasharray="3 2"/>
  {:else if kind === 'vpcs'}
    <path d="M59 16 96 36 59 56 22 36Z" fill="var(--facet)" stroke="var(--accent)"/>
    <path d="M35 56l24-13 24 13M59 43v38" stroke="var(--accent)" stroke-dasharray="3 2"/>
    {@render cube(35,62,.75)}
    {@render cube(83,62,.75)}
    {@render cube(59,78,.75)}
  {:else if kind === 'networks'}
    <path d="M59 61 23 42l36-19 36 19Z M23 42l36 38 36-38M59 23v57" stroke="var(--accent)"/>
    {#each [[59,22],[26,42],[92,42],[59,78]] as [x,y]}
      {@render cube(x,y,.46)}
    {/each}
    {@render cube(59,46,.95)}
  {:else}
    {#each [61,45,29] as y}
      <g transform={`translate(59 ${y})`}>
        <path d="M-30 0 0 -15 30 0 0 15Z" fill="var(--facet)"/>
        <path d="M-30 0 0 15v12L-30 12Z" fill="var(--raised)"/>
        <path d="M30 0 0 15v12L30 12Z" fill="var(--panel)"/>
        <path d="m-25 8 4 2" stroke="var(--accent)" stroke-width="2"/>
        <path d="m-17 12 11 5.5 M5 18l20-10" opacity=".65"/>
      </g>
    {/each}
  {/if}
</svg>
<style>
  svg{display:block;width:100%;height:auto;pointer-events:none;mask-image:radial-gradient(ellipse,#000 46%, transparent 78%)}
</style>
