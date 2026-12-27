<script lang="ts">
  import type { Component } from 'svelte';

  let {
    label, icon, percent, primaryValue, secondaryValue, tone = 'accent', href, unavailableText
  }: {
    label: string;
    icon: Component<{ size?: number; class?: string; 'aria-hidden'?: 'true' | 'false' | boolean }>;
    percent?: number;
    primaryValue?: string;
    secondaryValue?: string;
    tone?: 'accent' | 'success' | 'warning' | 'danger';
    href?: string;
    unavailableText?: string;
  } = $props();

  const Icon = $derived(icon);
  const clamped = $derived(percent !== undefined ? Math.max(0, Math.min(100, percent)) : 0);
</script>

{#snippet inner()}
  <div class="gauge-head">
    <Icon size={14} class="muted" aria-hidden="true"/>
    <span>{label}</span>
  </div>
  <div class="gauge-ring">
    <svg viewBox="0 0 100 100" aria-hidden="true">
      <circle cx="50" cy="50" r="41" fill="none" stroke="var(--line)" stroke-width="9"/>
      {#if percent !== undefined}
        <circle
          cx="50" cy="50" r="41"
          fill="none"
          stroke={`var(--${tone})`}
          stroke-width="9"
          stroke-linecap="round"
          pathLength="100"
          stroke-dasharray={`${clamped} 100`}
          transform="rotate(-90 50 50)"
          class="gauge-arc"
        />
      {/if}
    </svg>
    <div class="gauge-center">
      {#if percent !== undefined}
        <strong class="mono">{percent}%</strong>
      {:else}
        <strong class="muted">—</strong>
      {/if}
    </div>
  </div>
  <div class="gauge-meta">
    {#if percent !== undefined}
      {#if primaryValue}<span class="gauge-primary mono">{primaryValue}</span>{/if}
      {#if secondaryValue}<span class="gauge-secondary muted">{secondaryValue}</span>{/if}
    {:else}
      <span class="gauge-secondary muted">{unavailableText || 'No data'}</span>
    {/if}
  </div>
{/snippet}

{#if href}
  <a {href} class="gauge-card link-card">{@render inner()}</a>
{:else}
  <div class="gauge-card">{@render inner()}</div>
{/if}

<style>
  .gauge-card {
    display: grid;
    justify-items: center;
    align-content: start;
    gap: 10px;
    padding: 14px 12px;
    border: 1px solid var(--line);
    border-radius: 10px;
    background: color-mix(in srgb, var(--raised) 55%, var(--panel));
    text-align: center;
    transition: border-color .15s, background .15s;
  }
  .link-card:hover {
    border-color: var(--border-strong);
    background: var(--raised);
  }
  .gauge-head {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    font-weight: 560;
    color: var(--soft);
  }
  .gauge-ring {
    position: relative;
    width: 86px;
    height: 86px;
  }
  .gauge-ring svg {
    width: 100%;
    height: 100%;
    display: block;
  }
  .gauge-arc {
    transition: stroke-dasharray .35s ease;
  }
  .gauge-center {
    position: absolute;
    inset: 0;
    display: grid;
    place-items: center;
  }
  .gauge-center strong {
    font-size: 18px;
    font-weight: 640;
    letter-spacing: -.03em;
    color: var(--fg);
  }
  .gauge-meta {
    display: grid;
    gap: 2px;
    min-width: 0;
    width: 100%;
  }
  .gauge-primary {
    font-size: 11.5px;
    color: var(--fg);
    overflow-wrap: anywhere;
  }
  .gauge-secondary {
    font-size: 11px;
    overflow-wrap: anywhere;
  }
</style>
