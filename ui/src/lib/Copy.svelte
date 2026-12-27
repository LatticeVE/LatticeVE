<script lang="ts">
  import { Check, Copy, TriangleAlert } from '@lucide/svelte';
  import { onDestroy } from 'svelte';
  let { value }: { value: string } = $props();
  let result = $state('');
  let timer: ReturnType<typeof setTimeout>;
  onDestroy(() => clearTimeout(timer));
  async function copy(event: MouseEvent) {
    event.stopPropagation();
    try { await navigator.clipboard.writeText(value); result = 'Copied'; }
    catch { result = 'Clipboard unavailable'; }
    clearTimeout(timer);
    timer = setTimeout(() => result = '', 1900);
  }
</script>
<button type="button" class="icon copy" aria-label={result || 'Copy to clipboard'} title={result || 'Copy to clipboard'} onclick={copy}>
  {#if result === 'Copied'}<Check size={14} color="var(--success)"/>{:else if result}<TriangleAlert size={14} color="var(--danger)"/>{:else}<Copy size={13}/>{/if}
  <span class="sr-only" aria-live="polite">{result}</span>
</button>
<style>
  .icon.copy{position:relative;width:24px;height:24px;flex:none}
  @media(pointer:coarse){.icon.copy{min-width:40px;min-height:40px}}
</style>
