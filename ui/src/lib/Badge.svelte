<script lang="ts">
  import { title, tone } from './model';
  let { value }: { value: string } = $props();
</script>
<span class="badge" style:color={`var(--${tone(value)})`}><span class="dot"></span>{title(value)}</span>
<style>
  .badge{display:inline-flex;align-items:center;gap:6px;background:color-mix(in srgb,currentColor 10%,transparent);border:1px solid color-mix(in srgb,currentColor 24%,transparent);border-radius:4px;padding:2px 8px;line-height:16px;font:500 12px/16px var(--font-sans);white-space:nowrap}
</style>
