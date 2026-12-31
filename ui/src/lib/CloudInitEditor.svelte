<script lang="ts">
  import { Bookmark, BookmarkPlus, ChevronDown, Download, FileCode2, Search, Trash2, TriangleAlert, Upload, X } from '@lucide/svelte';
  import { Popover } from 'bits-ui';
  import Copy from './Copy.svelte';

  const STORAGE_KEY = 'latticeve:cloud-init-snippets:v1';
  const MAX_SNIPPETS = 20;

  type Snippet = { name: string; content: string };

  const PRESETS: Array<{ id: string; label: string; description: string; content: string }> = [
    {
      id: 'base',
      label: 'Base packages',
      description: 'Install curl, htop, jq, git and set UTC timezone',
      content: `#cloud-config\npackage_update: true\npackages:\n  - curl\n  - htop\n  - jq\n  - git\ntimezone: UTC\n`
    },
    {
      id: 'docker',
      label: 'Docker host',
      description: 'Install docker.io and enable the Docker daemon',
      content: `#cloud-config\npackage_update: true\npackages:\n  - ca-certificates\n  - curl\n  - docker.io\nruncmd:\n  - systemctl enable --now docker\n`
    },
    {
      id: 'admin-user',
      label: 'Admin user + sudo',
      description: 'Create an ops user with passwordless sudo and key-only SSH',
      content: `#cloud-config\nssh_pwauth: false\nusers:\n  - default\n  - name: ops\n    groups: [sudo, wheel]\n    shell: /bin/bash\n    sudo: ALL=(ALL) NOPASSWD:ALL\n`
    },
    {
      id: 'nginx',
      label: 'Nginx web server',
      description: 'Install nginx with a sample landing page',
      content: `#cloud-config\npackage_update: true\npackages:\n  - nginx\nwrite_files:\n  - path: /var/www/html/index.html\n    permissions: '0644'\n    content: |\n      <h1>LatticeVE Instance</h1>\nruncmd:\n  - systemctl enable --now nginx\n`
    },
    {
      id: 'bash',
      label: 'Bash script',
      description: 'Starter #!/usr/bin/env bash bootstrap script',
      content: `#!/usr/bin/env bash\nset -euo pipefail\necho "Bootstrapped by LatticeVE on $(hostname)"\n`
    }
  ];

  let { value, onchange, maxBytes = 32768 }: {
    value: string;
    onchange: (next: string) => void;
    maxBytes?: number;
  } = $props();

  let snippets = $state<Snippet[]>(loadSnippets());
  let savingSnippet = $state(false);
  let snippetName = $state('');
  let presetsOpen = $state(false);
  let presetQuery = $state('');
  let fileError = $state('');
  let fileInput: HTMLInputElement | undefined = $state();

  const normalizedQuery = $derived(presetQuery.trim().toLowerCase());
  const filteredSnippets = $derived(
    normalizedQuery
      ? snippets.filter(s => s.name.toLowerCase().includes(normalizedQuery) || s.content.toLowerCase().includes(normalizedQuery))
      : snippets
  );
  const filteredPresets = $derived(
    normalizedQuery
      ? PRESETS.filter(p =>
        p.label.toLowerCase().includes(normalizedQuery) ||
        p.description.toLowerCase().includes(normalizedQuery) ||
        p.content.toLowerCase().includes(normalizedQuery))
      : PRESETS
  );

  function applyPreset(content: string) {
    fileError = '';
    onchange(content);
    presetsOpen = false;
    presetQuery = '';
  }

  function snippetFormatLabel(content: string): string {
    const first = content.split(/\r?\n/).find(l => l.trim().length > 0)?.trim() ?? '';
    if (first === '#cloud-config' || first.startsWith('#cloud-config ')) return 'cloud-config';
    if (first.startsWith('#!')) return 'script';
    return `${new TextEncoder().encode(content).length.toLocaleString()} B`;
  }

  function loadSnippets(): Snippet[] {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed.filter((s): s is Snippet => typeof s?.name === 'string' && typeof s?.content === 'string').slice(0, MAX_SNIPPETS);
    } catch {
      return [];
    }
  }

  function persistSnippets(next: Snippet[]) {
    snippets = next;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Ignore storage quota or private-mode restrictions.
    }
  }

  function saveCurrentSnippet() {
    const trimmed = snippetName.trim();
    if (!trimmed || !value.trim()) return;
    const filtered = snippets.filter(s => s.name !== trimmed);
    persistSnippets([{ name: trimmed, content: value }, ...filtered].slice(0, MAX_SNIPPETS));
    snippetName = '';
    savingSnippet = false;
  }

  function deleteSnippet(name: string) {
    persistSnippets(snippets.filter(s => s.name !== name));
  }

  async function uploadFile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const f = input.files?.[0];
    input.value = '';
    if (!f) return;
    if (f.size > maxBytes) {
      fileError = `File is ${f.size.toLocaleString()} bytes; max allowed is ${maxBytes.toLocaleString()} bytes.`;
      return;
    }
    const text = await f.text();
    const byteLen = new TextEncoder().encode(text).length;
    if (byteLen > maxBytes) {
      fileError = `File is ${byteLen.toLocaleString()} bytes; max allowed is ${maxBytes.toLocaleString()} bytes.`;
      return;
    }
    fileError = '';
    onchange(text);
  }

  function downloadUserData() {
    const first = value.trimStart();
    const isScript = first.startsWith('#!');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([value], { type: 'text/plain;charset=utf-8' }));
    link.download = isScript ? 'bootstrap.sh' : 'cloud-init.yaml';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  const byteLength = $derived(new TextEncoder().encode(value).length);
  const overLimit = $derived(byteLength > maxBytes);

  const detectedFormat = $derived.by(() => {
    const first = value.split(/\r?\n/).find(l => l.trim().length > 0)?.trim() ?? '';
    if (!first) return '';
    if (first === '#cloud-config' || first.startsWith('#cloud-config ')) return 'Cloud-config YAML';
    if (first.startsWith('#!')) return 'Shell script';
    if (first.startsWith('#cloud-boothook')) return 'Boothook';
    if (first.toLowerCase().startsWith('content-type:')) return 'Multipart';
    return 'Unrecognized header';
  });

  const warning = $derived.by(() => {
    if (!value.trim()) return '';
    if (detectedFormat === 'Unrecognized header') {
      return 'Cloud-init user data normally starts with #cloud-config or a #! shebang.';
    }
    if (detectedFormat === 'Cloud-config YAML' && /^\t/m.test(value)) {
      return 'Leading tab indentation detected in #cloud-config YAML; use spaces instead of tabs.';
    }
    return '';
  });
</script>

<div class="grid gap-2.5" role="region" aria-label="Cloud-init user-data editor">
  <div class="row flex-wrap gap-1.5">
    <Popover.Root bind:open={presetsOpen} onOpenChange={(open) => { if (!open) presetQuery = ''; }}>
      <Popover.Trigger class="btn small" aria-label="Choose a cloud-init preset or saved snippet">
        <FileCode2 size={13}/>
        <span>Presets</span>
        {#if snippets.length > 0}
          <span class="muted mono text-[11px]">({PRESETS.length + snippets.length})</span>
        {/if}
        <ChevronDown size={12} class="muted"/>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content class="floating dropdown w-80 max-w-[90vw] p-2 grid gap-2" align="start" sideOffset={6}>
          <div class="relative">
            <Search size={13} class="muted absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"/>
            <input
              type="search"
              class="input text-xs w-full"
              style="padding-left: 1.85rem;"
              placeholder="Search presets & saved snippets..."
              aria-label="Search cloud-init presets and saved snippets"
              bind:value={presetQuery}
            />
          </div>
          <div class="max-h-64 overflow-y-auto grid gap-1.5">
            {#if filteredSnippets.length > 0}
              <div class="grid gap-0.5">
                <div class="px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider muted row justify-between">
                  <span>Saved snippets</span>
                  <span class="mono">{filteredSnippets.length}</span>
                </div>
                {#each filteredSnippets as s (s.name)}
                  <div class="row gap-1 rounded hover:bg-(--active) pr-1">
                    <button
                      type="button"
                      class="option flex-1 text-left grid gap-0.5 min-w-0 hover:bg-transparent"
                      onclick={() => applyPreset(s.content)}
                    >
                      <span class="row gap-1.5 text-xs font-medium truncate"><Bookmark size={12} class="muted shrink-0"/>{s.name}</span>
                      <span class="text-[11px] muted mono truncate">{snippetFormatLabel(s.content)}</span>
                    </button>
                    <button
                      type="button"
                      class="btn small ghost muted hover:text-danger shrink-0"
                      aria-label={`Delete snippet ${s.name}`}
                      title={`Delete snippet ${s.name}`}
                      onclick={(e) => { e.stopPropagation(); deleteSnippet(s.name); }}
                    ><Trash2 size={12}/></button>
                  </div>
                {/each}
              </div>
            {/if}

            {#if filteredPresets.length > 0}
              <div class={['grid gap-0.5', filteredSnippets.length > 0 ? 'pt-1.5 border-t border-border' : '']}>
                <div class="px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider muted">Built-in presets</div>
                {#each filteredPresets as preset (preset.id)}
                  <button
                    type="button"
                    class="option text-left grid gap-0.5"
                    onclick={() => applyPreset(preset.content)}
                  >
                    <span class="text-xs font-medium">{preset.label}</span>
                    <span class="text-[11px] muted leading-snug">{preset.description}</span>
                  </button>
                {/each}
              </div>
            {/if}

            {#if filteredSnippets.length === 0 && filteredPresets.length === 0}
              <div class="px-2 py-4 text-center text-xs muted">No presets match “{presetQuery}”.</div>
            {/if}
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>

    <span class="spacer"></span>
    <input bind:this={fileInput} type="file" accept=".yaml,.yml,.sh,.txt,.cfg" class="hidden" onchange={uploadFile}/>
    <button type="button" class="btn small" onclick={() => fileInput?.click()}><Upload size={12}/>Upload</button>
    {#if value.trim()}
      <button type="button" class="btn small" onclick={downloadUserData}><Download size={12}/>Download</button>
      <Copy {value}/>
      <button type="button" class="btn small" onclick={() => { savingSnippet = !savingSnippet; }}><BookmarkPlus size={12}/>Save snippet</button>
      <button type="button" class="btn small" onclick={() => { fileError = ''; onchange(''); }}><X size={12}/>Clear</button>
    {/if}
  </div>

  {#if savingSnippet}
    <div class="panel p-2.5 bg-(--raised) row flex-wrap gap-2">
      <input class="input flex-1 min-w-[160px]" bind:value={snippetName} maxlength="48" placeholder="Snippet name (e.g. k8s-prereqs)"/>
      <button type="button" class="btn small primary" disabled={!snippetName.trim()} onclick={saveCurrentSnippet}>Save</button>
      <button type="button" class="btn small" onclick={() => { savingSnippet = false; snippetName = ''; }}>Cancel</button>
    </div>
  {/if}

  <textarea
    class={['input mono text-xs', { 'border-danger': overLimit }]}
    rows="8"
    {value}
    placeholder="#cloud-config"
    spellcheck="false"
    oninput={e => { fileError = ''; onchange(e.currentTarget.value); }}
  ></textarea>

  <div class="row flex-wrap justify-between gap-2 text-xs">
    <div class="row gap-2">
      {#if detectedFormat}
        <span class="pill">{detectedFormat}</span>
      {/if}
    </div>
    <span class={['mono', overLimit ? 'text-error font-medium' : 'muted']}>
      {byteLength.toLocaleString()} / {maxBytes.toLocaleString()} bytes
    </span>
  </div>

  {#if fileError}
    <div class="error text-xs" role="alert">{fileError}</div>
  {:else if overLimit}
    <div class="error text-xs" role="alert">Cloud-init user data exceeds the {maxBytes.toLocaleString()}-byte limit.</div>
  {:else if warning}
    <div class="panel p-2.5 text-xs text-warning row gap-2" role="status"><TriangleAlert size={13}/>{warning}</div>
  {/if}
</div>
