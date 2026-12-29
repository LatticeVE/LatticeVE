<script lang="ts">
  import { BookmarkPlus, Download, FileCode2, Trash2, TriangleAlert, Upload, X } from '@lucide/svelte';
  import Copy from './Copy.svelte';

  const STORAGE_KEY = 'latticeve:cloud-init-snippets:v1';
  const MAX_SNIPPETS = 20;

  type Snippet = { name: string; content: string };

  const PRESETS: Array<{ id: string; label: string; content: string }> = [
    {
      id: 'base',
      label: 'Base packages',
      content: `#cloud-config\npackage_update: true\npackages:\n  - curl\n  - htop\n  - jq\n  - git\ntimezone: UTC\n`
    },
    {
      id: 'docker',
      label: 'Docker host',
      content: `#cloud-config\npackage_update: true\npackages:\n  - ca-certificates\n  - curl\n  - docker.io\nruncmd:\n  - systemctl enable --now docker\n`
    },
    {
      id: 'admin-user',
      label: 'Admin user + sudo',
      content: `#cloud-config\nssh_pwauth: false\nusers:\n  - default\n  - name: ops\n    groups: [sudo, wheel]\n    shell: /bin/bash\n    sudo: ALL=(ALL) NOPASSWD:ALL\n`
    },
    {
      id: 'nginx',
      label: 'Nginx web server',
      content: `#cloud-config\npackage_update: true\npackages:\n  - nginx\nwrite_files:\n  - path: /var/www/html/index.html\n    permissions: '0644'\n    content: |\n      <h1>LatticeVE Instance</h1>\nruncmd:\n  - systemctl enable --now nginx\n`
    },
    {
      id: 'bash',
      label: 'Bash script',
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
  let fileError = $state('');
  let fileInput: HTMLInputElement | undefined = $state();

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
    <span class="text-xs muted row gap-1 mr-1"><FileCode2 size={13}/>Presets:</span>
    {#each PRESETS as preset (preset.id)}
      <button type="button" class="btn small" onclick={() => { fileError = ''; onchange(preset.content); }}>{preset.label}</button>
    {/each}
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

  {#if snippets.length}
    <div class="row flex-wrap gap-1.5 text-xs">
      <span class="muted">Saved:</span>
      {#each snippets as s (s.name)}
        <span class="pill row gap-1">
          <button type="button" class="link" onclick={() => { fileError = ''; onchange(s.content); }}>{s.name}</button>
          <button type="button" class="muted hover:text-danger" aria-label={`Delete snippet ${s.name}`} onclick={() => deleteSnippet(s.name)}><Trash2 size={11}/></button>
        </span>
      {/each}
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
