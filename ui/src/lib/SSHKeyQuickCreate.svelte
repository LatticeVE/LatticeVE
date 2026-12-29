<script lang="ts">
  import { Download, KeyRound, LoaderCircle, Plus, Upload, X } from '@lucide/svelte';
  import { unwrap, type Client } from './api';
  import { message } from './catalog.svelte';
  import type { components } from './schema';
  import Copy from './Copy.svelte';

  type SSHKey = components['schemas']['SSHKey'];

  let { client, projectID, onCreated, notify }: {
    client: Client;
    projectID: string;
    onCreated: (key: SSHKey) => void;
    notify: (msg: string) => void;
  } = $props();

  let open = $state(false);
  let mode = $state<'generate' | 'import'>('generate');
  let name = $state('');
  let publicKey = $state('');
  let busy = $state(false);
  let error = $state('');
  let generated = $state<{ key: SSHKey; privateKeyPEM: string }>();
  let fileInput: HTMLInputElement | undefined = $state();

  async function loadPubFile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const f = input.files?.[0];
    input.value = '';
    if (!f) return;
    if (f.size > 8192) {
      error = 'Public key file must be 8 KiB or smaller.';
      return;
    }
    error = '';
    publicKey = (await f.text()).trim();
  }

  function downloadPEM() {
    if (!generated) return;
    const filename = `${generated.key.name.replace(/[^a-z0-9._-]/gi, '-')}.pem`;
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([generated.privateKeyPEM], { type: 'application/x-pem-file' }));
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  async function createKey() {
    const trimmedName = name.trim();
    if (!trimmedName || trimmedName.length > 128) {
      error = 'Enter a key name (1-128 characters).';
      return;
    }
    if (mode === 'import' && !publicKey.trim()) {
      error = 'Paste an OpenSSH public key or load a .pub file.';
      return;
    }
    busy = true;
    error = '';
    try {
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/ssh-keys', {
        params: { path: { projectID } },
        body: {
          name: trimmedName,
          ...(mode === 'import' ? { public_key: publicKey.trim() } : {})
        }
      }));
      onCreated(res.ssh_key);
      notify(`SSH key ${res.ssh_key.name} ${res.private_key_pem ? 'generated' : 'imported'}`);
      name = '';
      publicKey = '';
      if (res.private_key_pem) {
        generated = { key: res.ssh_key, privateKeyPEM: res.private_key_pem };
      } else {
        open = false;
      }
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }
</script>

{#if generated}
  {const pemFilename = $derived(`${generated.key.name.replace(/[^a-z0-9._-]/gi, '-')}.pem`)}
  <div class="panel p-4 bg-(--raised) grid gap-3" role="region" aria-label="Generated SSH private key">
    <div class="row justify-between gap-2">
      <span class="row gap-2 font-medium text-sm"><KeyRound size={15} class="text-success"/>Keypair <span class="mono">{generated.key.name}</span> generated &amp; selected</span>
      <button type="button" class="btn small" onclick={() => { generated = undefined; open = false; }}>Done</button>
    </div>
    <p class="text-xs muted">Save this private key now. It is shown only once and cannot be retrieved again.</p>
    <div class="panel p-2.5 bg-(--bg) row items-start gap-2">
      <pre class="mono text-xs flex-1 overflow-x-auto whitespace-pre-wrap break-all m-0">{generated.privateKeyPEM}</pre>
      <Copy value={generated.privateKeyPEM}/>
    </div>
    <div class="row flex-wrap gap-3">
      <button type="button" class="btn small primary" onclick={downloadPEM}><Download size={13}/>Download {pemFilename}</button>
      <span class="text-xs muted">Run <code class="mono">chmod 600 {pemFilename}</code></span>
    </div>
  </div>
{:else if open}
  <div class="panel p-4 bg-(--raised) grid gap-3" role="region" aria-label="New SSH key">
    <div class="row justify-between gap-2">
      <span class="row gap-2 font-medium text-sm"><KeyRound size={14} class="muted"/>Create project SSH key</span>
      <button type="button" class="icon" aria-label="Close quick create" onclick={() => { open = false; error = ''; }}><X size={15}/></button>
    </div>
    <div class="row gap-2">
      <button type="button" class={['btn small', { primary: mode === 'generate' }]} onclick={() => { mode = 'generate'; error = ''; }}>Generate Ed25519</button>
      <button type="button" class={['btn small', { primary: mode === 'import' }]} onclick={() => { mode = 'import'; error = ''; }}>Import public key</button>
    </div>
    <label class="grid gap-1 max-w-sm">
      <span class="text-xs muted">Key name</span>
      <input class="input" bind:value={name} maxlength="128" placeholder="deploy-key" disabled={busy}/>
    </label>
    {#if mode === 'import'}
      <div class="grid gap-1.5">
        <div class="row justify-between gap-2">
          <span class="text-xs muted">OpenSSH public key</span>
          <input bind:this={fileInput} type="file" accept=".pub,.txt,text/plain" class="hidden" onchange={loadPubFile}/>
          <button type="button" class="link text-xs" onclick={() => fileInput?.click()} disabled={busy}><Upload size={12}/>Load .pub file</button>
        </div>
        <textarea class="input mono text-xs" rows="3" bind:value={publicKey} placeholder="ssh-ed25519 AAAA..." disabled={busy}></textarea>
      </div>
    {:else}
      <p class="text-xs muted">The controller will generate a new Ed25519 keypair and return the private key once for download.</p>
    {/if}
    {#if error}<div class="error text-xs" role="alert">{error}</div>{/if}
    <div class="row gap-2">
      <button type="button" class="btn small primary" disabled={busy} onclick={createKey}>
        {#if busy}<LoaderCircle size={13} class="animate-spin"/>Creating…{:else}{mode === 'generate' ? 'Generate & select' : 'Import & select'}{/if}
      </button>
      <button type="button" class="btn small" disabled={busy} onclick={() => { open = false; error = ''; }}>Cancel</button>
    </div>
  </div>
{:else}
  <div>
    <button type="button" class="btn small" onclick={() => open = true}><Plus size={13}/>New SSH key</button>
  </div>
{/if}
