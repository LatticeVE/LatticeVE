<script lang="ts">
  import { CheckCircle2, ChevronDown, ChevronRight, KeyRound, LoaderCircle, Pencil, Plus, Power, ShieldCheck, Trash2, TriangleAlert, X } from '@lucide/svelte';
  import { Dialog } from 'bits-ui';
  import type { Client, Principal } from './api';
  import { unwrap } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import type { components } from './schema';
  import Badge from './Badge.svelte';
  import Copy from './Copy.svelte';

  type OIDCProvider = components['schemas']['OIDCProvider'];
  type ProviderUpdate = components['schemas']['OIDCProviderUpdate'];
  type Discovery = components['schemas']['OIDCDiscoveryResult'];
  type Removal = { provider: OIDCProvider; action: 'disable' | 'delete' };
  type SignInCheck = { blocked: boolean; detail: string };

  let { catalog, client, me, notify, openCreate = $bindable(false) }: {
    catalog: Catalog; client: Client; me: Principal; notify: (msg: string) => void; openCreate?: boolean;
  } = $props();

  const canAdmin = $derived(!me.capabilities || me.capabilities.system_admin);
  const providers = $derived(catalog.data['oidc-providers'] as OIDCProvider[]);
  const callbackURL = $derived(`${location.origin}/auth/callback`);
  const uid = $props.id();
  const issuerInputID = `${uid}-issuer`;

  let modalOpen = $state(false);
  let editing = $state<OIDCProvider | undefined>();
  let busy = $state(false);
  let testing = $state(false);
  let advanced = $state(false);
  let formError = $state('');
  let discovery = $state<Discovery | undefined>();
  let editReview = $state.raw<{ provider: OIDCProvider; body: ProviderUpdate }>();
  let editCheck = $state.raw<SignInCheck>();
  let rowTest = $state<Record<string, { status: 'loading' | 'ok' | 'error'; detail?: string }>>({});
  let removalOpen = $state(false);
  let removal = $state.raw<Removal>();
  let signInCheck = $state.raw<SignInCheck>();
  let removalError = $state('');

  let name = $state('');
  let displayName = $state('');
  let issuer = $state('');
  let clientID = $state('');
  let clientSecret = $state('');
  let redirectURL = $state('');
  let scopes = $state('openid profile email');
  let authURL = $state('');
  let tokenURL = $state('');
  let jwksURL = $state('');
  let enabled = $state(true);

  $effect(() => {
    if (openCreate) {
      openCreate = false;
      startCreate();
    }
  });

  function startCreate() {
    editing = undefined;
    name = '';
    displayName = '';
    issuer = '';
    clientID = '';
    clientSecret = '';
    redirectURL = callbackURL;
    scopes = 'openid profile email';
    authURL = '';
    tokenURL = '';
    jwksURL = '';
    enabled = true;
    advanced = false;
    backToEdit();
    discovery = undefined;
    modalOpen = true;
  }

  function startEdit(p: OIDCProvider) {
    editing = p;
    name = p.name;
    displayName = p.display_name;
    issuer = p.issuer;
    clientID = p.client_id;
    clientSecret = '';
    redirectURL = p.redirect_url;
    scopes = p.scopes.join(' ');
    authURL = p.auth_url ?? '';
    tokenURL = p.token_url ?? '';
    jwksURL = p.jwks_url ?? '';
    advanced = !!(authURL || tokenURL || jwksURL);
    backToEdit();
    discovery = undefined;
    modalOpen = true;
  }

  function backToEdit() {
    editReview = undefined;
    editCheck = undefined;
    formError = '';
  }

  async function testDiscovery() {
    formError = '';
    discovery = undefined;
    testing = true;
    try {
      const res = await unwrap(client.POST('/api/v1/cluster/oidc-providers/test', {
        body: { issuer: issuer.trim() }
      }));
      discovery = res.discovery;
      if (res.discovery.issuer) {
        issuer = res.discovery.issuer;
      }
    } catch (e) {
      formError = message(e);
    } finally {
      testing = false;
    }
  }

  async function testRowDiscovery(p: OIDCProvider) {
    rowTest = { ...rowTest, [p.id]: { status: 'loading' } };
    try {
      const res = await unwrap(client.POST('/api/v1/cluster/oidc-providers/test', {
        body: { issuer: p.issuer }
      }));
      rowTest = { ...rowTest, [p.id]: { status: 'ok', detail: res.discovery.authorization_endpoint } };
    } catch (e) {
      rowTest = { ...rowTest, [p.id]: { status: 'error', detail: message(e) } };
    }
  }

  async function updateProvider(provider: OIDCProvider, body: ProviderUpdate) {
    await unwrap(client.PATCH('/api/v1/cluster/oidc-providers/{providerID}', {
      params: { path: { providerID: provider.id } },
      body
    }));
    notify(`Updated SSO provider ${body.display_name || body.name || provider.display_name || provider.name}`);
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (busy || testing) return;
    formError = '';
    busy = true;
    const settings = {
      name: name.trim(),
      display_name: displayName.trim(),
      issuer: issuer.trim(),
      client_id: clientID.trim(),
      redirect_url: redirectURL.trim(),
      auth_url: authURL.trim(),
      token_url: tokenURL.trim(),
      jwks_url: jwksURL.trim(),
      scopes: scopes.trim().split(/\s+/).filter(Boolean)
    };
    const secret = clientSecret.trim();
    const original = editing;
    try {
      if (original) {
        const changesSignIn = !!secret ||
          settings.name !== original.name ||
          settings.issuer !== original.issuer ||
          settings.client_id !== original.client_id ||
          settings.redirect_url !== original.redirect_url ||
          settings.auth_url !== (original.auth_url ?? '') ||
          settings.token_url !== (original.token_url ?? '') ||
          settings.jwks_url !== (original.jwks_url ?? '') ||
          settings.scopes.join(' ') !== original.scopes.join(' ');
        if (changesSignIn) {
          const provider = providers.find(p => p.id === original.id) ?? original;
          const body: ProviderUpdate = { ...settings, ...(secret ? { client_secret: secret } : {}) };
          if (provider.enabled) {
            editReview = { provider, body };
            editCheck = await checkSignIn(provider);
            return;
          }
          await updateProvider(provider, body);
        } else {
          await updateProvider(original, { display_name: settings.display_name });
        }
      } else {
        await unwrap(client.POST('/api/v1/cluster/oidc-providers', {
          body: { ...settings, preset: 'oidc', client_secret: secret, enabled }
        }));
        notify(`Added SSO provider ${settings.display_name || settings.name}`);
      }
      modalOpen = false;
      await catalog.refresh();
    } catch (err) {
      formError = message(err);
    } finally {
      busy = false;
    }
  }

  async function confirmEdit() {
    if (busy || !editReview || !editCheck || editCheck.blocked) return;
    const { provider, body } = editReview;
    busy = true;
    formError = '';
    try {
      editCheck = await checkSignIn(provider);
      if (editCheck.blocked) return;
      await updateProvider(provider, body);
      modalOpen = false;
      backToEdit();
      await catalog.refresh();
    } catch (err) {
      formError = message(err);
    } finally {
      busy = false;
    }
  }

  async function enable(p: OIDCProvider) {
    busy = true;
    try {
      await unwrap(client.PATCH('/api/v1/cluster/oidc-providers/{providerID}', {
        params: { path: { providerID: p.id } },
        body: { enabled: true }
      }));
      notify(`${p.display_name || p.name} enabled`);
      await catalog.refresh();
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }

  async function checkSignIn(provider: OIDCProvider): Promise<SignInCheck> {
    const unverified = 'Could not verify the controller’s sign-in options. To avoid lockout, no change is allowed until sign-in options can be checked.';
    try {
      const [{ providers: advertised }, setup] = await Promise.all([
        unwrap(client.GET('/auth/providers', { redirect: 'error' })),
        unwrap(client.GET('/auth/setup', { redirect: 'error' }))
      ]);
      if (!Array.isArray(advertised) || !advertised.every(name => typeof name === 'string' && name.trim())
        || typeof setup.setup_required !== 'boolean' || typeof setup.local_sign_in !== 'boolean') {
        return { blocked: true, detail: unverified };
      }
      if (!advertised.includes(provider.name)) {
        return { blocked: false, detail: 'This provider is not currently advertised on the sign-in page.' };
      }
      const alternative = !setup.setup_required && advertised.find(name => name !== provider.name);
      if (alternative) {
        return { blocked: false, detail: `The sign-in page also advertises ${alternative}. Test that you can sign in with an administrator account in a separate browser session before continuing.` };
      }
      if (!setup.setup_required && (setup.local_sign_in || setup.local_admin_password_enabled)) {
        return { blocked: false, detail: 'This is the last SSO sign-in option. Local administrator sign-in is available. Make sure you can sign in with a local administrator account or controller code before continuing.' };
      }
      return { blocked: true, detail: 'This is the last available sign-in option. To avoid lockout, enable and test another administrator sign-in method before continuing.' };
    } catch {
      return { blocked: true, detail: unverified };
    }
  }

  async function startRemoval(provider: OIDCProvider, action: Removal['action']) {
    const target = { provider, action };
    removal = target;
    removalError = '';
    signInCheck = undefined;
    removalOpen = true;
    const check = await checkSignIn(provider);
    if (removalOpen && removal === target) signInCheck = check;
  }

  async function confirmRemoval() {
    if (busy || !removal || !signInCheck || signInCheck.blocked) return;
    const { provider, action } = removal;
    busy = true;
    removalError = '';
    try {
      // The other sign-in methods may have changed while the dialog was open.
      signInCheck = await checkSignIn(provider);
      if (signInCheck.blocked) return;
      const params = { path: { providerID: provider.id } };
      if (action === 'disable') {
        await unwrap(client.PATCH('/api/v1/cluster/oidc-providers/{providerID}', { params, body: { enabled: false } }));
        notify(`${provider.display_name || provider.name} disabled`);
      } else {
        await unwrap(client.DELETE('/api/v1/cluster/oidc-providers/{providerID}', { params }));
        notify(`Deleted SSO provider ${provider.display_name || provider.name}`);
      }
      removalOpen = false;
      await catalog.refresh();
    } catch (err) {
      removalError = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="stack">
  <section class="panel p-5 row flex-wrap justify-between gap-4 settings-copy">
    <div class="grid gap-1 min-w-0">
      <div class="row">
        <ShieldCheck size={17} class="text-primary"/>
        <h2>Callback Redirect URI</h2>
      </div>
      <p class="text-xs muted">Register this callback URL in your OpenID Connect identity provider (e.g. Klock.id). Changes take effect immediately without restarting LatticeVE.</p>
    </div>
    <div class="row callback-pill">
      <span class="mono text-xs">{callbackURL}</span>
      <Copy value={callbackURL}/>
    </div>
  </section>

  {#if catalog.errors['oidc-providers']}
    <div class="error" role="alert">{catalog.errors['oidc-providers']}</div>
  {/if}

  {#if !providers.length}
    <section class="panel p-10 text-center grid justify-items-center gap-3">
      <span class="empty-badge"><KeyRound size={22}/></span>
      <h2>No SSO / OIDC providers configured</h2>
      <p class="muted max-w-md">Connect an OpenID Connect identity provider so users can sign in with a single click instead of pasting OAuth2 access tokens.</p>
      {#if canAdmin}
        <button class="btn primary mt-2" type="button" onclick={startCreate}><Plus size={15}/>Add provider</button>
      {/if}
    </section>
  {:else}
    <div class="grid gap-3">
      {#each providers as p (p.id)}
        {const test = $derived(rowTest[p.id])}
        <section class="panel p-5 provider-card">
          <div class="row flex-wrap gap-3">
            <div class="provider-identity grid gap-1">
              <div class="row flex-wrap">
                <h2>{p.display_name || p.name}</h2>
                <Badge value={p.enabled ? 'enabled' : 'disabled'}/>
                <span class="mono text-xs muted">slug: {p.name}</span>
              </div>
              <div class="row flex-wrap text-xs muted gap-x-4 gap-y-1">
                <span class="row provider-value"><span>Issuer: <span class="mono text-ink">{p.issuer}</span></span><Copy value={p.issuer}/></span>
                <span class="row provider-value"><span>Client ID: <span class="mono text-ink">{p.client_id}</span></span><Copy value={p.client_id}/></span>
                <span>Scopes: <span class="mono">{p.scopes.join(' ')}</span></span>
              </div>
              {#if test?.status === 'ok'}
                <p class="text-xs text-healthy row mt-1"><CheckCircle2 size={14} class="shrink-0"/>Discovery metadata retrieved; sign-in was not tested.</p>
                <p class="text-xs mono muted">{test.detail}</p>
              {:else if test?.status === 'error'}
                <p class="text-xs text-error mt-1">{test.detail}</p>
              {/if}
            </div>
            {#if canAdmin}
              <div class="row flex-wrap">
                <button class="btn small" type="button" disabled={test?.status === 'loading'} onclick={() => testRowDiscovery(p)}>
                  {#if test?.status === 'loading'}<LoaderCircle size={13} class="animate-spin"/>{/if}Test discovery
                </button>
                <button class="btn small" type="button" disabled={busy} onclick={() => p.enabled ? startRemoval(p, 'disable') : enable(p)}>
                  <Power size={13}/>{p.enabled ? 'Disable' : 'Enable'}
                </button>
                <button class="btn small" type="button" disabled={busy} onclick={() => startEdit(p)}><Pencil size={13}/>Edit</button>
                <button class="btn small danger-outline" type="button" disabled={busy} onclick={() => startRemoval(p, 'delete')}><Trash2 size={13}/>Delete</button>
              </div>
            {/if}
          </div>
        </section>
      {/each}
    </div>
  {/if}
</div>

{#snippet signInStatus(check: SignInCheck | undefined)}
  {#if check}
    <div class={['sign-in-check row items-start', { error: check.blocked }]} role={check.blocked ? 'alert' : 'status'}>
      <TriangleAlert size={16} class="shrink-0"/>
      <p>{check.detail}</p>
    </div>
  {:else}
    <p class="row muted" role="status"><LoaderCircle size={15} class="animate-spin"/>Checking sign-in options…</p>
  {/if}
{/snippet}

<Dialog.Root bind:open={modalOpen}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content
      class="floating fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(600px,94vw)] max-h-[90dvh] overflow-y-auto p-6"
      escapeKeydownBehavior={busy ? 'ignore' : 'close'}
      interactOutsideBehavior={busy ? 'ignore' : 'close'}
    >
      <div class="row mb-4">
        <Dialog.Title class="text-lg font-semibold">{editReview ? 'Review SSO sign-in changes' : editing ? 'Edit SSO / OIDC provider' : 'Add SSO / OIDC provider'}</Dialog.Title>
        <span class="spacer"></span>
        <Dialog.Close class="icon" aria-label="Close" disabled={busy}><X size={18}/></Dialog.Close>
      </div>
      {#if editReview}
        <div class="stack settings-copy">
          <Dialog.Description class="muted">
            Changes to <strong class="text-ink">{editReview.provider.display_name || editReview.provider.name}</strong>
            may interrupt new sign-ins. Discovery does not verify credentials or callback settings.
          </Dialog.Description>
          {@render signInStatus(editCheck)}
          {#if formError}<p class="error" role="alert">{formError}</p>{/if}
          <div class="row flex-wrap justify-end">
            <button class="btn" type="button" disabled={busy} onclick={backToEdit}>Back to edit</button>
            <button class="btn primary" type="button" disabled={busy || !editCheck || editCheck.blocked} onclick={confirmEdit}>
              {#if busy}<LoaderCircle size={14} class="animate-spin"/>{/if}Save sign-in changes
            </button>
          </div>
        </div>
      {:else}
      <form class="stack provider-form" onsubmit={save}>
        <div class="grid sm:grid-cols-2 gap-3">
          <label class="grid gap-1">
            <span class="label">Provider slug</span>
            <input class="input mono" bind:value={name} required placeholder="Klock.id"/>
          </label>
          <label class="grid gap-1">
            <span class="label">Display name</span>
            <input class="input" bind:value={displayName} placeholder="Klock.id"/>
          </label>
        </div>

        <div class="grid gap-1">
          <label class="label" for={issuerInputID}>Issuer URL (HTTPS)</label>
          <div class="row flex-wrap issuer-field">
            <input id={issuerInputID} class="input mono" type="url" bind:value={issuer} required placeholder="https://auth.klock.id/t/<tenant-id>"/>
            <button class="btn" type="button" disabled={busy || testing || !issuer.trim()} onclick={testDiscovery}>
              {#if testing}<LoaderCircle size={14} class="animate-spin"/>{/if}Test discovery
            </button>
          </div>
          <p class="text-xs muted">Discovery checks provider metadata only. It does not test credentials, callback settings, or sign-in.</p>
        </div>

        {#if discovery}
          <div class="panel p-3 text-xs grid gap-1 bg-(--raised)">
            <div class="row text-healthy font-medium"><CheckCircle2 size={14}/>Discovery metadata retrieved</div>
            <div class="muted">Issuer: <span class="mono text-ink">{discovery.issuer}</span></div>
            <div class="muted">Auth: <span class="mono text-ink">{discovery.authorization_endpoint}</span></div>
            <div class="muted">Token: <span class="mono text-ink">{discovery.token_endpoint}</span></div>
          </div>
        {/if}

        <div class="grid sm:grid-cols-2 gap-3">
          <label class="grid gap-1">
            <span class="label">Client ID</span>
            <input class="input mono" bind:value={clientID} required placeholder="latticeve-ui"/>
          </label>
          <label class="grid gap-1">
            <span class="label">Client Secret {editing ? '(leave blank to keep)' : ''}</span>
            <input class="input mono" type="password" bind:value={clientSecret} required={!editing} autocomplete="new-password" placeholder={editing ? 'Unchanged' : 'Required'}/>
          </label>
        </div>

        <label class="grid gap-1">
          <span class="label">Redirect URL</span>
          <input class="input mono" type="url" bind:value={redirectURL} required/>
        </label>

        <label class="grid gap-1">
          <span class="label">Scopes</span>
          <input class="input mono" bind:value={scopes} placeholder="openid profile email"/>
        </label>

        {#if !editing}
          <label class="row text-sm">
            <input type="checkbox" bind:checked={enabled}/>
            <span>Enable provider on the sign-in page</span>
          </label>
        {/if}

        <button type="button" class="link justify-start" onclick={() => advanced = !advanced}>
          {#if advanced}<ChevronDown size={14}/>{:else}<ChevronRight size={14}/>{/if}
          Advanced endpoint overrides (optional)
        </button>

        {#if advanced}
          <div class="grid gap-3 pl-3 border-l border-border">
            <label class="grid gap-1"><span class="label">Authorization URL</span><input class="input mono" type="url" bind:value={authURL} placeholder="Auto-discovered from issuer"/></label>
            <label class="grid gap-1"><span class="label">Token URL</span><input class="input mono" type="url" bind:value={tokenURL} placeholder="Auto-discovered from issuer"/></label>
            <label class="grid gap-1"><span class="label">JWKS URL</span><input class="input mono" type="url" bind:value={jwksURL} placeholder="Auto-discovered from issuer"/></label>
          </div>
        {/if}

        {#if formError}<p class="error" role="alert">{formError}</p>{/if}

        <div class="row justify-end gap-2 pt-2">
          <button class="btn" type="button" disabled={busy} onclick={() => modalOpen = false}>Cancel</button>
          <button class="btn primary" type="submit" disabled={busy || testing}>
            {#if busy}<LoaderCircle size={14} class="animate-spin"/>{/if}
            {editing ? 'Save changes' : 'Create provider'}
          </button>
        </div>
      </form>
      {/if}
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<Dialog.Root bind:open={removalOpen}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content
      class="floating fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[min(440px,94vw)] max-h-[90dvh] overflow-y-auto p-5 stack settings-copy"
      escapeKeydownBehavior={busy ? 'ignore' : 'close'}
      interactOutsideBehavior={busy ? 'ignore' : 'close'}
    >
      {#if removal}
        <Dialog.Title class="text-lg font-semibold">{removal.action === 'disable' ? 'Disable' : 'Delete'} SSO provider</Dialog.Title>
        <Dialog.Description class="muted">
          <strong class="text-ink">{removal.provider.display_name || removal.provider.name}</strong> ({removal.provider.name})
          {#if removal.action === 'disable'}
            will be disabled. Users will not be able to start new sign-ins with this provider until it is enabled again.
          {:else}
            will be permanently deleted. Users will not be able to start new sign-ins using this configuration.
          {/if}
        </Dialog.Description>

        {@render signInStatus(signInCheck)}
        {#if removalError}<p class="error" role="alert">{removalError}</p>{/if}

        <div class="row flex-wrap justify-end">
          <button class="btn" type="button" disabled={busy} onclick={() => removalOpen = false}>Cancel</button>
          <button class="btn danger-outline" type="button" disabled={busy || !signInCheck || signInCheck.blocked} onclick={confirmRemoval}>
            {#if busy}<LoaderCircle size={14} class="animate-spin"/>{/if}
            {removal.action === 'disable' ? 'Disable provider' : 'Delete provider'}
          </button>
        </div>
      {/if}
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<style>
  .settings-copy, .provider-card, .provider-form { min-width: 0; overflow-wrap: anywhere; }
  .provider-identity { flex: 1 1 20rem; min-width: 0; }
  .provider-value, .provider-value > span, .callback-pill, .callback-pill > span, .provider-form .input { min-width: 0; }
  .provider-value, .callback-pill { max-width: 100%; }
  .issuer-field .input { flex: 1 1 16rem; }
  .callback-pill { padding: 7px 10px; border-radius: 8px; background: var(--raised); border: 1px solid var(--line); }
  .sign-in-check:not(.error) { color: var(--warning); }
  .empty-badge { width: 46px; height: 46px; border-radius: 12px; display: grid; place-items: center; background: var(--raised); border: 1px solid var(--line); color: var(--muted); }
  .danger-outline { color: var(--danger); border-color: color-mix(in srgb, var(--danger) 35%, var(--border-strong)); }
  .danger-outline:enabled:hover { background: color-mix(in srgb, var(--danger) 12%, var(--raised)); border-color: var(--danger); color: var(--danger); }
</style>
