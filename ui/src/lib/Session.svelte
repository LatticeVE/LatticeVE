<script lang="ts">
  import '../app.css';
  import { onMount } from 'svelte';
  import type { Snippet } from 'svelte';
  import { LoaderCircle, LogIn } from '@lucide/svelte';
  import { APIError, connect, unwrap } from '$lib/api';
  import type { Principal, Client } from '$lib/api';
  import { Catalog, message } from '$lib/catalog.svelte';
  import type { ConsoleClient } from './consoleClient';
  import Copy from './Copy.svelte';
  import ConsoleFooter from './ConsoleFooter.svelte';

  type Session = {
    me: Principal; catalog: Catalog; client: Client; bearer: boolean;
    upload: ReturnType<typeof connect>['upload'];
    consoleClient: ConsoleClient; signOut: () => Promise<void>;
  };
  let { children, standalone = false }: { children: Snippet<[Session]>; standalone?: boolean } = $props();
  let session = $state.raw<Session>();
  let setup = $state.raw<{ setup_required: boolean; local_sign_in: boolean; local_password_enabled?: boolean }>();
  let providers = $state.raw<string[]>([]);
  let busy = $state('Connecting to LatticeVE…');
  let error = $state('');
  let notice = $state('');
  let setupError = $state('');
  let providersError = $state('');
  let code = $state('');
  let token = $state('');
  let username = $state('');
  let password = $state('');
  let setupUsername = $state('');
  let setupPassword = $state('');
  let setupConfirm = $state('');
  let curPassword = $state('');
  let newPassword = $state('');
  let confirmNewPassword = $state('');
  let changingPassword = $state(false);
  let changePasswordError = $state('');
  let triedBearer = $state(false);
  let triedLocalCode = $state(false);
  let retrySession = $state(false);
  let stop: (() => void) | undefined;
  let mounted = false;
  let cookieAuth: ReturnType<typeof connect> | undefined;

  function reset() {
    stop?.();
    stop = undefined;
    session = undefined;
    code = '';
    token = '';
    username = '';
    password = '';
    setupUsername = '';
    setupPassword = '';
    setupConfirm = '';
    curPassword = '';
    newPassword = '';
    confirmNewPassword = '';
    changePasswordError = '';
    triedBearer = false;
    triedLocalCode = false;
    retrySession = false;
    cookieAuth = undefined;
  }

  function makeAuth(bearer = '') {
    const auth = connect(bearer, () => {
      if (session?.client !== auth.client) return;
      reset();
      void showSignIn('Session expired. Sign in to continue.');
    });
    return auth;
  }

  async function openSession(auth: ReturnType<typeof connect>, bearer: boolean) {
    const me = await auth.identify();
    if (!mounted) return;
    stop?.();
    stop = undefined;
    if (!bearer) cookieAuth = auth;
    const catalog = new Catalog(auth.client, !!(me.capabilities?.system_view || me.capabilities?.system_admin));
    setup = undefined;
    session = {
      me, catalog, client: auth.client, bearer, upload: auth.upload, signOut,
      consoleClient: auth.consoleClient
    };
    if (!standalone) stop = catalog.start();
  }

  async function loadSetup(client: Client) {
    setupError = '';
    try {
      const { response, data } = await client.GET('/auth/setup', { redirect: 'error' });
      if (response.status === 404) {
        setup = undefined;
        return;
      }
      if (response.ok && data) {
        if (setup?.setup_required && !data.setup_required) notice = 'Controller setup is complete. Sign in to continue.';
        setup = data;
        return;
      }
    } catch { /* Keep the last known state when discovery is unavailable. */ }
    setupError = 'Could not check controller setup.';
  }

  async function loadProviders(client: Client) {
    providersError = '';
    try {
      providers = (await unwrap(client.GET('/auth/providers'))).providers;
    } catch {
      providers = [];
      providersError = 'Could not load identity providers.';
    }
  }

  async function loadSignIn(client: Client) {
    await loadSetup(client);
    if (!setup?.setup_required) await loadProviders(client);
  }

  async function showSignIn(reason = '') {
    busy = 'Loading sign-in options…';
    error = reason;
    notice = '';
    try { await loadSignIn(makeAuth().client); }
    finally { busy = ''; }
  }

  async function login(bearer = '') {
    error = '';
    notice = '';
    token = '';
    code = '';
    cookieAuth = undefined;
    retrySession = false;
    if (bearer) triedBearer = true;
    busy = bearer ? 'Signing in…' : 'Connecting to LatticeVE…';
    const browser = makeAuth();
    try {
      if (bearer) {
        const resp = await fetch(location.origin + '/auth/session', {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          headers: { Authorization: `Bearer ${bearer}` }
        });
        if (resp.ok) {
          try {
            const data = await resp.json() as { csrf_token?: string } | null;
            if (data?.csrf_token) browser.setCSRF(data.csrf_token);
          } catch { /* The identify call below sets the token when the session works. */ }
          cookieAuth = browser;
          // Verify cookie persistence before dropping the in-memory bearer.
          try {
            await openSession(browser, false);
            return;
          } catch {
            // A cookie session was created even though it could not be verified;
            // revoke it before falling back to the in-memory bearer.
            try {
              await unwrap(browser.client.POST('/auth/logout'));
              cookieAuth = undefined;
            } catch (e) {
              // 401 means no browser session cookie reached the controller.
              if (e instanceof APIError && e.status === 401) cookieAuth = undefined;
            }
          }
        } else if (resp.status !== 404 && resp.status !== 503) {
          let parsed: { title?: string; detail?: string } = {};
          try { parsed = await resp.json(); } catch {}
          const heading = parsed.title || (resp.status === 401 ? 'Sign in required' : resp.statusText);
          throw new Error(`${resp.status} · ${heading}${parsed.detail ? ': ' + parsed.detail : ''}`);
        }
      }
      await openSession(bearer ? makeAuth(bearer) : browser, !!bearer);
    } catch (e) {
      cookieAuth = undefined;
      retrySession = e instanceof TypeError || (e instanceof APIError && e.status >= 500);
      if (bearer || !(e instanceof APIError && e.status === 401)) {
        error = e instanceof TypeError ? 'Could not reach the controller. Check your connection and try again.' : message(e);
      }
      await loadSignIn(browser.client);
    } finally { busy = ''; }
  }

  function codeError(status: number, setupMode: boolean) {
    const label = setupMode ? 'setup code' : 'sign-in code';
    switch (status) {
      case 400:
      case 401: return `This ${label} is invalid, expired, or already used. Generate a new code on the controller.`;
      case 403: return 'The controller refused this request. Open LatticeVE from its controller URL and try again.';
      case 404:
      case 409: return setupMode ? 'Controller setup is no longer available.' : 'Sign-in with a controller code is no longer available.';
      case 503: return 'The controller could not accept the code right now. Check controller availability and try again.';
      default: return `The controller could not accept the ${label} (HTTP ${status}).`;
    }
  }

  async function redeemCode(setupMode: boolean) {
    const value = code.trim();
    if (!value || busy) return;
    if (setupMode && (setupUsername.trim() || setupPassword || setupConfirm)) {
      if (!setupUsername.trim() || !setupPassword) {
        error = 'Enter both a username and password to create a local admin account, or leave all local account fields blank.';
        return;
      }
      if (setupPassword.length < 12) {
        error = 'Password must be at least 12 characters.';
        return;
      }
      if (setupPassword !== setupConfirm) {
        error = 'Passwords do not match.';
        return;
      }
    }
    code = '';
    if (!setupMode) triedLocalCode = true;
    error = '';
    notice = '';
    retrySession = false;
    busy = setupMode ? 'Setting up LatticeVE…' : 'Signing in…';
    const auth = makeAuth();
    try {
      let status: number | undefined;
      try {
        const { response } = setupMode
          ? await auth.client.POST('/auth/setup', {
            body: setupUsername.trim()
              ? { code: value, username: setupUsername.trim(), password: setupPassword }
              : { code: value },
            redirect: 'error'
          })
          : await auth.client.POST('/auth/local-login', {
            body: { code: value }, redirect: 'error'
          });
        status = response.status;
        if (status === 204) {
          setupUsername = '';
          setupPassword = '';
          setupConfirm = '';
          await openSession(auth, false);
          return;
        }
        retrySession = status >= 500;
        error = codeError(status, setupMode);
      } catch (e) {
        retrySession = true;
        error = status === 204
          ? (e instanceof APIError && e.status === 401
            ? 'The code was accepted, but the browser session is missing. Enable cookies for the controller and sign in again.'
            : 'The code was accepted, but the browser session could not be verified. Use Retry browser session before requesting a new code.')
          : 'Could not reach the controller to submit the code. Use Retry browser session before requesting a new code.';
      }
      if (setupMode || status === 404 || status === 409 || status === 503 || status === undefined) {
        await loadSetup(auth.client);
        if (setupMode && !setup?.setup_required) {
          if (setup && status !== 204) {
            // Another tab (or a response that was interrupted) may already have set the cookie.
            try {
              await openSession(auth, false);
              return;
            } catch { error = ''; }
          }
          await loadProviders(auth.client);
        }
      }
    } finally { busy = ''; }
  }

  async function loginWithPassword() {
    const u = username.trim();
    const pw = password;
    if (!u || !pw || busy) return;
    password = '';
    error = '';
    notice = '';
    retrySession = false;
    busy = 'Signing in…';
    const auth = makeAuth();
    try {
      const { response } = await auth.client.POST('/auth/password-login', {
        body: { username: u, password: pw }, redirect: 'error'
      });
      if (response.ok) {
        username = '';
        await openSession(auth, false);
        return;
      }
      if (response.status === 401 || response.status === 400) {
        error = 'Invalid username or password.';
      } else if (response.status === 429) {
        error = 'Account temporarily locked due to too many failed sign-in attempts. Try again later or ask an administrator to unlock it.';
      } else if (response.status === 403) {
        error = 'Cross-origin sign-in is not allowed. Open LatticeVE from its controller URL and try again.';
      } else {
        retrySession = response.status >= 500;
        error = `Could not sign in right now (HTTP ${response.status}).`;
      }
    } catch (e) {
      retrySession = true;
      error = e instanceof TypeError ? 'Could not reach the controller. Check your connection and try again.' : message(e);
    } finally { busy = ''; }
  }

  async function submitForcedPasswordChange(e: Event) {
    e.preventDefault();
    if (!session || changingPassword) return;
    changePasswordError = '';
    if (newPassword.length < 12) {
      changePasswordError = 'New password must be at least 12 characters.';
      return;
    }
    if (newPassword !== confirmNewPassword) {
      changePasswordError = 'New passwords do not match.';
      return;
    }
    if (newPassword === curPassword) {
      changePasswordError = 'New password must differ from current password.';
      return;
    }
    changingPassword = true;
    try {
      await unwrap(session.client.POST('/auth/change-password', {
        body: { current_password: curPassword, new_password: newPassword }
      }));
      curPassword = '';
      newPassword = '';
      confirmNewPassword = '';
      const activeAuth = cookieAuth ?? makeAuth();
      await openSession(activeAuth, session.bearer);
    } catch (err) {
      changePasswordError = message(err);
    } finally {
      changingPassword = false;
    }
  }

  async function signOut() {
    let logoutError = '';
    try {
      const client = cookieAuth?.client ?? (session && !session.bearer ? session.client : undefined);
      if (client) await unwrap(client.POST('/auth/logout'));
    } catch (e) {
      if (!(e instanceof APIError && e.status === 401)) {
        logoutError = `Signed out locally, but the controller could not end the session: ${message(e)}`;
      }
    } finally {
      reset();
      await showSignIn(logoutError);
    }
  }

  onMount(() => {
    mounted = true;
    let theme = 'light';
    try { theme = localStorage.getItem('lattice-theme') ?? theme; } catch { /* Browser storage may be blocked. */ }
    document.documentElement.dataset.theme = theme;
    void login();
    return () => { mounted = false; stop?.(); };
  });
</script>

{#snippet codeForm(setupMode: boolean, primary: boolean)}
  <form class="stack" onsubmit={e=>{e.preventDefault();void redeemCode(setupMode)}}>
    <label class="label">{setupMode ? 'Setup code' : 'Sign-in code'}
      <input class="input mt-1" type="password" bind:value={code} required autocomplete="one-time-code" spellcheck="false" autocapitalize="none"/>
    </label>
    {#if setupMode}
      <details class="alternate">
        <summary>Also create a local admin username &amp; password (optional)</summary>
        <div class="stack">
          <label class="label">Admin username
            <input class="input mt-1 mono" bind:value={setupUsername} minlength="2" maxlength="64" autocomplete="username" spellcheck="false" autocapitalize="none" placeholder="admin"/>
          </label>
          <label class="label">Password (min 12 characters)
            <input class="input mt-1" type="password" bind:value={setupPassword} minlength="12" maxlength="128" autocomplete="new-password"/>
          </label>
          <label class="label">Confirm password
            <input class="input mt-1" type="password" bind:value={setupConfirm} minlength="12" maxlength="128" autocomplete="new-password"/>
          </label>
        </div>
      </details>
    {/if}
    <button class={['btn', {primary}]} disabled={!code.trim()}>{setupMode ? 'Complete setup' : 'Sign in with code'}</button>
  </form>
{/snippet}

{#snippet passwordSignIn(primary: boolean)}
  <form class="stack" onsubmit={e=>{e.preventDefault();void loginWithPassword()}}>
    <label class="label">Username
      <input class="input mt-1 mono" bind:value={username} required autocomplete="username" spellcheck="false" autocapitalize="none"/>
    </label>
    <label class="label">Password
      <input class="input mt-1" type="password" bind:value={password} required autocomplete="current-password"/>
    </label>
    <button class={['btn', {primary}]} disabled={!username.trim() || !password}>Sign in</button>
  </form>
{/snippet}

{#snippet controllerCommand(command: string)}
  <span class="command"><code>{command}</code><Copy value={command}/></span>
{/snippet}

{#snippet controllerSignIn(primary: boolean)}
  <p class="muted">Run {@render controllerCommand('latticeve login-token')} on the controller. The code expires in 10 minutes.</p>
  {@render codeForm(false, primary)}
{/snippet}

{#snippet bearerSignIn(primary: boolean)}
  <form class="stack" onsubmit={e=>{e.preventDefault();void login(token.trim())}}>
    <label class="label">OAuth2 access token<input class="input mt-1" type="password" bind:value={token} required autocomplete="off" spellcheck="false"/></label>
    <button class={['btn', {primary}]} disabled={!token.trim()}>Connect with token</button>
  </form>
{/snippet}

{#if session}
  {#if session.me.must_change_password}
    <div class="auth-shell">
      <main class="flex flex-1 items-center justify-center p-4">
        <section class="panel login-card stack w-full max-w-sm p-7">
          <h1 class="row"><img src="/mark.svg" alt="" width="32"/>LatticeVE</h1>
          <h2>Change your password</h2>
          <p class="muted text-sm">Signed in as <code class="mono">{session.me.subject}</code>. You must set a new password before continuing.</p>
          {#if changePasswordError}<p class="error" role="alert">{changePasswordError}</p>{/if}
          <form class="stack" onsubmit={submitForcedPasswordChange}>
            <label class="label">Current password
              <input class="input mt-1" type="password" bind:value={curPassword} required autocomplete="current-password"/>
            </label>
            <label class="label">New password (min 12 characters)
              <input class="input mt-1" type="password" bind:value={newPassword} required minlength="12" maxlength="128" autocomplete="new-password"/>
            </label>
            <label class="label">Confirm new password
              <input class="input mt-1" type="password" bind:value={confirmNewPassword} required minlength="12" maxlength="128" autocomplete="new-password"/>
            </label>
            <button class="btn primary" disabled={changingPassword}>{changingPassword ? 'Updating…' : 'Update password'}</button>
            <button class="btn" type="button" onclick={() => void signOut()}>Sign out</button>
          </form>
        </section>
      </main>
      <ConsoleFooter />
    </div>
  {:else}
    {@render children(session)}
  {/if}
{:else if busy}
  <div class="auth-shell">
    <div class="flex flex-1 items-center justify-center muted gap-3" role="status"><LoaderCircle class="animate-spin" size={20}/>{busy}</div>
    <ConsoleFooter />
  </div>
{:else}
  {const setupRequired = $derived(setup?.setup_required)}
  <div class="auth-shell">
    <main class="flex flex-1 items-center justify-center p-4">
      <section class={['panel login-card stack w-full p-7', setupRequired ? 'max-w-md' : 'max-w-sm']}>
        <h1 class="row"><img src="/mark.svg" alt="" width="32"/>LatticeVE</h1>
        <h2>{setupRequired ? 'Set up LatticeVE' : 'Sign in to LatticeVE'}</h2>
        {#if notice}<p class="muted" role="status">{notice}</p>{/if}
        {#if error}<p class="error" role="alert">{error}</p>{/if}
        {#if setupError}<p class="error" role="alert">{setupError}</p>{/if}
        {#if setupRequired}
          <p class="muted">Welcome to LatticeVE. Create your first system administrator on the controller shell, then sign in to configure accounts, projects, zones, OIDC, or additional local users.</p>
          <ol class="setup-steps muted">
            <li>On the controller shell, run {@render controllerCommand('latticeve create-admin --username admin')}.</li>
            <li>Once created, continue below to sign in with your new credentials.</li>
          </ol>
          <button class="btn primary" type="button" onclick={() => void showSignIn()}>Continue to sign in</button>
          <details class="alternate">
            <summary>Use a one-time setup code</summary>
            <div class="stack">
              <p class="muted">Alternatively, run {@render controllerCommand('latticeve setup-token')} on the controller and paste the 10-minute code below.</p>
              {@render codeForm(true, false)}
            </div>
          </details>
          <details class="alternate" open={triedBearer}>
            <summary>Sign in with OAuth2 access token</summary>
            <div class="stack">{@render bearerSignIn(false)}</div>
          </details>
        {:else}
          {#if providersError}<p class="error" role="alert">{providersError}</p>{/if}
          {#if setup?.local_password_enabled}
            {@render passwordSignIn(!providers.length)}
          {/if}
          {#if providers.length}
            <div class="providers">
              {#each providers as provider (provider)}
                <a class={['btn provider', {primary: !setup?.local_password_enabled && providers.length === 1}]} data-sveltekit-reload href={'/auth/login?'+new URLSearchParams({ provider, redirect: location.pathname + location.search + location.hash })}><LogIn size={15}/><span>Sign in with {provider}</span></a>
              {/each}
            </div>
          {/if}
          {#if setup?.local_sign_in}
            {#if providers.length || setup?.local_password_enabled}
              <details class="alternate" open={triedLocalCode}>
                <summary>Use a controller code</summary>
                <div class="stack">{@render controllerSignIn(false)}</div>
              </details>
            {:else}
              {@render controllerSignIn(true)}
            {/if}
          {/if}
          {#if providers.length || setup?.local_sign_in || setup?.local_password_enabled}
            <details class="alternate" open={triedBearer}>
              <summary>Advanced: OAuth2 access token</summary>
              <div class="stack">{@render bearerSignIn(false)}</div>
            </details>
          {:else}
            {@render bearerSignIn(true)}
          {/if}
        {/if}
        {#if retrySession || setupError || providersError}
          <button class="btn" type="button" onclick={()=>login()}>Retry browser session</button>
        {/if}
      </section>
    </main>
    <ConsoleFooter />
  </div>
{/if}

<style>
  .auth-shell{min-height:100dvh;display:flex;flex-direction:column}
  .login-card{box-shadow:0 6px 28px rgba(0, 21, 41, 0.08);border-top:3px solid var(--primary)}
  .setup-steps{list-style:decimal;padding-inline-start:1.4em}
  .setup-steps li + li{margin-top:4px}
  .command{display:inline-flex;align-items:center;gap:4px;max-width:100%;vertical-align:middle;color:var(--fg);background:var(--raised);padding-inline:4px;border-radius:4px}
  .command code{min-width:0;overflow-wrap:anywhere}
  .providers{display:grid;gap:8px}
  .provider{min-width:0;justify-content:flex-start;text-align:left;white-space:normal;overflow-wrap:anywhere;padding-block:6px}
  .provider span{min-width:0}
  .alternate{border-top:1px solid var(--line)}
  .alternate summary{padding:8px 0;color:var(--accent);cursor:pointer}
  .alternate > div{padding-top:4px}
</style>
