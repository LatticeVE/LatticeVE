<script lang="ts">
  import { KeyRound, KeySquare, Moon, Shield, Sun, User } from '@lucide/svelte';
  import type { Client, Principal } from './api';
  import { unwrap } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { scopedHref } from './scopeLinks';

  let { me, catalog, client, notify }: {
    me: Principal;
    catalog: Catalog;
    client: Client;
    notify: (msg: string) => void;
  } = $props();

  let curPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let busy = $state(false);
  let pwError = $state('');
  let theme = $state<'light' | 'dark'>(document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light');

  const roleLabel = $derived(
    me.capabilities?.system_admin
      ? 'System administrator'
      : me.capabilities?.system_view
        ? 'System reader'
        : 'Member'
  );

  const authSourceLabel = $derived.by(() => {
    if (me.local_user) return 'Local password account';
    if (me.issuer === 'urn:latticeve:local') return 'Break-glass CLI session';
    try {
      return `OIDC (${new URL(me.issuer).host})`;
    } catch {
      return me.issuer || 'Federated identity';
    }
  });

  const activeAPIKeys = $derived(catalog.data['api-keys'].filter(k => k.state === 'active').length);

  function setTheme(next: 'light' | 'dark') {
    theme = next;
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('lattice-theme', next); } catch { /* ignore */ }
    window.dispatchEvent(new CustomEvent('lattice-theme-change', { detail: next }));
  }

  async function submitPassword(e: Event) {
    e.preventDefault();
    pwError = '';
    if (newPassword.length < 12) {
      pwError = 'New password must be at least 12 characters.';
      return;
    }
    if (newPassword !== confirmPassword) {
      pwError = 'New passwords do not match.';
      return;
    }
    busy = true;
    try {
      await unwrap(client.POST('/auth/change-password', {
        body: { current_password: curPassword, new_password: newPassword }
      }));
      curPassword = '';
      newPassword = '';
      confirmPassword = '';
      notify('Password updated. Other browser sessions and API keys were revoked.');
    } catch (err) {
      pwError = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="profile-grid">
  <section class="panel p-6 stack">
    <div class="row gap-3">
      <span class="profile-avatar">{me.subject.slice(0, 2).toUpperCase()}</span>
      <div>
        <h2 class="text-base font-semibold">{me.subject}</h2>
        <p class="text-xs muted">{roleLabel} · {authSourceLabel}</p>
      </div>
    </div>

    <dl class="profile-meta">
      <div>
        <dt><User size={13}/>Username / Subject</dt>
        <dd class="mono">{me.subject}</dd>
      </div>
      <div>
        <dt><Shield size={13}/>System role</dt>
        <dd>{roleLabel}</dd>
      </div>
      <div>
        <dt>Sign-in method</dt>
        <dd>{authSourceLabel}</dd>
      </div>
      {#if me.expires_at}
        <div>
          <dt>Current session expires</dt>
          <dd>{new Date(me.expires_at).toLocaleString()}</dd>
        </div>
      {/if}
    </dl>

    <div class="border-t border-border pt-4 flex items-center justify-between gap-3 flex-wrap">
      <div>
        <p class="text-sm font-medium">Personal API keys</p>
        <p class="text-xs muted">{activeAPIKeys} active {activeAPIKeys === 1 ? 'key' : 'keys'} for CLI, Terraform, and automation.</p>
      </div>
      <a class="btn" href={scopedHref('/api-keys', catalog.scope)}><KeySquare size={15}/>Manage API keys</a>
    </div>
  </section>

  <div class="stack">
    <section class="panel p-6 stack">
      <h2 class="text-base font-semibold row gap-2"><KeyRound size={16}/>Password &amp; security</h2>
      {#if me.local_user}
        <p class="text-xs muted">Changing your password keeps this browser session active and revokes all other sessions and personal API keys.</p>
        {#if pwError}<p class="error" role="alert">{pwError}</p>{/if}
        <form class="stack" onsubmit={submitPassword}>
          <label class="label">Current password
            <input class="input mt-1" type="password" bind:value={curPassword} required autocomplete="current-password"/>
          </label>
          <label class="label">New password (min 12 characters)
            <input class="input mt-1" type="password" bind:value={newPassword} required minlength="12" maxlength="128" autocomplete="new-password"/>
          </label>
          <label class="label">Confirm new password
            <input class="input mt-1" type="password" bind:value={confirmPassword} required minlength="12" maxlength="128" autocomplete="new-password"/>
          </label>
          <div class="flex justify-end">
            <button class="btn primary" disabled={busy || !curPassword || !newPassword || !confirmPassword}>{busy ? 'Updating…' : 'Update password'}</button>
          </div>
        </form>
      {:else}
        <p class="text-sm muted">Password and MFA settings for this account are managed by your identity provider ({authSourceLabel}).</p>
      {/if}
    </section>

    <section class="panel p-6 stack">
      <h2 class="text-base font-semibold">Appearance</h2>
      <p class="text-xs muted">Choose how LatticeVE looks in this browser.</p>
      <div class="row gap-2">
        <button type="button" class={['btn', { primary: theme === 'light' }]} onclick={() => setTheme('light')}><Sun size={15}/>Light</button>
        <button type="button" class={['btn', { primary: theme === 'dark' }]} onclick={() => setTheme('dark')}><Moon size={15}/>Dark</button>
      </div>
    </section>
  </div>
</div>

<style>
  .profile-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 16px;
    align-items: start;
  }
  .profile-avatar {
    width: 44px;
    height: 44px;
    border-radius: 50%;
    background: var(--primary);
    color: #fff;
    display: grid;
    place-items: center;
    font-size: 15px;
    font-weight: 600;
    flex: none;
  }
  .profile-meta {
    display: grid;
    gap: 10px;
    margin: 0;
  }
  .profile-meta > div {
    display: grid;
    gap: 2px;
  }
  .profile-meta dt {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--muted);
  }
  .profile-meta dd {
    margin: 0;
    font-size: 13.5px;
    color: var(--fg);
    overflow-wrap: anywhere;
  }
</style>
