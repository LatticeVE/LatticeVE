<script lang="ts">
  import { KeyRound, LockOpen, Shield, Trash2, UserCheck, UserX } from '@lucide/svelte';
  import { Dialog } from 'bits-ui';
  import { unwrap, type Client, type Principal } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import type { components } from './schema';

  type LocalUser = components['schemas']['LocalUser'];

  let { catalog, client, me, notify, openCreate = $bindable(false) }: {
    catalog: Catalog; client: Client; me: Principal;
    notify: (msg: string) => void; openCreate?: boolean;
  } = $props();

  const users = $derived((catalog.data['local-users'] ?? []) as LocalUser[]);
  const isAdmin = $derived(!me.capabilities || me.capabilities.system_admin);

  let busy = $state(false);
  let formError = $state('');

  // Create form state
  let username = $state('');
  let displayName = $state('');
  let email = $state('');
  let password = $state('');
  let confirmPassword = $state('');
  let systemRole = $state<'' | 'system_admin' | 'system_reader'>('');
  let mustChangePassword = $state(false);

  // Reset password modal state
  let resetTarget = $state<LocalUser | null>(null);
  let resetPassword = $state('');
  let resetConfirm = $state('');
  let resetMustChange = $state(true);
  let resetError = $state('');

  function resetCreateForm() {
    username = '';
    displayName = '';
    email = '';
    password = '';
    confirmPassword = '';
    systemRole = '';
    mustChangePassword = false;
    formError = '';
  }

  function isLocked(u: LocalUser): boolean {
    return !!u.locked_until && new Date(u.locked_until).getTime() > Date.now();
  }

  async function submitCreate(e: Event) {
    e.preventDefault();
    formError = '';
    if (password.length < 12) {
      formError = 'Password must be at least 12 characters.';
      return;
    }
    if (password !== confirmPassword) {
      formError = 'Passwords do not match.';
      return;
    }
    busy = true;
    try {
      await unwrap(client.POST('/api/v1/local-users', {
        body: {
          username: username.trim(),
          password,
          display_name: displayName.trim(),
          email: email.trim(),
          system_role: systemRole,
          must_change_password: mustChangePassword
        }
      }));
      openCreate = false;
      resetCreateForm();
      await catalog.refresh();
      notify('Local user created.');
    } catch (err) {
      formError = message(err);
    } finally {
      busy = false;
    }
  }

  async function toggleState(u: LocalUser) {
    const nextState = u.state === 'active' ? 'disabled' : 'active';
    busy = true;
    try {
      await unwrap(client.PATCH('/api/v1/local-users/{userID}', {
        params: { path: { userID: u.id } },
        body: { state: nextState }
      }));
      await catalog.refresh();
      notify(`User ${u.username} ${nextState === 'active' ? 'enabled' : 'disabled'}.`);
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }

  async function unlockUser(u: LocalUser) {
    busy = true;
    try {
      await unwrap(client.PATCH('/api/v1/local-users/{userID}', {
        params: { path: { userID: u.id } },
        body: { unlock: true }
      }));
      await catalog.refresh();
      notify(`User ${u.username} unlocked.`);
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }

  async function updateRole(u: LocalUser, role: '' | 'system_admin' | 'system_reader') {
    busy = true;
    try {
      await unwrap(client.PATCH('/api/v1/local-users/{userID}', {
        params: { path: { userID: u.id } },
        body: { system_role: role }
      }));
      await catalog.refresh();
      notify(`Updated system role for ${u.username}.`);
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }

  async function submitReset(e: Event) {
    e.preventDefault();
    if (!resetTarget) return;
    resetError = '';
    if (resetPassword.length < 12) {
      resetError = 'Password must be at least 12 characters.';
      return;
    }
    if (resetPassword !== resetConfirm) {
      resetError = 'Passwords do not match.';
      return;
    }
    busy = true;
    try {
      await unwrap(client.PATCH('/api/v1/local-users/{userID}', {
        params: { path: { userID: resetTarget.id } },
        body: { password: resetPassword, must_change_password: resetMustChange }
      }));
      const uname = resetTarget.username;
      resetTarget = null;
      resetPassword = '';
      resetConfirm = '';
      await catalog.refresh();
      notify(`Password reset for ${uname}. Active sessions and API keys were revoked.`);
    } catch (err) {
      resetError = message(err);
    } finally {
      busy = false;
    }
  }

  async function removeUser(u: LocalUser) {
    if (!confirm(`Delete local user "${u.username}"? All active sessions and API keys for this user will be revoked.`)) return;
    busy = true;
    try {
      await unwrap(client.DELETE('/api/v1/local-users/{userID}', {
        params: { path: { userID: u.id } }
      }));
      await catalog.refresh();
      notify(`Deleted local user ${u.username}.`);
    } catch (err) {
      notify(message(err));
    } finally {
      busy = false;
    }
  }
</script>

<section class="stack">
  {#if catalog.errors['local-users']}
    <div class="error" role="alert">{catalog.errors['local-users']}</div>
  {/if}

  <div class="panel p-4 text-xs muted">
    Passwords are stored with <strong>Argon2id</strong> (64 MiB, 3 iterations) using a unique 128-bit cryptographic salt per password. Accounts lock automatically for 15 minutes after 5 consecutive failed sign-in attempts.
  </div>

  {#if !users.length}
    <div class="panel p-8 text-center stack justify-items-center">
      <p class="font-medium">No local password users yet</p>
      <p class="text-xs muted max-w-md">Create a local account to allow username/password sign-in alongside or instead of SSO / OIDC.</p>
      {#if isAdmin}
        <button class="btn primary mt-2" type="button" onclick={() => { resetCreateForm(); openCreate = true; }}>Create local user</button>
      {/if}
    </div>
  {:else}
    <div class="panel overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-border text-left text-xs muted">
            <th class="p-3">Username</th>
            <th class="p-3">Name / Email</th>
            <th class="p-3">System role</th>
            <th class="p-3">Status</th>
            <th class="p-3">Last login</th>
            {#if isAdmin}<th class="p-3 text-right">Actions</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each users as u (u.id)}
            <tr class="border-b border-border last:border-b-0">
              <td class="p-3 mono font-medium">
                {u.username}
                {#if u.must_change_password}
                  <span class="badge ml-1">Must change PW</span>
                {/if}
              </td>
              <td class="p-3">
                <div>{u.display_name || '—'}</div>
                {#if u.email}<div class="text-xs muted">{u.email}</div>{/if}
              </td>
              <td class="p-3">
                {#if isAdmin}
                  <select class="input text-xs py-1" aria-label={`System role for ${u.username}`} value={u.system_role ?? ''} disabled={busy}
                    onchange={e => void updateRole(u, e.currentTarget.value as '' | 'system_admin' | 'system_reader')}>
                    <option value="">None (project/account scoped)</option>
                    <option value="system_reader">system_reader</option>
                    <option value="system_admin">system_admin</option>
                  </select>
                {:else}
                  <span class="mono text-xs">{u.system_role || 'None'}</span>
                {/if}
              </td>
              <td class="p-3">
                <span class={['badge', u.state === 'active' ? 'ready' : 'error']}>{u.state}</span>
                {#if isLocked(u)}
                  <span class="badge error ml-1">Locked</span>
                {/if}
              </td>
              <td class="p-3 text-xs muted">
                {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}
              </td>
              {#if isAdmin}
                <td class="p-3">
                  <div class="row justify-end gap-1">
                    {#if isLocked(u)}
                      <button class="btn small" type="button" title="Unlock account" disabled={busy} onclick={() => void unlockUser(u)}>
                        <LockOpen size={14}/>Unlock
                      </button>
                    {/if}
                    <button class="btn small" type="button" title="Reset password" disabled={busy} onclick={() => { resetTarget = u; resetPassword = ''; resetConfirm = ''; resetMustChange = true; resetError = ''; }}>
                      <KeyRound size={14}/>Reset password
                    </button>
                    <button class="btn small" type="button" title={u.state === 'active' ? 'Disable user' : 'Enable user'} disabled={busy} onclick={() => void toggleState(u)}>
                      {#if u.state === 'active'}<UserX size={14}/>Disable{:else}<UserCheck size={14}/>Enable{/if}
                    </button>
                    <button class="btn small danger" type="button" title="Delete user" disabled={busy} onclick={() => void removeUser(u)}>
                      <Trash2 size={14}/>
                    </button>
                  </div>
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

<Dialog.Root bind:open={openCreate} onOpenChange={o => { if (!o) resetCreateForm(); }}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content class="modal panel stack max-w-md w-full p-6">
      <Dialog.Title class="text-lg font-semibold row"><Shield size={18}/>Create local user</Dialog.Title>
      <p class="text-xs muted">Users sign in with their username and password on the LatticeVE login screen. Assign project or account roles separately under Team & access.</p>
      {#if formError}<p class="error" role="alert">{formError}</p>{/if}
      <form class="stack" onsubmit={submitCreate}>
        <label class="label">Username
          <input class="input mt-1 mono" bind:value={username} required minlength="2" maxlength="64" autocomplete="off" spellcheck="false" placeholder="alice"/>
        </label>
        <label class="label">Display name (optional)
          <input class="input mt-1" bind:value={displayName} maxlength="128" placeholder="Alice Admin"/>
        </label>
        <label class="label">Email (optional)
          <input class="input mt-1" type="email" bind:value={email} maxlength="320" placeholder="alice@example.com"/>
        </label>
        <label class="label">System role
          <select class="input mt-1" bind:value={systemRole}>
            <option value="">None (assign project/account roles later)</option>
            <option value="system_reader">system_reader (read-only across cluster)</option>
            <option value="system_admin">system_admin (full cluster administrator)</option>
          </select>
        </label>
        <label class="label">Password (min 12 characters)
          <input class="input mt-1" type="password" bind:value={password} required minlength="12" maxlength="128" autocomplete="new-password"/>
        </label>
        <label class="label">Confirm password
          <input class="input mt-1" type="password" bind:value={confirmPassword} required minlength="12" maxlength="128" autocomplete="new-password"/>
        </label>
        <label class="row text-sm">
          <input type="checkbox" bind:checked={mustChangePassword}/>
          <span>Require password change on next sign-in</span>
        </label>
        <div class="row justify-end gap-2 mt-2">
          <button class="btn" type="button" onclick={() => openCreate = false}>Cancel</button>
          <button class="btn primary" disabled={busy}>{busy ? 'Creating…' : 'Create user'}</button>
        </div>
      </form>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>

<Dialog.Root open={!!resetTarget} onOpenChange={o => { if (!o) resetTarget = null; }}>
  <Dialog.Portal>
    <Dialog.Overlay class="overlay"/>
    <Dialog.Content class="modal panel stack max-w-md w-full p-6">
      <Dialog.Title class="text-lg font-semibold row"><KeyRound size={18}/>Reset password for {resetTarget?.username}</Dialog.Title>
      <p class="text-xs muted">Setting a new password immediately revokes all active browser sessions and API keys for this user.</p>
      {#if resetError}<p class="error" role="alert">{resetError}</p>{/if}
      <form class="stack" onsubmit={submitReset}>
        <label class="label">New password (min 12 characters)
          <input class="input mt-1" type="password" bind:value={resetPassword} required minlength="12" maxlength="128" autocomplete="new-password"/>
        </label>
        <label class="label">Confirm new password
          <input class="input mt-1" type="password" bind:value={resetConfirm} required minlength="12" maxlength="128" autocomplete="new-password"/>
        </label>
        <label class="row text-sm">
          <input type="checkbox" bind:checked={resetMustChange}/>
          <span>Require password change on next sign-in</span>
        </label>
        <div class="row justify-end gap-2 mt-2">
          <button class="btn" type="button" onclick={() => resetTarget = null}>Cancel</button>
          <button class="btn primary" disabled={busy}>{busy ? 'Saving…' : 'Reset password'}</button>
        </div>
      </form>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
