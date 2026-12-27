<script lang="ts">
  import { CheckCircle2, LoaderCircle, Mail, Send, TriangleAlert } from '@lucide/svelte';
  import type { Client, Principal } from './api';
  import { unwrap } from './api';
  import { message } from './catalog.svelte';
  import type { components } from './schema';

  type SMTPSettings = components['schemas']['SMTPSettings'];
  type SMTPUpdate = components['schemas']['SMTPSettingsUpdate'];

  let { client, me, notify }: {
    client: Client; me: Principal; notify: (msg: string) => void;
  } = $props();

  const canAdmin = $derived(!me.capabilities || me.capabilities.system_admin);

  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);
  let saveError = $state('');
  let testing = $state(false);
  let testResult = $state<{ ok: boolean; text: string } | undefined>();

  let enabled = $state(false);
  let host = $state('');
  let port = $state(587);
  let tlsMode = $state<'starttls' | 'tls' | 'none'>('starttls');
  let username = $state('');
  let password = $state('');
  let hasPassword = $state(false);
  let clearPassword = $state(false);
  let fromAddress = $state('');
  let fromName = $state('LatticeVE');
  let notifyInvites = $state(true);
  let notifyAlerts = $state(true);
  let minAlertSeverity = $state<'info' | 'warning' | 'critical'>('warning');
  let recipientsText = $state('');
  let testRecipient = $state('');

  const canTest = $derived(canAdmin && host.trim() !== '' && fromAddress.trim() !== '' && testRecipient.trim() !== '');

  function applySettings(s: SMTPSettings) {
    enabled = s.enabled;
    host = s.host;
    port = s.port || 587;
    tlsMode = s.tls_mode;
    username = s.username;
    hasPassword = s.has_password;
    password = '';
    clearPassword = false;
    fromAddress = s.from_address;
    fromName = s.from_name || 'LatticeVE';
    notifyInvites = s.notify_invites;
    notifyAlerts = s.notify_alerts;
    minAlertSeverity = s.min_alert_severity;
    recipientsText = (s.alert_recipients ?? []).join('\n');
  }

  async function load() {
    loading = true;
    loadError = '';
    try {
      const res = await unwrap(client.GET('/api/v1/cluster/smtp'));
      applySettings(res.smtp);
    } catch (e) {
      loadError = message(e);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void load();
  });

  function parseRecipients(raw: string): string[] {
    return raw
      .split(/[\n,;]+/)
      .map(s => s.trim())
      .filter(Boolean);
  }

  async function saveSettings(e: SubmitEvent) {
    e.preventDefault();
    if (!canAdmin || saving) return;
    saving = true;
    saveError = '';
    try {
      const body: SMTPUpdate = {
        enabled,
        host: host.trim(),
        port: Number(port) || 587,
        tls_mode: tlsMode,
        username: username.trim(),
        from_address: fromAddress.trim(),
        from_name: fromName.trim() || 'LatticeVE',
        notify_invites: notifyInvites,
        notify_alerts: notifyAlerts,
        alert_recipients: parseRecipients(recipientsText),
        min_alert_severity: minAlertSeverity
      };
      if (clearPassword) body.password = '';
      else if (password !== '') body.password = password;

      const res = await unwrap(client.PUT('/api/v1/cluster/smtp', { body }));
      applySettings(res.smtp);
      notify('SMTP settings saved');
    } catch (err) {
      saveError = message(err);
    } finally {
      saving = false;
    }
  }

  async function sendTest(e: SubmitEvent) {
    e.preventDefault();
    if (!canTest || testing) return;
    testing = true;
    testResult = undefined;
    try {
      const res = await unwrap(client.POST('/api/v1/cluster/smtp/test', {
        body: { to: testRecipient.trim() }
      }));
      testResult = { ok: true, text: `Test email sent to ${res.recipient}.` };
    } catch (err) {
      testResult = { ok: false, text: message(err) };
    } finally {
      testing = false;
    }
  }
</script>

<div class="stack gap-4">
  {#if loading}
    <div class="panel p-6 row gap-2 muted">
      <LoaderCircle size={16} class="animate-spin" />
      <span>Loading SMTP settings…</span>
    </div>
  {:else if loadError}
    <div class="error" role="alert">{loadError}</div>
  {:else}
    <form class="panel p-6 stack gap-4" onsubmit={saveSettings}>
      <div class="row justify-between flex-wrap gap-2">
        <div class="row gap-2">
          <Mail size={18} />
          <h2 class="text-base font-semibold">SMTP Server &amp; Notifications</h2>
        </div>
        <label class="row gap-2 text-sm">
          <input type="checkbox" bind:checked={enabled} disabled={!canAdmin} />
          <span>Enable SMTP delivery</span>
        </label>
      </div>

      {#if saveError}
        <div class="error" role="alert">{saveError}</div>
      {/if}

      <div class="grid gap-4 sm:grid-cols-3">
        <label class="stack gap-1 sm:col-span-2">
          <span class="text-xs font-medium muted">SMTP host</span>
          <input class="input" type="text" placeholder="smtp.example.com" bind:value={host} disabled={!canAdmin} required={enabled} />
        </label>
        <label class="stack gap-1">
          <span class="text-xs font-medium muted">Port</span>
          <input class="input" type="number" min="1" max="65535" bind:value={port} disabled={!canAdmin} required />
        </label>
      </div>

      <div class="grid gap-4 sm:grid-cols-3">
        <label class="stack gap-1">
          <span class="text-xs font-medium muted">Security / TLS</span>
          <select class="input" bind:value={tlsMode} disabled={!canAdmin}>
            <option value="starttls">STARTTLS (587)</option>
            <option value="tls">Implicit TLS (465)</option>
            <option value="none">Plaintext (internal relay)</option>
          </select>
        </label>
        <label class="stack gap-1">
          <span class="text-xs font-medium muted">Username</span>
          <input class="input" type="text" autocomplete="username" bind:value={username} disabled={!canAdmin} />
        </label>
        <div class="stack gap-1">
          <label class="stack gap-1">
            <span class="text-xs font-medium muted">Password</span>
            <input
              class="input"
              type="password"
              autocomplete="new-password"
              placeholder={hasPassword ? '•••••••• (saved — leave blank to keep)' : 'Optional'}
              bind:value={password}
              disabled={!canAdmin || clearPassword}
            />
          </label>
          {#if hasPassword}
            <label class="row gap-1.5 text-xs muted">
              <input type="checkbox" bind:checked={clearPassword} disabled={!canAdmin} />
              <span>Clear saved password</span>
            </label>
          {/if}
        </div>
      </div>

      <div class="grid gap-4 sm:grid-cols-2">
        <label class="stack gap-1">
          <span class="text-xs font-medium muted">From address</span>
          <input class="input" type="email" placeholder="noreply@example.com" bind:value={fromAddress} disabled={!canAdmin} required={enabled} />
        </label>
        <label class="stack gap-1">
          <span class="text-xs font-medium muted">From display name</span>
          <input class="input" type="text" placeholder="LatticeVE" bind:value={fromName} disabled={!canAdmin} />
        </label>
      </div>

      <div class="grid gap-4 sm:grid-cols-2 pt-2 border-t border-[var(--border)]">
        <div class="stack gap-2">
          <span class="text-xs font-medium muted">Notification triggers</span>
          <label class="row gap-2 text-sm">
            <input type="checkbox" bind:checked={notifyInvites} disabled={!canAdmin} />
            <span>Send member invite emails</span>
          </label>
          <label class="row gap-2 text-sm">
            <input type="checkbox" bind:checked={notifyAlerts} disabled={!canAdmin} />
            <span>Send alert emails</span>
          </label>
          <label class="stack gap-1 mt-1">
            <span class="text-xs font-medium muted">Minimum alert severity</span>
            <select class="input" bind:value={minAlertSeverity} disabled={!canAdmin || !notifyAlerts}>
              <option value="info">Info</option>
              <option value="warning">Warning</option>
              <option value="critical">Critical</option>
            </select>
          </label>
        </div>
        <label class="stack gap-1">
          <span class="text-xs font-medium muted">Alert recipients (one email per line or comma-separated)</span>
          <textarea
            class="input min-h-[108px]"
            placeholder="ops@example.com&#10;oncall@example.com"
            bind:value={recipientsText}
            disabled={!canAdmin || !notifyAlerts}
          ></textarea>
        </label>
      </div>

      {#if canAdmin}
        <div class="row justify-end">
          <button class="btn primary" type="submit" disabled={saving}>
            {#if saving}<LoaderCircle size={15} class="animate-spin" />{/if}
            <span>Save settings</span>
          </button>
        </div>
      {/if}
    </form>

    <form class="panel p-6 stack gap-3" onsubmit={sendTest}>
      <h2 class="text-base font-semibold">Test Email Delivery</h2>
      <p class="text-sm muted">Save your SMTP host and sender address above, then send a test message to verify connectivity and credentials.</p>
      <div class="row gap-2 flex-wrap">
        <input
          class="input flex-1 min-w-[240px]"
          type="email"
          placeholder="admin@example.com"
          bind:value={testRecipient}
          disabled={!canAdmin || testing}
        />
        <button class="btn" type="submit" disabled={!canTest || testing}>
          {#if testing}<LoaderCircle size={15} class="animate-spin" />{:else}<Send size={15} />{/if}
          <span>Send test email</span>
        </button>
      </div>
      {#if testResult}
        <div class={['row gap-2 text-sm', testResult.ok ? 'text-emerald-600 dark:text-emerald-400' : 'error']} role="status">
          {#if testResult.ok}<CheckCircle2 size={16} />{:else}<TriangleAlert size={16} />{/if}
          <span>{testResult.text}</span>
        </div>
      {/if}
    </form>
  {/if}
</div>
