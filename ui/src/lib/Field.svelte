<script lang="ts">
  import { bytes } from './model';
  import type { Field } from './operationFields';
  import { choices, isSecretField, runtimeFor, templateInfo, units, validationError, type InputContext } from './operationInput';
  import { roleSummary } from './roles';

  let { field, ctx, attempted, change, chooseFile }: {
    field: Field;
    ctx: InputContext;
    attempted: boolean;
    change: (key: string, value: string) => void;
    chooseFile: (value?: File) => void;
  } = $props();

  const uid = $props.id();
  let touched = $state(false);
  let manual = $state(false);
  let fileError = $state('');
  let pubFileInput: HTMLInputElement | undefined = $state();
  const key = $derived(field.key);
  const rule = $derived(field.rule);
  const value = $derived(ctx.values[key]);
  const required = $derived(rule.required);
  const options = $derived(choices(field, ctx.kind, ctx.data, ctx.values, ctx.row));
  const reference = $derived(rule.format === 'uuid' && !!options?.length);
  const listed = $derived(!value || options?.some(o => o.value === value));
  const select = $derived(!!rule.enum || (reference && listed && !manual));
  const size = $derived(key.endsWith('_bytes'));
  const multiline = $derived(['cloud_init_user_data', 'description', 'ssh_authorized_keys', 'certificate_pem', 'backends', 'public_key'].includes(key));
  const template = $derived(ctx.data.templates.find(row => row.id === ctx.values.template_id?.trim()));
  const numeric = $derived(rule.type === 'integer');
  const full = $derived(multiline || rule.format === 'uuid' || ['name', 'confirm', 'image_ref', 'issuer', 'subject', 'file', 'source_url', 'source_sha256', 'management_address', 'mac_address', 'runtime'].includes(key));
  const error = $derived((attempted || touched || (value && (select || !!ctx.confirm))) ? validationError(field, ctx) : undefined);
  const hint = $derived.by(() => {
    if (key === 'template_id' && ctx.kind === 'clusters' && ctx.action === 'scale') {
      return template
        ? `${templateInfo(template)} · Only applied when changing k3s_version.`
        : 'Leave on Auto to use the official K3s image for the target version; select a template only for a custom image override.';
    }
    if (key === 'template_id' && template) return templateInfo(template);
    if (key === 'runtime') return template ? `Defaults to ${runtimeFor(template)} for ${template.format}.` : 'Defaults to the runtime for this template.';
    if (key === 'file') return ctx.file
      ? `${bytes(ctx.file.size)} · ${ctx.file.size.toLocaleString()} bytes`
      : ctx.kind === 'isos' ? 'Select a local .iso installer image.' : 'Non-empty image aligned to 512-byte sectors.';
    if (key === 'ssh_authorized_keys') return `One public key per line · Up to ${rule.maxItems} keys, ${rule.items?.maxLength?.toLocaleString()} characters each.`;
    if (key === 'cloud_init_user_data') return `${[...value].length.toLocaleString()} / ${rule.maxLength?.toLocaleString()} characters`;
    if (key === 'account_id' && !select) return 'Use the ID returned when the account was created.';
    if (key === 'role') return roleSummary(value) || 'Choose the least-privileged role that fits.';
    if (numeric && rule.maximum !== undefined) return `${rule.minimum}–${rule.maximum}`;
    if (size && value) return `${(Number(value) * units[ctx.values[key + ':unit'] ?? 'GiB']).toLocaleString()} bytes`;
    if (key === 'management_address') return 'IPv4 or IPv6 unicast address';
    return '';
  });
  const placeholder = $derived.by(() => {
    if (rule.format === 'uuid') return 'Enter UUID';
    switch (key) {
      case 'k3s_version': return 'v1.32.2+k3s1';
      case 'ipv4_cidr': return '10.10.0.0/24';
      case 'ipv4_gateway': return '10.10.0.1';
      case 'ipv6_prefix': return '2001:db8::/64';
      case 'ipv6_gateway': return '2001:db8::1';
      case 'mac_address': return '02:00:00:00:00:01';
      case 'remote_cidr': return '0.0.0.0/0';
      case 'cidr': return '10.110.0.0/16';
      case 'destination_cidr': return '172.16.0.0/16';
      case 'next_hop': return '10.110.1.254';
      case 'vip': return '10.110.1.100';
      case 'vip_port': return '80';
      case 'backends': return '10.110.2.10:8080\n10.110.2.11:8080';
      case 'port_start': return '22';
      case 'port_end': return '22';
      case 'certificate_pem': return '-----BEGIN CERTIFICATE-----';
      case 'cloud_init_user_data': return '#cloud-config';
      case 'ssh_authorized_keys': return 'ssh-ed25519 …';
      case 'public_key': return 'ssh-ed25519 AAAA… (leave blank to auto-generate Ed25519 keypair)';
      case 'source_url': return ctx.kind === 'isos'
        ? 'https://releases.ubuntu.com/24.04/ubuntu-24.04.2-live-server-amd64.iso'
        : 'https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img';
      case 'source_sha256': return '64-character hex SHA-256 checksum';
      default: return '';
    }
  });

  function toggleReference() {
    manual = !!select;
    if (!manual && !listed) change(key, '');
    touched = false;
  }

  async function loadPublicKeyFile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const f = input.files?.[0];
    input.value = '';
    if (!f) return;
    if (f.size > 8192) {
      fileError = 'Public key file must be 8 KiB or smaller.';
      return;
    }
    fileError = '';
    const text = (await f.text()).trim();
    touched = true;
    change('public_key', text);
  }
</script>

<div class={['field', {full}]}>
  {#if rule.type === 'boolean'}
    <label class="switch">
      <input id={uid} type="checkbox" name={key} checked={value === 'true'}
        onchange={event => change(key, String(event.currentTarget.checked))} />
      {field.label}
    </label>
  {:else}
    <div class="caption">
      <label for={uid}>{field.label}</label>
      {#if !required && !field.locked && ctx.action !== 'scale'}<span class="muted">Optional</span>{/if}
      {#if key === 'public_key'}
        <input bind:this={pubFileInput} type="file" accept=".pub,.txt,text/plain" class="hidden" onchange={loadPublicKeyFile}/>
        <button type="button" onclick={() => pubFileInput?.click()}>Load .pub file</button>
      {:else if reference && !field.locked}
        <button type="button" onclick={toggleReference}>{select ? 'Enter ID' : 'Choose from list'}</button>
      {/if}
    </div>
    {#if select}
      <select class="input" id={uid} name={key} disabled={field.locked} {required}
        aria-invalid={!!error} aria-describedby={uid + '-feedback'}
        {value} onchange={event => change(key, event.currentTarget.value)} onblur={() => touched = true}>
        {#if !field.locked && (ctx.action !== 'scale' || (ctx.kind === 'clusters' && key === 'template_id'))}
          <option value="" disabled={required}>{required ? `Select ${field.label.toLowerCase()}` : (ctx.kind === 'clusters' && ctx.action === 'scale' && key === 'template_id') ? 'Auto (official K3s image for target version)' : key === 'runtime' ? 'Automatic' : 'None'}</option>
        {/if}
        {#each options ?? [] as option (option.value)}
          <option value={option.value}>{option.label}</option>
        {/each}
      </select>
    {:else if rule.type === 'file'}
      <input class="input upload" type="file" id={uid} name={key} {required} aria-invalid={!!error}
        aria-describedby={uid + '-feedback'} onchange={event => { touched = true; chooseFile(event.currentTarget.files?.[0]); }} />
    {:else if multiline}
      <textarea class={['input', {mono:key !== 'description'}]} id={uid} name={key} rows={key === 'description' ? 3 : 6} {required}
        {placeholder} {value} spellcheck="false" aria-invalid={!!error} aria-describedby={uid + '-feedback'}
        oninput={event => change(key, event.currentTarget.value)} onblur={() => touched = true}></textarea>
    {:else}
      <div class="editor">
        <input class={['input', {mono:numeric || rule.format === 'uuid' || key.startsWith('ipv') || ['confirm', 'address', 'mac_address', 'management_address', 'remote_cidr', 'cidr', 'destination_cidr', 'next_hop', 'vip'].includes(key)}]}
          type={isSecretField(key, rule) ? 'password' : 'text'} id={uid} name={key} {placeholder} {value} {required} readonly={field.locked}
          autocomplete={isSecretField(key, rule) ? 'new-password' : undefined}
          spellcheck="false" inputmode={size ? 'decimal' : numeric ? 'numeric' : 'text'}
          aria-invalid={!!error} aria-describedby={uid + '-feedback'}
          oninput={event => change(key, event.currentTarget.value)} onblur={() => touched = true} />
        {#if size}
          <select class="input unit" aria-label={`${field.label} unit`} value={ctx.values[key + ':unit'] ?? 'GiB'}
            onchange={event => change(key + ':unit', event.currentTarget.value)}>
            {#each Object.keys(units) as unit}<option value={unit}>{unit}</option>{/each}
          </select>
        {/if}
      </div>
    {/if}
    <div class={['feedback muted', {invalid:!!(fileError || error)}]} id={uid + '-feedback'} aria-live="polite">{fileError || error || hint}</div>
  {/if}
</div>

<style>
  .field { min-width: 0; }
  .full { grid-column: 1 / -1; }
  .caption, .editor, .switch { display: flex; align-items: center; gap: 7px; }
  .caption { margin-bottom: 6px; min-height: 18px; font-size: 12px; }
  label { font-weight: 550; }
  .caption span, .caption button, .feedback { font-size: 11.5px; }
  .caption button { margin-left: auto; color: var(--accent); cursor: pointer; }
  .caption button:hover { text-decoration: underline; }
  .input { min-width: 0; max-width: 100%; }
  .input[aria-invalid='true'] { border-color: var(--danger); }
  .input[readonly], .input:disabled { color: var(--muted); }
  .unit { flex: 0 0 74px; }
  textarea.input { display: block; height: auto; min-height: 86px; line-height: 1.55; resize: vertical; }
  .upload { height: auto; padding: 14px; border-style: dashed; cursor: pointer; }
  .upload::file-selector-button { margin-right: 12px; padding: 5px 10px; border-radius: 5px; border: 1px solid var(--line); background: var(--raised); cursor: pointer; }
  .feedback:not(:empty) { margin-top: 5px; line-height: 1.4; }
  .invalid { color: var(--danger); }
  .switch { cursor: pointer; border-radius: 6px; border: 1px solid var(--line); padding: 9px; }
  .switch:has(:checked) { background: color-mix(in srgb, var(--accent) 6%, var(--panel)); }
  .switch input { width: 15px; height: 15px; accent-color: var(--accent); }
  @media (max-width: 500px) { .field { grid-column: 1 / -1; } }
</style>
