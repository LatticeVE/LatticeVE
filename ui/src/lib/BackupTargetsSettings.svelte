<script lang="ts">
  import { CheckCircle2, LoaderCircle, Pencil, Play, Trash2, TriangleAlert, X } from '@lucide/svelte';
  import { Dialog } from 'bits-ui';
  import type { Client, Principal } from './api';
  import { unwrap } from './api';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import type { components } from './schema';
  import Badge from './Badge.svelte';

  type BackupTarget = components['schemas']['BackupTarget'];

  let { catalog, client, me, notify, openCreate = $bindable(false) }: {
    catalog: Catalog; client: Client; me: Principal; notify: (msg: string) => void; openCreate?: boolean;
  } = $props();

  const canAdmin = $derived(!me.capabilities || me.capabilities.system_admin);
  const canView = $derived(!me.capabilities || me.capabilities.system_view || me.capabilities.system_admin);
  const targets = $derived(catalog.data['backup-targets'] as BackupTarget[]);

  let modalOpen = $state(false);
  let editing = $state<BackupTarget | undefined>();
  let busy = $state(false);
  let formError = $state('');
  let testingId = $state('');
  let rowResult = $state<Record<string, { ok: boolean; detail: string }>>({});

  let name = $state('');
  let description = $state('');
  let kind = $state<'s3' | 'nfs'>('s3');
  let enabled = $state(true);
  let isDefault = $state(false);

  let s3Endpoint = $state('');
  let s3Region = $state('us-east-1');
  let s3Bucket = $state('');
  let s3Prefix = $state('');
  let s3AccessKeyID = $state('');
  let s3SecretAccessKey = $state('');
  let s3ForcePathStyle = $state(true);
  let s3InsecureSkipVerify = $state(false);
  let s3CACertPEM = $state('');

  let nfsServer = $state('');
  let nfsExportPath = $state('');
  let nfsMountOptions = $state('');
  let nfsLocalPath = $state('');

  $effect(() => {
    if (openCreate) {
      openCreate = false;
      openNew();
    }
  });

  function openNew() {
    editing = undefined;
    formError = '';
    name = '';
    description = '';
    kind = 's3';
    enabled = true;
    isDefault = targets.length === 0;
    s3Endpoint = '';
    s3Region = 'us-east-1';
    s3Bucket = '';
    s3Prefix = '';
    s3AccessKeyID = '';
    s3SecretAccessKey = '';
    s3ForcePathStyle = true;
    s3InsecureSkipVerify = false;
    s3CACertPEM = '';
    nfsServer = '';
    nfsExportPath = '';
    nfsMountOptions = '';
    nfsLocalPath = '';
    modalOpen = true;
  }

  function openEdit(target: BackupTarget) {
    editing = target;
    formError = '';
    name = target.name;
    description = target.description ?? '';
    kind = target.kind;
    enabled = target.enabled;
    isDefault = target.is_default;
    s3Endpoint = target.s3_endpoint ?? '';
    s3Region = target.s3_region || 'us-east-1';
    s3Bucket = target.s3_bucket ?? '';
    s3Prefix = target.s3_prefix ?? '';
    s3AccessKeyID = target.s3_access_key_id ?? '';
    s3SecretAccessKey = '';
    s3ForcePathStyle = target.s3_force_path_style;
    s3InsecureSkipVerify = target.s3_insecure_skip_verify;
    s3CACertPEM = '';
    nfsServer = target.nfs_server ?? '';
    nfsExportPath = target.nfs_export_path ?? '';
    nfsMountOptions = target.nfs_mount_options ?? '';
    nfsLocalPath = target.nfs_local_path ?? '';
    modalOpen = true;
  }

  async function saveTarget(e: SubmitEvent) {
    e.preventDefault();
    if (busy || !canAdmin) return;
    busy = true;
    formError = '';
    try {
      if (editing) {
        await unwrap(client.PATCH('/api/v1/backup-targets/{targetID}', {
          params: { path: { targetID: editing.id } },
          body: {
            name: name.trim(),
            description: description.trim(),
            enabled,
            is_default: isDefault,
            ...(kind === 's3' ? {
              s3_endpoint: s3Endpoint.trim(),
              s3_region: s3Region.trim(),
              s3_bucket: s3Bucket.trim(),
              s3_prefix: s3Prefix.trim(),
              s3_access_key_id: s3AccessKeyID.trim(),
              ...(s3SecretAccessKey.trim() ? { s3_secret_access_key: s3SecretAccessKey.trim() } : {}),
              s3_force_path_style: s3ForcePathStyle,
              s3_insecure_skip_verify: s3InsecureSkipVerify,
              ...(s3CACertPEM.trim() ? { s3_ca_cert_pem: s3CACertPEM.trim() } : {})
            } : {
              nfs_server: nfsServer.trim(),
              nfs_export_path: nfsExportPath.trim(),
              nfs_mount_options: nfsMountOptions.trim(),
              nfs_local_path: nfsLocalPath.trim()
            })
          }
        }));
        notify(`Updated backup target ${name.trim()}.`);
      } else {
        await unwrap(client.POST('/api/v1/backup-targets', {
          body: {
            name: name.trim(),
            description: description.trim(),
            kind,
            enabled,
            is_default: isDefault,
            ...(kind === 's3' ? {
              s3_endpoint: s3Endpoint.trim(),
              s3_region: s3Region.trim(),
              s3_bucket: s3Bucket.trim(),
              s3_prefix: s3Prefix.trim(),
              s3_access_key_id: s3AccessKeyID.trim(),
              s3_secret_access_key: s3SecretAccessKey.trim(),
              s3_force_path_style: s3ForcePathStyle,
              s3_insecure_skip_verify: s3InsecureSkipVerify,
              ...(s3CACertPEM.trim() ? { s3_ca_cert_pem: s3CACertPEM.trim() } : {})
            } : {
              nfs_server: nfsServer.trim(),
              nfs_export_path: nfsExportPath.trim(),
              nfs_mount_options: nfsMountOptions.trim(),
              nfs_local_path: nfsLocalPath.trim()
            })
          }
        }));
        notify(`Added backup target ${name.trim()}.`);
      }
      modalOpen = false;
      await catalog.refresh();
    } catch (err) {
      formError = message(err);
    } finally {
      busy = false;
    }
  }

  async function testTarget(target: BackupTarget) {
    if (testingId || !canAdmin) return;
    testingId = target.id;
    try {
      const res = await unwrap(client.POST('/api/v1/backup-targets/{targetID}/test', {
        params: { path: { targetID: target.id } }
      }));
      rowResult = { ...rowResult, [target.id]: { ok: res.ok, detail: `${res.message} (${res.latency_ms}ms)` } };
      notify(res.ok ? `Backup target ${target.name} reachable.` : `Backup target ${target.name} failed test.`);
      await catalog.refresh();
    } catch (err) {
      rowResult = { ...rowResult, [target.id]: { ok: false, detail: message(err) } };
    } finally {
      testingId = '';
    }
  }

  async function deleteTarget(target: BackupTarget) {
    if (!canAdmin || !window.confirm(`Delete backup target "${target.name}"?`)) return;
    try {
      await unwrap(client.DELETE('/api/v1/backup-targets/{targetID}', {
        params: { path: { targetID: target.id } }
      }));
      notify(`Deleted backup target ${target.name}.`);
      await catalog.refresh();
    } catch (err) {
      notify(message(err));
    }
  }
</script>

<div class="stack gap-4">
  {#if !canView}
    <div class="panel p-8 text-center stack justify-items-center gap-2">
      <p class="font-medium">Backup targets are managed by system administrators</p>
      <p class="text-xs muted">You can use the default enabled target or a target already used in this project when creating backups and policies.</p>
    </div>
  {:else}
    <p class="text-sm muted">Configure off-cluster S3-compatible object stores (MinIO, R2, B2, AWS S3) or dedicated NFS exports for VM, volume, and K3s etcd backups. Secret keys are encrypted at rest with <code>LATTICEVE_SECRET_KEY</code> and never returned by the API.</p>

    {#if catalog.errors['backup-targets']}
      <div class="error" role="alert">{catalog.errors['backup-targets']}</div>
    {/if}

    {#if targets.length === 0}
      <div class="panel p-8 text-center stack justify-items-center gap-2">
        <p class="font-medium">No backup targets configured</p>
        <p class="text-xs muted">Add an S3 bucket or NFS export to enable off-cluster backup and disaster recovery.</p>
        {#if canAdmin}
          <button class="btn primary mt-2" type="button" onclick={openNew}>Add backup target</button>
        {/if}
      </div>
    {:else}
      <div class="stack gap-3">
        {#each targets as target (target.id)}
          <div class="panel p-4 stack gap-2">
            <div class="row justify-between flex-wrap gap-2">
              <div class="row gap-2 flex-wrap">
                <span class="font-medium">{target.name}</span>
                <Badge value={target.kind.toUpperCase()} />
                {#if target.is_default}<Badge value="default" />{/if}
                <Badge value={target.enabled ? 'enabled' : 'disabled'} />
              </div>
              {#if canAdmin}
                <div class="row gap-1">
                  <button class="btn small" type="button" disabled={testingId === target.id} onclick={() => void testTarget(target)}>
                    {#if testingId === target.id}<LoaderCircle size={13} class="animate-spin" />{:else}<Play size={13} />{/if}
                    Test
                  </button>
                  <button class="btn small" type="button" onclick={() => openEdit(target)}><Pencil size={13} />Edit</button>
                  <button class="btn small danger" type="button" onclick={() => void deleteTarget(target)}><Trash2 size={13} />Delete</button>
                </div>
              {/if}
            </div>
            {#if target.description}<p class="text-xs muted">{target.description}</p>{/if}
            <div class="text-xs mono muted">
              {#if target.kind === 's3'}
                {target.s3_endpoint} · s3://{target.s3_bucket}{target.s3_prefix ? `/${target.s3_prefix}` : ''} · {target.s3_region || 'us-east-1'}
              {:else}
                {target.nfs_server}:{target.nfs_export_path}{target.nfs_local_path ? ` (mount: ${target.nfs_local_path})` : ''}
              {/if}
            </div>
            {#if rowResult[target.id]}
              <div class="row gap-1 text-xs {rowResult[target.id].ok ? 'text-success' : 'text-error'}">
                {#if rowResult[target.id].ok}<CheckCircle2 size={13} />{:else}<TriangleAlert size={13} />{/if}
                <span>{rowResult[target.id].detail}</span>
              </div>
            {:else if target.last_tested_at}
              <div class="row gap-1 text-xs {target.last_test_ok ? 'text-success' : 'text-error'}">
                {#if target.last_test_ok}<CheckCircle2 size={13} />{:else}<TriangleAlert size={13} />{/if}
                <span>Last test: {target.last_test_message || (target.last_test_ok ? 'OK' : 'Failed')}</span>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  {/if}
</div>

<Dialog.Root bind:open={modalOpen}>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 bg-black/40 z-40" />
    <Dialog.Content class="dialog-panel z-50">
      <div class="row justify-between mb-3">
        <Dialog.Title class="font-semibold">{editing ? `Edit ${editing.name}` : 'Add backup target'}</Dialog.Title>
        <Dialog.Close class="btn icon"><X size={16} /></Dialog.Close>
      </div>
      {#if formError}<div class="error mb-3" role="alert">{formError}</div>{/if}
      <form class="stack gap-3" onsubmit={saveTarget}>
        <label class="stack gap-1 text-xs">
          <span>Name</span>
          <input class="input" required maxlength="128" bind:value={name} placeholder="minio-primary" />
        </label>
        <label class="stack gap-1 text-xs">
          <span>Description (optional)</span>
          <input class="input" maxlength="512" bind:value={description} placeholder="Off-site S3 backup repository" />
        </label>
        <div class="row gap-4">
          <label class="stack gap-1 text-xs flex-1">
            <span>Kind</span>
            <select class="input" bind:value={kind} disabled={!!editing}>
              <option value="s3">S3-compatible (MinIO, R2, B2, AWS)</option>
              <option value="nfs">Dedicated NFS export</option>
            </select>
          </label>
          <label class="row gap-2 text-xs mt-4"><input type="checkbox" bind:checked={enabled} /> Enabled</label>
          <label class="row gap-2 text-xs mt-4"><input type="checkbox" bind:checked={isDefault} /> Default</label>
        </div>

        {#if kind === 's3'}
          <label class="stack gap-1 text-xs">
            <span>Endpoint URL</span>
            <input class="input mono" required bind:value={s3Endpoint} placeholder="https://minio.lab.internal:9000" />
          </label>
          <div class="row gap-3">
            <label class="stack gap-1 text-xs flex-1">
              <span>Bucket</span>
              <input class="input mono" required bind:value={s3Bucket} placeholder="latticeve-backups" />
            </label>
            <label class="stack gap-1 text-xs w-36">
              <span>Region</span>
              <input class="input mono" bind:value={s3Region} placeholder="us-east-1" />
            </label>
          </div>
          <label class="stack gap-1 text-xs">
            <span>Prefix (optional)</span>
            <input class="input mono" bind:value={s3Prefix} placeholder="cluster-a" />
          </label>
          <div class="row gap-3">
            <label class="stack gap-1 text-xs flex-1">
              <span>Access key ID</span>
              <input class="input mono" required bind:value={s3AccessKeyID} />
            </label>
            <label class="stack gap-1 text-xs flex-1">
              <span>{editing ? 'New secret key (leave blank to keep)' : 'Secret access key'}</span>
              <input class="input mono" type="password" required={!editing} bind:value={s3SecretAccessKey} autocomplete="new-password" />
            </label>
          </div>
          <div class="row gap-4 text-xs">
            <label class="row gap-2"><input type="checkbox" bind:checked={s3ForcePathStyle} /> Force path-style URLs</label>
            <label class="row gap-2"><input type="checkbox" bind:checked={s3InsecureSkipVerify} /> Skip TLS verify</label>
          </div>
          <label class="stack gap-1 text-xs">
            <span>Custom CA certificate PEM ({editing?.has_ca_cert ? 'configured; leave blank to keep' : 'optional'})</span>
            <textarea class="input mono text-xs" rows="3" bind:value={s3CACertPEM} placeholder="-----BEGIN CERTIFICATE-----"></textarea>
          </label>
        {:else}
          <div class="row gap-3">
            <label class="stack gap-1 text-xs flex-1">
              <span>NFS server</span>
              <input class="input mono" required bind:value={nfsServer} placeholder="192.168.1.50" />
            </label>
            <label class="stack gap-1 text-xs flex-1">
              <span>Export path</span>
              <input class="input mono" required bind:value={nfsExportPath} placeholder="/export/backups" />
            </label>
          </div>
          <div class="row gap-3">
            <label class="stack gap-1 text-xs flex-1">
              <span>Mount options (optional)</span>
              <input class="input mono" bind:value={nfsMountOptions} placeholder="vers=4.2,hard,timeo=600" />
            </label>
            <label class="stack gap-1 text-xs flex-1">
              <span>Local mount path</span>
              <input class="input mono" required bind:value={nfsLocalPath} placeholder="/var/lib/latticeve/backups" />
            </label>
          </div>
        {/if}

        <div class="row justify-end gap-2 mt-2">
          <Dialog.Close class="btn">Cancel</Dialog.Close>
          <button class="btn primary" type="submit" disabled={busy}>
            {#if busy}<LoaderCircle size={14} class="animate-spin" />{/if}
            {editing ? 'Save changes' : 'Add target'}
          </button>
        </div>
      </form>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
