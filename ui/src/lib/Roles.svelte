<script lang="ts">
  import { Building2, FolderKanban, ShieldCheck } from '@lucide/svelte';
  import { roleGroups, rolesForScope, type RoleInfo, type RoleScope } from './roles';

  const groupIcons: Record<RoleScope, typeof ShieldCheck> = {
    System: ShieldCheck,
    Account: Building2,
    Project: FolderKanban
  };
</script>

<div class="roles-page">
  <div class="panel roles-intro">
    <div class="intro-copy">
      <h2>Role catalog</h2>
      <p class="muted text-sm">
        Roles are fixed by the API and shown here for reference. Account and project roles are
        assigned from <strong>Members</strong> using the selected scope. System roles are
        bootstrap-only and cannot be granted through the API.
      </p>
    </div>
  </div>

  <div class="role-groups">
    {#each roleGroups as group (group.scope)}
      {const GroupIcon = $derived(groupIcons[group.scope])}
      <section class="panel role-group" aria-labelledby={`roles-${group.scope}`}>
        <div class="role-group-head">
          <span class="group-icon"><GroupIcon size={17}/></span>
          <div>
            <h2 id={`roles-${group.scope}`}>{group.title}</h2>
            <p class="muted text-xs">{group.description}</p>
          </div>
          <span class="count mono">{rolesForScope(group.scope).length}</span>
        </div>
        <div class="role-list">
          {#each rolesForScope(group.scope) as role (role.id)}
            {@render roleCard(role)}
          {/each}
        </div>
      </section>
    {/each}
  </div>
</div>

{#snippet roleCard(role: RoleInfo)}
  <article class="role-card">
    <div class="role-card-head">
      <div>
        <h3>{role.label}</h3>
        <code>{role.id}</code>
      </div>
      {#if role.grantable}
        <span class="grantable">Grantable</span>
      {:else}
        <span class="bootstrap">Bootstrap only</span>
      {/if}
    </div>
    <p class="role-summary">{role.summary}</p>
    <div class="capabilities" aria-label={`${role.label} capabilities`}>
      {#if role.view}<span class="cap">View</span>{/if}
      {#if role.operate}<span class="cap">Operate</span>{/if}
      {#if role.admin}<span class="cap">Admin</span>{/if}
      {#if role.manage}<span class="cap manage">Manage access</span>{/if}
    </div>
  </article>
{/snippet}

<style>
  .roles-page { display: grid; gap: 16px; }
  .roles-intro { padding: 18px 20px; }
  .intro-copy { display: grid; gap: 5px; max-width: 52rem; }
  .intro-copy h2 { font-size: 16px; font-weight: 600; }
  .role-groups { display: grid; gap: 16px; }
  .role-group { padding: 18px 20px; }
  .role-group-head { display: flex; align-items: flex-start; gap: 10px; margin-bottom: 14px; }
  .role-group-head h2 { font-size: 14px; font-weight: 600; }
  .role-group-head p { margin-top: 2px; }
  .group-icon { width: 32px; height: 32px; border-radius: 7px; background: var(--active); color: var(--accent); display: grid; place-items: center; flex: none; }
  .count { margin-left: auto; font-size: 12px; color: var(--muted); }
  .role-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 19rem), 1fr)); gap: 12px; }
  .role-card { border: 1px solid var(--line); border-radius: 6px; padding: 14px; display: grid; gap: 9px; background: var(--raised); }
  .role-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
  .role-card h3 { font-size: 13.5px; font-weight: 600; }
  .role-card code { font: 11px/1.4 var(--mono); color: var(--muted); }
  .role-summary { font-size: 12.5px; color: var(--soft); line-height: 1.5; }
  .grantable, .bootstrap { font-size: 11px; font-weight: 500; white-space: nowrap; padding: 2px 7px; border-radius: 999px; }
  .grantable { color: var(--accent); background: var(--active); }
  .bootstrap { color: var(--muted); background: var(--raised); border: 1px solid var(--line); }
  .capabilities { display: flex; flex-wrap: wrap; gap: 5px; }
  .cap { font-size: 11px; color: var(--soft); background: var(--panel); border: 1px solid var(--line); border-radius: 4px; padding: 2px 7px; }
  .cap.manage { color: var(--accent); border-color: color-mix(in srgb, var(--accent) 30%, var(--line)); }
  @media (max-width: 760px) {
    .role-group { padding: 16px; }
  }
</style>
