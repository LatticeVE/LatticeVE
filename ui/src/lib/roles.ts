import { title } from './model';

export type RoleScope = 'System' | 'Account' | 'Project';

export type RoleInfo = {
  id: string;
  label: string;
  scope: RoleScope;
  summary: string;
  view: boolean;
  operate: boolean;
  admin: boolean;
  manage: boolean;
  grantable: boolean;
};

export const roleCatalog: RoleInfo[] = [
  {
    id: 'system_admin',
    label: 'System admin',
    scope: 'System',
    summary: 'Full control of the installation, including system resources, accounts, and every project.',
    view: true, operate: true, admin: true, manage: true, grantable: false
  },
  {
    id: 'system_reader',
    label: 'System reader',
    scope: 'System',
    summary: 'Read-only visibility across system, account, and project resources.',
    view: true, operate: false, admin: false, manage: false, grantable: false
  },
  {
    id: 'account_admin',
    label: 'Account admin',
    scope: 'Account',
    summary: 'Administer an account, create projects, manage account and project access, and operate workloads.',
    view: true, operate: true, admin: true, manage: true, grantable: true
  },
  {
    id: 'account_reader',
    label: 'Account reader',
    scope: 'Account',
    summary: 'Read-only access to an account and the projects it owns.',
    view: true, operate: false, admin: false, manage: false, grantable: true
  },
  {
    id: 'project_admin',
    label: 'Project admin',
    scope: 'Project',
    summary: 'Administer a project, manage project members and invites, and operate workloads.',
    view: true, operate: true, admin: true, manage: true, grantable: true
  },
  {
    id: 'project_operator',
    label: 'Project operator',
    scope: 'Project',
    summary: 'Operate project workloads without changing membership or project access.',
    view: true, operate: true, admin: false, manage: false, grantable: true
  },
  {
    id: 'project_reader',
    label: 'Project reader',
    scope: 'Project',
    summary: 'Read-only access to project resources.',
    view: true, operate: false, admin: false, manage: false, grantable: true
  }
];

export const roleGroups: { scope: RoleScope; title: string; description: string }[] = [
  {
    scope: 'System',
    title: 'System roles',
    description: 'Cluster-wide access across the installation.'
  },
  {
    scope: 'Account',
    title: 'Account roles',
    description: 'Access to an account, its projects, and account-scoped assignments.'
  },
  {
    scope: 'Project',
    title: 'Project roles',
    description: 'Access to one project’s resources and project-scoped assignments.'
  }
];

export const rolesForScope = (scope: RoleScope) => roleCatalog.filter(role => role.scope === scope);

export const roleLabel = (value: string) => roleCatalog.find(role => role.id === value)?.label ?? title(value);

export const roleSummary = (value: string) => roleCatalog.find(role => role.id === value)?.summary ?? '';
