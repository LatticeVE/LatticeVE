import { APIError, unwrap } from './api';
import type { Client } from './api';
import { kinds, projectKinds, zoneKinds } from './model';
import type { Data, Kind, Scope, Row } from './model';
import type { components } from './schema';
import { routeContext } from './scopeLinks';

type Job = components['schemas']['Job'];
type QuotaUsage = components['schemas']['QuotaUsage'];
type SecondaryStorageStatus = components['schemas']['SecondaryStorageStatus'];
type QuotaReport =
  | { status: 'idle' | 'loading' | 'empty' | 'forbidden' }
  | { status: 'ready'; rows: QuotaUsage[] }
  | { status: 'error'; detail: string };
const isActive = (job: Row) => job.status === 'queued' || job.status === 'running';
const byLatestJob = (a: Row, b: Row) => b.updated_at.localeCompare(a.updated_at);
const emptyData = () => Object.fromEntries(kinds.map(k => [k, [] as Row[]])) as Data;
const scopedOfferings: Kind[] = ['templates', 'instance-types', 'network-profiles'];
const membersKinds: Kind[] = ['members', 'invites'];
type ScopeCatalog = 'projects' | 'zones' | 'networks';
const scopeNames: Record<ScopeCatalog, string> = { projects: 'project', zones: 'zone', networks: 'network' };
const transient = (error: unknown) => error instanceof APIError
  ? error.status === 429 || error.status >= 500 && error.status <= 599
  : error instanceof TypeError; // Fetch rejects with TypeError when the connection fails.
export const message = (error: unknown) => error instanceof Error ? error.message : String(error);

async function runBounded(tasks: Array<() => Promise<unknown>>, limit = 6) {
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, tasks.length) }, async () => {
    while (next < tasks.length) {
      const i = next++;
      await tasks[i]();
    }
  });
  await Promise.all(workers);
}

export class Catalog {
  data = $state<Data>(emptyData());
  quota = $state<QuotaReport>({ status: 'idle' });
  scope = $state<Scope>({ projectID: '', zoneID: '', accountID: '', networkID: '', memberScope: 'project' });
  errors = $state<Partial<Record<Kind, string>>>({});
  stale = $state<Partial<Record<Kind, boolean>>>({});
  busy = $state<Partial<Record<Kind, boolean>>>({});
  jobErrors = $state<Record<string, string>>({});
  jobBusy = $state<Record<string, boolean>>({});
  private loaded = $state<Partial<Record<Kind, boolean>>>({});
  health = $state<{controller?: string; database?: string}>({});
  secondaryStorage = $state<SecondaryStorageStatus | undefined>(undefined);
  secondaryStorageError = $state<string | undefined>(undefined);
  active = $derived(this.data.jobs.filter(isActive).length);
  loading = $derived(this.quota.status === 'loading' || Object.values(this.busy).some(Boolean));
  project = $derived(this.data.projects.find(p => p.id === this.scope.projectID));
  zone = $derived(this.data.zones.find(z => z.id === this.scope.zoneID));
  network = $derived(this.data.networks.find(n => n.id === this.scope.networkID));
  updated = $state<Date>();
  private sequence = 0;
  private quotaVersion = 0;
  private projectVersion = 0;
  private version: Partial<Record<Kind, number>> = {};
  private tracked = new Map<string, Set<string>>();
  private networkSelections = new Map<string, string>();
  private savedProjectID = '';
  private savedZoneID = '';
  private closed = false;
  private client: Client;
  private systemView: boolean;
  constructor(client: Client, systemView: boolean) {
    this.client = client;
    this.systemView = systemView;
  }

  start() {
    const urlScope = routeContext(new URL(location.href)).scope;
    let saved: Partial<Scope> = {};
    try {
      const raw = localStorage.getItem('lattice-scope');
      if (raw) saved = JSON.parse(raw) as Partial<Scope>;
    } catch { /* Browser storage may be blocked. */ }
    if (!urlScope.projectID && saved.projectID) this.savedProjectID = saved.projectID;
    if (!urlScope.zoneID && saved.zoneID) this.savedZoneID = saved.zoneID;
    void this.selectScope({
      ...urlScope,
      projectID: urlScope.projectID || saved.projectID,
      zoneID: urlScope.zoneID || saved.zoneID
    });
    void this.refresh();
    const timer = setInterval(() => {
      if (document.hidden || this.loading) return;
      if (this.active || this.errors.jobs) void this.jobs();
      const transitional = ['creating', 'reconciling', 'upgrading', 'deleting', 'provisioning', 'queued', 'pending', 'preparing'];
      const clusterReconciling = this.data.clusters.some(c => ['creating', 'reconciling', 'upgrading', 'deleting'].includes(c.state));
      const asgReconciling = this.data['autoscale-groups'].some(g => g.state === 'enabled' && g.current_members !== g.desired_members);
      for (const k of ['clusters', 'vpcs', 'networks', 'ports', 'security-groups', 'floating-ips', 'vpc-peerings', 'load-balancers', 'templates', 'isos', 'vms', 'backups'] as const) {
        const vmNeedsPoll = k === 'vms' && (clusterReconciling || asgReconciling);
        if (vmNeedsPoll || this.data[k].some(row => transitional.includes(row.state))) void this.load(k);
      }
    }, 5000);
    const refresh = setInterval(() => { if (!document.hidden && !this.loading) void this.refresh(); }, 30000);
    return () => { this.closed = true; clearInterval(timer); clearInterval(refresh); };
  }

  async checkHealth() {
    const check = (path: '/healthz' | '/readyz') => unwrap(this.client.GET(path)).then(() => '', message);
    const [controller, database] = await Promise.all([check('/healthz'), check('/readyz')]);
    this.health = { controller, database };
  }

  async loadSecondaryStorage() {
    if (!this.systemView) return;
    try {
      const { secondary_storage } = await unwrap(this.client.GET('/api/v1/secondary-storage'));
      if (!this.closed) {
        this.secondaryStorage = secondary_storage;
        this.secondaryStorageError = undefined;
      }
    } catch (e) {
      if (!this.closed) this.secondaryStorageError = message(e);
    }
  }

  async refresh() {
    const version = ++this.sequence;
    const catalogs = ['accounts', 'projects', 'zones', 'agent-ca', 'oidc-providers', 'backup-targets', 'local-users', 'alerts', 'api-keys'] as const;
    const health = this.checkHealth();
    const secondary = this.loadSecondaryStorage();
    await runBounded(catalogs.map(k => () => this.load(k)), 6);
    if (version !== this.sequence || this.closed) return;

    if (this.savedProjectID && this.scope.projectID === this.savedProjectID && !this.errors.projects) {
      if (!this.project) this.changeProject(this.data.projects[0]?.id ?? '');
      this.savedProjectID = '';
    }
    if (this.savedZoneID && this.scope.zoneID === this.savedZoneID && !this.errors.zones) {
      if (!this.zone) this.changeZone(this.data.zones[0]?.id ?? '');
      this.savedZoneID = '';
    }

    // Defaults are for an unselected context only, never a replacement for an
    // explicit or previously verified selection.
    if (!this.scope.projectID && !this.errors.projects && this.data.projects.length) {
      this.changeProject(this.data.projects[0].id);
    }
    if (!this.scope.zoneID && !this.errors.zones && this.data.zones.length) {
      this.changeZone(this.data.zones[0].id);
    }
    if (this.scope.memberScope === 'project') this.scope.accountID = this.project?.account_id ?? '';

    await Promise.all([this.reloadProject(), this.reloadZone(), health, secondary]);
    if (version === this.sequence && !this.closed) this.updated = new Date();
  }

  private reset(keys: Kind[]) {
    for (const k of keys) {
      this.version[k] = (this.version[k] ?? 0) + 1;
      this.data[k] = [];
      this.busy[k] = false;
      delete this.errors[k];
      delete this.stale[k];
      delete this.loaded[k];
    }
  }

  private resetProject() {
    this.projectVersion++;
    this.quotaVersion++;
    this.reset(projectKinds.filter(k => !this.accountScoped(k)));
    this.reset(scopedOfferings);
    this.quota = { status: 'idle' };
    this.jobErrors = {};
    this.jobBusy = {};
  }

  private persistScope() {
    try {
      localStorage.setItem('lattice-scope', JSON.stringify({ projectID: this.scope.projectID, zoneID: this.scope.zoneID }));
    } catch { /* Browser storage may be blocked. */ }
  }

  private changeProject(id: string) {
    this.resetProject();
    const pendingNetwork = !this.scope.projectID ? this.scope.networkID : '';
    this.scope.projectID = id;
    this.scope.networkID = this.networkSelections.get(id) ?? pendingNetwork;
    if (this.scope.memberScope === 'project') this.scope.accountID = this.project?.account_id ?? '';
    this.persistScope();
  }

  private changeZone(id: string) {
    this.reset(zoneKinds);
    this.scope.zoneID = id;
    this.persistScope();
  }

  private changeNetwork(id: string) {
    this.reset(['ports']);
    this.scope.networkID = id;
    if (this.scope.projectID) this.networkSelections.set(this.scope.projectID, id);
  }

  async selectScope({ projectID, zoneID, networkID, memberScope, accountID = '' }: Partial<Scope>) {
    const projectChanged = !!projectID && projectID !== this.scope.projectID;
    const zoneChanged = !!zoneID && zoneID !== this.scope.zoneID;
    const membersChanged = memberScope !== undefined &&
      (memberScope !== this.scope.memberScope || (memberScope === 'account' && accountID !== this.scope.accountID));
    if (membersChanged) {
      this.scope.memberScope = memberScope;
      this.scope.accountID = memberScope === 'account' ? accountID : this.project?.account_id ?? '';
      if (!projectChanged || memberScope === 'account') this.reset(membersKinds);
    }
    if (projectChanged) this.changeProject(projectID);
    if (zoneChanged) this.changeZone(zoneID);
    const networkChanged = !!networkID && networkID !== this.scope.networkID;
    if (networkChanged) this.changeNetwork(networkID);

    await Promise.all([
      projectChanged && this.reloadProject(),
      zoneChanged && this.reloadZone(),
      !projectChanged && networkChanged && this.load('ports'),
      !projectChanged && membersChanged && Promise.all(membersKinds.map(k => this.load(k)))
    ]);
  }

  private async reloadProject() {
    const version = this.projectVersion;
    const projectID = this.scope.projectID;
    await runBounded([
      ...projectKinds.filter(k => k !== 'ports' && k !== 'networks').map(k => () => this.load(k)),
      ...scopedOfferings.map(k => () => this.load(k)),
      ...(!this.missing('vms') ? [() => this.loadQuotas(projectID)] : []),
      async () => {
        await this.load('networks');
        if (version !== this.projectVersion || this.missing('networks')) return;
        if (!this.scope.networkID && !this.errors.networks && this.data.networks.length) {
          this.changeNetwork(this.data.networks[0].id);
        }
        await this.load('ports');
      }
    ], 6);
  }

  private async reloadZone() {
    await Promise.all(zoneKinds.map(k => this.load(k)));
  }

  private accountScoped(k: Kind) {
    return this.scope.memberScope === 'account' && membersKinds.includes(k);
  }

  usesProject(k: Kind) {
    return !this.accountScoped(k) && (projectKinds.includes(k) || scopedOfferings.includes(k));
  }

  scopeProblem(k: ScopeCatalog) {
    if (this.errors[k]) return this.errors[k]!;
    if (!this.loaded[k]) return '';
    const [id, row] = k === 'projects' ? [this.scope.projectID, this.project]
      : k === 'zones' ? [this.scope.zoneID, this.zone] : [this.scope.networkID, this.network];
    return id && !row ? `The selected ${scopeNames[k]} is no longer available or accessible.` : '';
  }

  missing(k: Kind): string {
    if (this.accountScoped(k)) return this.scope.accountID ? '' : 'Select or enter an account ID.';
    if (this.usesProject(k)) {
      const problem = this.scopeProblem('projects');
      if (problem) return problem;
      if (!this.scope.projectID && !scopedOfferings.includes(k)) return 'Select or create a project first.';
      if (this.scope.projectID && !this.project) return 'Waiting to verify the selected project.';
    }
    if (zoneKinds.includes(k)) {
      const problem = this.scopeProblem('zones');
      if (problem) return problem;
      if (!this.scope.zoneID) return 'Select or create a zone first.';
      if (!this.zone) return 'Waiting to verify the selected zone.';
    }
    if (k === 'ports') {
      const problem = this.scopeProblem('networks');
      if (problem) return problem;
      if (!this.scope.networkID) return 'Select or create a project network first.';
      if (!this.network) return 'Waiting to verify the selected network.';
    }
    return '';
  }

  private clearUnverifiedChildren(k: Kind) {
    if (this.stale[k]) return;
    if (k === 'projects' && this.scope.projectID && !this.project) {
      if (this.scope.memberScope === 'project') this.scope.accountID = '';
      this.resetProject();
    } else if (k === 'zones' && this.scope.zoneID && !this.zone) {
      this.reset(zoneKinds);
    } else if (k === 'networks' && this.scope.networkID && !this.network) {
      this.reset(['ports']);
    }
  }

  private failed(k: Kind, error: unknown) {
    this.errors[k] = message(error);
    if (transient(error) && this.loaded[k] && (!this.stale[k] ? this.data[k].length || this.errors[k] : true)) {
      this.stale[k] = true;
    } else {
      this.data[k] = [];
      delete this.stale[k];
    }
  }

  private async query(k: Kind, read: () => Promise<Row[]>) {
    if (this.closed) return;
    const version = this.version[k] = (this.version[k] ?? 0) + 1;
    this.busy[k] = true;
    try {
      const rows = await read();
      if (this.version[k] === version) {
        this.data[k] = rows;
        this.loaded[k] = true;
        delete this.errors[k];
        delete this.stale[k];
        this.clearUnverifiedChildren(k);
      }
    } catch (e) {
      if (this.version[k] === version) {
        this.failed(k, e);
        this.clearUnverifiedChildren(k);
      }
    } finally {
      if (this.version[k] === version) this.busy[k] = false;
    }
  }
  private async loadQuotas(projectID: string) {
    const version = ++this.quotaVersion;
    if (!projectID || this.closed) return;
    try {
      const { quotas } = await unwrap(this.client.GET('/api/v1/projects/{projectID}/quotas', { params: { path: { projectID } } }));
      if (version !== this.quotaVersion || this.closed) return;
      this.quota = quotas.length ? { status: 'ready', rows: quotas } : { status: 'empty' };
    } catch (e) {
      if (version !== this.quotaVersion || this.closed) return;
      this.quota = e instanceof APIError && e.status === 403
        ? { status: 'forbidden' } : { status: 'error', detail: message(e) };
    }
  }
  private async load(k: Kind) {
    // Backup target listing is a controller-wide, system-scoped catalog.
    // Project principals cannot read it, and their backups use the default
    // target (or target IDs already present in project backups/policies).
    if (k === 'backup-targets' && !this.systemView) return;
    if (this.missing(k)) return;
    if (k === 'jobs') { await this.jobs(); return; }
    const { projectID, accountID, zoneID, networkID, memberScope } = this.scope;
    const c = this.client;
    const project = { params: { path: { projectID } } };
    const zone = { params: { path: { zoneID } } };
    await this.query(k, async () => {
      switch (k) {
        case 'accounts':
          try { return (await unwrap(c.GET('/api/v1/accounts'))).accounts; }
          catch (e) { if (!this.systemView && e instanceof APIError && e.status === 403) return []; throw e; }
        case 'alerts':
          if (!this.systemView) return [];
          try { return (await unwrap(c.GET('/api/v1/alerts'))).alerts; }
          catch (e) { if (e instanceof APIError && e.status === 403) return []; throw e; }
        case 'api-keys': return (await unwrap(c.GET('/api/v1/api-keys'))).api_keys;
        case 'roles': return [];
        case 'events': return projectID
          ? (await unwrap(c.GET('/api/v1/projects/{projectID}/events', project))).events
          : this.systemView
            ? (await unwrap(c.GET('/api/v1/events'))).events
            : [];
        case 'projects': return (await unwrap(c.GET('/api/v1/projects'))).projects;
        case 'zones': return (await unwrap(c.GET('/api/v1/zones'))).zones;
        case 'hosts': return (await unwrap(c.GET('/api/v1/zones/{zoneID}/hosts', zone))).hosts;
        case 'storage-pools': return (await unwrap(c.GET('/api/v1/zones/{zoneID}/storage-pools', zone))).storage_pools;
        case 'provider-networks': return (await unwrap(c.GET('/api/v1/zones/{zoneID}/provider-networks', zone))).provider_networks;
        case 'templates': return projectID
          ? (await unwrap(c.GET('/api/v1/projects/{projectID}/templates', project))).templates
          : (await unwrap(c.GET('/api/v1/templates'))).templates;
        case 'instance-types': return projectID
          ? (await unwrap(c.GET('/api/v1/projects/{projectID}/instance-types', project))).instance_types
          : (await unwrap(c.GET('/api/v1/instance-types'))).instance_types;
        case 'network-profiles': return projectID
          ? (await unwrap(c.GET('/api/v1/projects/{projectID}/network-profiles', project))).network_profiles
          : (await unwrap(c.GET('/api/v1/network-profiles'))).network_profiles;
        case 'agent-ca': return (await unwrap(c.GET('/api/v1/cluster/agent-ca'))).agent_cas;
        case 'oidc-providers': return (await unwrap(c.GET('/api/v1/cluster/oidc-providers'))).oidc_providers;
        case 'backup-targets':
          try { return (await unwrap(c.GET('/api/v1/backup-targets'))).backup_targets; }
          catch (e) {
            // Preserve target names/options already loaded if the request is
            // forbidden (for example after a role change) instead of clearing them.
            if (e instanceof APIError && e.status === 403) return this.data['backup-targets'] as Row[];
            throw e;
          }
        case 'local-users': return (await unwrap(c.GET('/api/v1/local-users'))).local_users;
        case 'smtp': return [];
        case 'vms': return (await unwrap(c.GET('/api/v1/projects/{projectID}/vms', project))).vms;
        case 'clusters': return (await unwrap(c.GET('/api/v1/projects/{projectID}/k3s-clusters', project))).clusters;
        case 'instance-groups': return (await unwrap(c.GET('/api/v1/projects/{projectID}/instance-groups', project))).instance_groups;
        case 'affinity-groups': return (await unwrap(c.GET('/api/v1/projects/{projectID}/affinity-groups', project))).affinity_groups;
        case 'autoscale-groups': return (await unwrap(c.GET('/api/v1/projects/{projectID}/autoscale-groups', project))).autoscale_groups;
        case 'ssh-keys': return (await unwrap(c.GET('/api/v1/projects/{projectID}/ssh-keys', project))).ssh_keys;
        case 'isos': return (await unwrap(c.GET('/api/v1/projects/{projectID}/isos', project))).isos;
        case 'volumes': return (await unwrap(c.GET('/api/v1/projects/{projectID}/volumes', project))).volumes;
        case 'volume-snapshots': return (await unwrap(c.GET('/api/v1/projects/{projectID}/volume-snapshots', project))).snapshots;
        case 'vm-snapshots': return (await unwrap(c.GET('/api/v1/projects/{projectID}/vm-snapshots', project))).snapshots;
        case 'backups': return (await unwrap(c.GET('/api/v1/projects/{projectID}/backups', project))).backups;
        case 'networks': return (await unwrap(c.GET('/api/v1/projects/{projectID}/networks', project))).networks;
        case 'ports': return (await unwrap(c.GET('/api/v1/projects/{projectID}/networks/{networkID}/ports', { params: { path: { projectID, networkID } } }))).ports;
        case 'vpcs': return (await unwrap(c.GET('/api/v1/projects/{projectID}/vpcs', project))).vpcs;
        case 'vpc-peerings': return (await unwrap(c.GET('/api/v1/projects/{projectID}/vpc-peerings', project))).vpc_peerings;
        case 'load-balancers': return (await unwrap(c.GET('/api/v1/projects/{projectID}/load-balancers', project))).load_balancers;
        case 'port-forwarding': return (await unwrap(c.GET('/api/v1/projects/{projectID}/port-forwarding', project))).rules;
        case 'vpn-tunnels': return (await unwrap(c.GET('/api/v1/projects/{projectID}/vpn-tunnels', project))).tunnels;
        case 'bgp-peers': return (await unwrap(c.GET('/api/v1/projects/{projectID}/bgp-peers', project))).peers;
        case 'usage': return (await unwrap(c.GET('/api/v1/projects/{projectID}/usage', project))).records;
        case 'security-groups': return (await unwrap(c.GET('/api/v1/projects/{projectID}/security-groups', project))).security_groups;
        case 'floating-ips': return (await unwrap(c.GET('/api/v1/projects/{projectID}/floating-ips', project))).floating_ips;
        case 'members': return memberScope === 'project'
          ? (await unwrap(c.GET('/api/v1/projects/{projectID}/members', project))).members
          : (await unwrap(c.GET('/api/v1/accounts/{accountID}/members', { params: { path: { accountID } } }))).members;
        case 'invites': return memberScope === 'project'
          ? (await unwrap(c.GET('/api/v1/projects/{projectID}/invites', project))).invites
          : (await unwrap(c.GET('/api/v1/accounts/{accountID}/invites', { params: { path: { accountID } } }))).invites;
      }
    });
  }

  track(pid: string, id: string, job?: Job) {
    if (!this.tracked.has(pid)) this.tracked.set(pid, new Set());
    this.tracked.get(pid)!.add(id);
    // An operation receipt may arrive after navigating away or losing access.
    if (job && pid === this.scope.projectID && !this.missing('jobs')) {
      this.version.jobs = (this.version.jobs ?? 0) + 1;
      this.busy.jobs = false;
      delete this.jobErrors[id];
      this.data.jobs = [job, ...this.data.jobs.filter(j => j.id !== id)].sort(byLatestJob);
      this.loaded.jobs = true;
    }
  }

  private async getJob(projectID: string, jobID: string) {
    const { job } = await unwrap(this.client.GET('/api/v1/projects/{projectID}/jobs/{jobID}', { params: { path: { projectID, jobID } } }));
    return job;
  }

  async lookupJob(jobID: string, retry = false) {
    if (this.closed || this.missing('jobs') || this.jobBusy[jobID]) return;
    if (!retry && (this.jobErrors[jobID] || this.data.jobs.some(j => j.id === jobID))) return;
    const projectID = this.scope.projectID;
    const version = this.projectVersion;
    this.jobBusy[jobID] = true;
    try {
      const job = await this.getJob(projectID, jobID);
      if (version === this.projectVersion && !this.closed) this.track(projectID, jobID, job);
    } catch (e) {
      if (version !== this.projectVersion || this.closed) return;
      this.jobErrors[jobID] = message(e);
      if (!transient(e)) {
        this.data.jobs = this.data.jobs.filter(j => j.id !== jobID);
        this.tracked.get(projectID)?.delete(jobID);
      }
    } finally {
      if (version === this.projectVersion) delete this.jobBusy[jobID];
    }
  }

  private async jobs() {
    if (this.closed || this.missing('jobs')) return;
    const projectID = this.scope.projectID;
    const previous = new Map(this.data.jobs.map(j => [j.id, j]));
    const version = this.version.jobs = (this.version.jobs ?? 0) + 1;
    this.busy.jobs = true;
    try {
      const { jobs } = await unwrap(this.client.GET('/api/v1/projects/{projectID}/jobs', { params: { path: { projectID } } }));
      if (version !== this.version.jobs) return;
      const byID = new Map(jobs.map(j => [j.id, j]));
      const tracked = this.tracked.get(projectID);
      const ids = tracked ? [...tracked].filter(id => !byID.has(id) && !this.jobBusy[id]) : [];
      const extra = await Promise.allSettled(ids.map(id => this.getJob(projectID, id)));
      if (version !== this.version.jobs) return;
      for (const id of byID.keys()) delete this.jobErrors[id];
      for (const [index, result] of extra.entries()) {
        const id = ids[index];
        if (result.status === 'fulfilled') {
          byID.set(id, result.value);
          delete this.jobErrors[id];
        } else {
          this.jobErrors[id] = message(result.reason);
          if (transient(result.reason)) {
            const cached = previous.get(id);
            if (cached) byID.set(id, cached as Job);
          } else {
            tracked?.delete(id);
          }
        }
      }
      const rows = [...byID.values()].sort(byLatestJob);
      delete this.errors.jobs;
      delete this.stale.jobs;
      this.data.jobs = rows;
      this.loaded.jobs = true;
      if (rows.some(j => !isActive(j) && previous.has(j.id) && previous.get(j.id)?.status !== j.status)) await this.load('vms');
    } catch (e) {
      if (version === this.version.jobs) this.failed('jobs', e);
    } finally {
      if (version === this.version.jobs) this.busy.jobs = false;
    }
  }
}
