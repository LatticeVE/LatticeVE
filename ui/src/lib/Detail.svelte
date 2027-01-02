<script lang="ts">
  import { Dialog, Tabs } from 'bits-ui';
  import { untrack } from 'svelte';
  import VmConsole from './VmConsole.svelte';
  import type { ConsoleClient } from './consoleClient';
  import { consoleUnavailable } from './consoleAvailability';
  import {
    ArrowLeft, ArrowRight, ArrowUpCircle, ArrowUpRight, Boxes, Cable, ChevronDown, ChevronRight, Disc, Disc3, Download, FileText, Info, KeyRound, Link2, Pencil,
    Play, Plus, RefreshCw, RotateCw, Server, Share2, Shield, Square, SquareTerminal, Trash2, Unlink, Upload, Braces, Waypoints, X
  } from '@lucide/svelte';
  import K3sPodLogsModal from './K3sPodLogsModal.svelte';
  import K3sUpgradeModal from './K3sUpgradeModal.svelte';
  import VmMigrateModal from './VmMigrateModal.svelte';
  import VmResizeModal from './detail/VmResizeModal.svelte';
  import VmNetworkTab from './detail/VmNetworkTab.svelte';
  import VpcDnsTab from './detail/VpcDnsTab.svelte';
  import HostPciTab from './detail/HostPciTab.svelte';
  import VmPciTab from './detail/VmPciTab.svelte';
  import K3sNodePoolsTab from './detail/K3sNodePoolsTab.svelte';
  import VmSecurityGroups from './VmSecurityGroups.svelte';
  import type { Catalog } from './catalog.svelte';
  import { message } from './catalog.svelte';
  import { columns, display, shortKey } from './columns';
  import type { Kind, Row, RequestAction } from './model';
  import { bytes, time, title, nameOf, keyOf, templateState, views, sectionOf, systemOnlyKinds } from './model';
  import { k3sNodeDisplayState, k3sNodeHealthDetail, matchLiveK3sNode, orphanedLiveK3sNodes } from './k3sNodes';
  import type { Client } from './api';
  import { unwrap } from './api';
  import type { components } from './schema';
  import { scopedHref } from './scopeLinks';
  import Badge from './Badge.svelte';
  import Copy from './Copy.svelte';
  import JobProgress from './JobProgress.svelte';
  import VpcTopology from './VpcTopology.svelte';

  type Port = components['schemas']['Port'];
  type LivePod = components['schemas']['K3sLivePod'];
  type PodsResponse = components['schemas']['K3sPodsResponse'];
  type LiveNode = components['schemas']['K3sLiveNode'];
  type LiveNodesResponse = components['schemas']['K3sLiveNodesResponse'];
  type LiveWorkload = components['schemas']['K3sLiveWorkload'];
  type WorkloadsResponse = components['schemas']['K3sWorkloadsResponse'];
  type LiveEvent = components['schemas']['K3sLiveEvent'];
  type EventsResponse = components['schemas']['K3sEventsResponse'];
  type LiveService = components['schemas']['K3sLiveService'];
  type ServicesResponse = components['schemas']['K3sServicesResponse'];
  type ClusterHealthResponse = components['schemas']['K3sClusterHealthResponse'];
  type K3sUpgradePlan = components['schemas']['K3sUpgradePlan'];
  type K3sEtcdSnapshot = components['schemas']['K3sEtcdSnapshot'];
  type K3sEtcdSnapshotListResponse = components['schemas']['K3sEtcdSnapshotListResponse'];
  type K3sLoadBalancerListResponse = components['schemas']['K3sLoadBalancerListResponse'];
  type SnapshotPolicyListResponse = components['schemas']['SnapshotPolicyListResponse'];
  type VMMigrationListResponse = components['schemas']['VMMigrationListResponse'];
  type VPCDetail = components['schemas']['VPCDetail'];

  let {
    kind, row, catalog, client, consoleClient, initialTab, refreshTick = 0, canViewSystem = true,
    embedded = false, mutationBlocked, back, request, createResource, notify
  }: {
    kind: Kind; row: Row; catalog: Catalog; client: Client; consoleClient: ConsoleClient;
    initialTab?: string; refreshTick?: number; canViewSystem?: boolean; embedded?: boolean; mutationBlocked?: string;
    back: () => void; request: RequestAction; createResource?: (kind: Kind, prefill?: Record<string, string>) => void; notify: (msg: string) => void;
  } = $props();

  const uid = $props.id();
  const consoleReasonID = `${uid}-console-reason`;
  const unavailable = $derived(kind === 'vms' ? consoleUnavailable(row) : '');
  let localTick = $state(0);
  let sgBusy = $state(false);
  let vpcBusy = $state(false);
  let nodesForceSeq = $state(0);
  let podsForceSeq = $state(0);
  let workloadsForceSeq = $state(0);
  let eventsForceSeq = $state(0);
  let servicesForceSeq = $state(0);
  let healthForceSeq = $state(0);
  let lastLiveNodesSeq = 0;
  let lastNodePodsSeq = 0;
  let lastPodsSeq = 0;
  let lastWorkloadsSeq = 0;
  let lastEventsSeq = 0;
  let lastServicesSeq = 0;
  let lastHealthSeq = 0;
  type K3sClusterDetailResponse = {
    cluster: components['schemas']['K3sCluster'];
    nodes: components['schemas']['K3sNode'][];
  };
  let clusterDetailData = $state<K3sClusterDetailResponse | undefined>(undefined);
  let clusterDetailError = $state('');
  let clusterDetailLoading = $state(false);
  let clusterDetailReqSeq = 0;
  let lastClusterDetailID = '';
  let liveNodesData = $state<LiveNodesResponse | { error: string } | undefined>(undefined);
  let liveNodesLoading = $state(false);
  let liveNodesReqSeq = 0;
  let lastLiveNodesClusterID = '';
  let nodeTabPods = $state<Promise<Record<string, PodsResponse | { error: string }>> | undefined>(undefined);
  let clusterPods = $state<Promise<PodsResponse | { error: string }> | undefined>(undefined);
  let clusterWorkloads = $state<Promise<WorkloadsResponse | { error: string }> | undefined>(undefined);
  let clusterEvents = $state<Promise<EventsResponse | { error: string }> | undefined>(undefined);
  let clusterServices = $state<Promise<ServicesResponse | { error: string }> | undefined>(undefined);
  let clusterHealth = $state<Promise<ClusterHealthResponse | { error: string }> | undefined>(undefined);
  let clusterUpgradePlan = $state<Promise<K3sUpgradePlan | { error: string }> | undefined>(undefined);
  let clusterEtcdSnapshots = $state<Promise<K3sEtcdSnapshotListResponse | { error: string }> | undefined>(undefined);
  let clusterLoadBalancers = $state<Promise<K3sLoadBalancerListResponse | { error: string }> | undefined>(undefined);
  let upgradeModalOpen = $state(false);
  let etcdSnapName = $state('');
  let etcdSnapDesc = $state('');
  let etcdSnapBusy = $state(false);
  let lbSyncBusy = $state(false);
  let migrateModalOpen = $state(false);
  let resizeModalOpen = $state(false);
  let snapshotPolicies = $state<Promise<SnapshotPolicyListResponse | { error: string }> | undefined>(undefined);
  let policyName = $state('');
  let policyInterval = $state(1440);
  let policyKeepCount = $state(7);
  let policyKeepDays = $state(0);
  let policyBusy = $state(false);
  let cloneSnapID = $state('');
  let cloneName = $state('');
  let cloneBusy = $state(false);
  let snapTplID = $state('');
  let snapTplName = $state('');
  let snapTplBusy = $state(false);
  let cloneModalOpen = $state(false);
  let vmCloneName = $state('');
  let vmCloneOfferingID = $state('');
  let vmCloneNetworkID = $state('');
  let vmCloneIncludeVolumes = $state(false);
  let vmCloneQuiesce = $state(false);
  let vmCloneBusy = $state(false);
  let vmCloneError = $state('');
  const emptyNodePods: Promise<Record<string, PodsResponse | { error: string }>> = Promise.resolve({});
  let podNamespace = $state('');
  let podNode = $state('');
  let podFilter = $state('');
  let workloadNamespace = $state('');
  let workloadKind = $state('');
  let workloadFilter = $state('');
  let eventNamespace = $state('');
  let eventType = $state('');
  let eventFilter = $state('');
  let serviceNamespace = $state('');
  let serviceType = $state('');
  let serviceFilter = $state('');
  let expandedNodes = $state<Record<string, boolean>>({});
  let k8sActionBusy = $state(false);
  let logPod = $state<LivePod | null>(null);

  const isFirecracker = $derived(kind === 'vms' && row.runtime === 'firecracker');
  const consoleTabLabel = $derived(isFirecracker ? 'Serial Console' : 'VNC Console');
  const normalizeTab = (t?: string) => {
    if (!t) return undefined;
    if (kind === 'vms' && t === 'Console') return consoleTabLabel;
    return t;
  };
  const tabs = $derived([
    ...(kind === 'vpcs' ? ['Topology'] : ['Details']),
    ...(kind === 'vms' ? ['Networking', 'PCI / GPU', 'Security groups', 'Storage', 'Snapshots', 'Events / Jobs', consoleTabLabel]
      : kind === 'hosts' ? ['PCI / GPU']
      : kind === 'clusters' ? ['Nodes', 'Node Pools', 'Pods', 'Workloads', 'Services', 'Backups', 'Events']
      : kind === 'instance-groups' || kind === 'affinity-groups' ? ['Instances']
      : kind === 'security-groups' ? ['Rules', 'Ports']
      : kind === 'networks' ? ['Ports']
      : kind === 'floating-ips' ? ['Port forwarding']
      : kind === 'vpcs' ? ['Subnets', 'Routes', 'Peerings', 'Load balancers', 'DNS', 'VPN', 'BGP', 'Details']
      : kind === 'projects' ? ['Members', 'Invites', 'Quotas']
      : kind === 'accounts' ? ['Projects', 'Members', 'Invites']
      : []),
    'Raw JSON'
  ]);

  const defaultTab = (k: Kind) => (k === 'vpcs' ? 'Topology' : 'Details');
  let tab = $state<string>(untrack(() => {
    const mapped = normalizeTab(initialTab);
    return mapped && tabs.includes(mapped) ? mapped : defaultTab(kind);
  }));
  const hasExtraTabs = $derived(tabs.length > 2);
  const isConsoleTab = $derived(kind === 'vms' && tab === consoleTabLabel);
  const hideInfoCard = $derived(!hasExtraTabs || isConsoleTab || (kind === 'vpcs' && tab !== 'Details'));
  let lastResource = untrack(() => `${kind}:${keyOf(row)}:${initialTab ?? ''}`);
  $effect(() => {
    const marker = `${kind}:${keyOf(row)}:${initialTab ?? ''}`;
    if (marker !== lastResource) {
      lastResource = marker;
      const mapped = normalizeTab(initialTab);
      tab = mapped && tabs.includes(mapped) ? mapped : defaultTab(kind);
      podNamespace = '';
      podNode = '';
      podFilter = '';
      workloadNamespace = '';
      workloadKind = '';
      workloadFilter = '';
      eventNamespace = '';
      eventType = '';
      eventFilter = '';
      serviceNamespace = '';
      serviceType = '';
      serviceFilter = '';
      expandedNodes = {};
      logPod = null;
      lastLiveNodesSeq = nodesForceSeq;
      lastNodePodsSeq = nodesForceSeq;
      lastPodsSeq = podsForceSeq;
      lastWorkloadsSeq = workloadsForceSeq;
      lastEventsSeq = eventsForceSeq;
      lastServicesSeq = servicesForceSeq;
      lastHealthSeq = healthForceSeq;
    }
  });

  const tick = $derived(refreshTick + localTick);
  const disk = ['storage_pool_id', 'root_disk_id', 'root_disk_bytes'];
  const related = $derived(catalog.data.jobs.filter(j => j.resource_id === row.id).sort((a, b) => b.updated_at.localeCompare(a.updated_at)));
  const relatedEvents = $derived(catalog.data.events.filter(e => e.resource_id === row.id).sort((a, b) => b.created_at.localeCompare(a.created_at)));
  const Icon = $derived(views[kind][1]);
  const sectionName = $derived(sectionOf(kind));
  const fields = $derived(
    Object.entries(row)
      .filter(([key]) => (kind !== 'vms' || !disk.includes(key)) && !(kind === 'vms' && key === 'k3s_cluster_name' && row.k3s_cluster_id))
      .flatMap(([key, value]): [string, unknown][] => {
        if (key === 'backend_config' && value && typeof value === 'object' && !Array.isArray(value)) {
          return Object.entries(value as Record<string, unknown>).filter(([, v]) => v !== '' && v != null);
        }
        return [[key, value]];
      })
  );
  const busy = $derived(row.desired_generation !== row.observed_generation || related.some(j => ['queued', 'running'].includes(j.status)));
  const statusValue = $derived((kind === 'templates' || kind === 'isos') ? templateState(row) : (row.state ?? row.status));
  const primaryKey = $derived(keyOf(row));
  const keyLabel = $derived(kind === 'agent-ca' ? 'Fingerprint' : 'ID');

  const mapping: Record<string, Kind> = $derived({
    project_id: 'projects', zone_id: 'zones', host_id: 'hosts', storage_pool_id: 'storage-pools',
    account_id: 'accounts', template_id: 'templates', iso_id: 'isos', source_vm_id: 'vms', network_id: 'networks', provider_network_id: 'provider-networks',
    external_provider_network_id: 'provider-networks', port_id: 'ports', floating_ip_id: 'floating-ips',
    vpc_id: 'vpcs', vpc_a_id: 'vpcs', vpc_b_id: 'vpcs',
    k3s_cluster_id: 'clusters',
    volume_id: 'volumes', vm_id: 'vms', attached_vm_id: 'vms', source_snapshot_id: 'volume-snapshots',
    offering_id: kind === 'networks' ? 'network-profiles' : 'instance-types',
    worker_offering_id: 'instance-types', control_plane_offering_id: 'instance-types', resource_id: 'vms'
  });

  const summaryFields = $derived(
    columns[kind]
      .filter(f => !['name', 'state', 'status', 'created_at', 'updated_at', 'id', 'fingerprint'].includes(f.key))
      .filter(f => f.key !== 'k3s_cluster_id' || !!row.k3s_cluster_id)
      .slice(0, kind === 'vms' && row.k3s_cluster_id ? 9 : 8)
  );

  // Deduplicate Details tab attributes already shown in the persistent info-card.
  const detailFields = $derived.by(() => {
    if (hideInfoCard) return fields;
    const coreKeys = new Set<string>(['id', 'created_at', 'updated_at', ...(kind === 'agent-ca' ? ['fingerprint'] : [])]);
    const infoKeys = new Set<string>(coreKeys);
    for (const f of summaryFields) infoKeys.add(f.key);
    const deduped = fields.filter(([key]) => !infoKeys.has(key));
    return deduped.length > 0 ? deduped : fields.filter(([key]) => !coreKeys.has(key));
  });

  function refreshAll() {
    localTick++;
    void catalog.refresh();
  }

  function accountAccessHref(accountID: string, target: 'members' | 'invites') {
    return scopedHref(`/${target}`, { ...catalog.scope, memberScope: 'account', accountID });
  }

  function resourceHref(target: Kind, id: string, resource?: Row): string {
    const projectID = target === 'projects' ? id : resource?.project_id ?? row.project_id ?? catalog.scope.projectID;
    const networkID = target === 'networks' ? id
      : target === 'ports' ? resource?.network_id ?? row.network_id
      : projectID === catalog.scope.projectID ? catalog.scope.networkID : '';
    const zoneID = target === 'zones' ? id : resource?.zone_id
      ?? (target === 'ports' ? catalog.data.networks.find(n => n.id === networkID)?.zone_id : undefined)
      ?? row.zone_id ?? catalog.scope.zoneID;
    return scopedHref(`/${target}/${encodeURIComponent(id)}`, { projectID, zoneID, networkID });
  }

  function linkable(targetKind: Kind | undefined, value: unknown, resource?: Row): string | undefined {
    if (!targetKind || value == null || value === '') return undefined;
    if (!canViewSystem && systemOnlyKinds.has(targetKind)) return undefined;
    return resourceHref(targetKind, String(value), resource);
  }

  $effect(() => {
    const t = tick;
    void t;
    if (kind !== 'clusters' || tab !== 'Nodes') {
      return;
    }
    const clusterID = row.id;
    const projectID = row.project_id;
    if (lastClusterDetailID !== clusterID) {
      lastClusterDetailID = clusterID;
      clusterDetailData = undefined;
      clusterDetailError = '';
    }
    const reqID = ++clusterDetailReqSeq;
    clusterDetailLoading = true;
    clusterDetailError = '';
    void unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}', {
      params: { path: { projectID, clusterID } }
    })).then((res) => {
      if (reqID !== clusterDetailReqSeq) return;
      clusterDetailData = res;
      clusterDetailError = '';
    }).catch((err) => {
      if (reqID !== clusterDetailReqSeq) return;
      clusterDetailError = message(err);
    }).finally(() => {
      if (reqID === clusterDetailReqSeq) {
        clusterDetailLoading = false;
      }
    });
  });

  $effect(() => {
    const seq = nodesForceSeq;
    const force = seq !== lastLiveNodesSeq;
    lastLiveNodesSeq = seq;
    const t = tick;
    void t;
    const clusterID = row.id;
    if (lastLiveNodesClusterID !== clusterID) {
      lastLiveNodesClusterID = clusterID;
      liveNodesData = undefined;
    }
    if (kind !== 'clusters' || tab !== 'Nodes' || !row.kubeconfig_ready) {
      liveNodesLoading = false;
      if (!row.kubeconfig_ready) liveNodesData = undefined;
      return;
    }
    const reqID = ++liveNodesReqSeq;
    liveNodesLoading = true;
    void unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/live-nodes', {
      params: { path: { projectID: row.project_id, clusterID }, query: force ? { refresh: true } : undefined }
    })).then((res) => {
      if (reqID !== liveNodesReqSeq) return;
      liveNodesData = res;
    }).catch((err) => {
      if (reqID !== liveNodesReqSeq) return;
      liveNodesData = { error: message(err) };
    }).finally(() => {
      if (reqID === liveNodesReqSeq) {
        liveNodesLoading = false;
      }
    });
  });

  $effect(() => {
    const seq = nodesForceSeq;
    const force = seq !== lastNodePodsSeq;
    lastNodePodsSeq = seq;
    tick;
    if (kind !== 'clusters' || tab !== 'Nodes' || !row.kubeconfig_ready) {
      nodeTabPods = undefined;
      return;
    }
    const expanded = Object.keys(expandedNodes).filter(name => expandedNodes[name]);
    if (!expanded.length) {
      nodeTabPods = undefined;
      return;
    }
    nodeTabPods = Promise.all(expanded.map(async (name) => {
      const res = await unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/pods', {
        params: {
          path: { projectID: row.project_id, clusterID: row.id },
          query: { node: name, ...(force ? { refresh: true } : {}) }
        }
      })).catch((err): { error: string } => ({ error: message(err) }));
      return [name, res] as const;
    })).then((entries): Record<string, PodsResponse | { error: string }> => Object.fromEntries(entries));
  });

  $effect(() => {
    const seq = podsForceSeq;
    const force = seq !== lastPodsSeq;
    lastPodsSeq = seq;
    tick;
    if (kind !== 'clusters' || tab !== 'Pods' || !row.kubeconfig_ready) {
      clusterPods = undefined;
      return;
    }
    clusterPods = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/pods', {
      params: {
        path: { projectID: row.project_id, clusterID: row.id },
        query: {
          ...(podNamespace ? { namespace: podNamespace } : {}),
          ...(podNode ? { node: podNode } : {}),
          ...(force ? { refresh: true } : {})
        }
      }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  $effect(() => {
    const seq = workloadsForceSeq;
    const force = seq !== lastWorkloadsSeq;
    lastWorkloadsSeq = seq;
    tick;
    if (kind !== 'clusters' || tab !== 'Workloads' || !row.kubeconfig_ready) {
      clusterWorkloads = undefined;
      return;
    }
    clusterWorkloads = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/workloads', {
      params: {
        path: { projectID: row.project_id, clusterID: row.id },
        query: {
          ...(workloadNamespace ? { namespace: workloadNamespace } : {}),
          ...(force ? { refresh: true } : {})
        }
      }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  $effect(() => {
    const seq = eventsForceSeq;
    const force = seq !== lastEventsSeq;
    lastEventsSeq = seq;
    tick;
    if (kind !== 'clusters' || tab !== 'Events' || !row.kubeconfig_ready) {
      clusterEvents = undefined;
      return;
    }
    clusterEvents = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/events', {
      params: {
        path: { projectID: row.project_id, clusterID: row.id },
        query: {
          ...(eventNamespace ? { namespace: eventNamespace } : {}),
          ...(eventType ? { type: eventType as 'Normal' | 'Warning' } : {}),
          ...(force ? { refresh: true } : {})
        }
      }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  $effect(() => {
    const seq = servicesForceSeq;
    const force = seq !== lastServicesSeq;
    lastServicesSeq = seq;
    tick;
    if (kind !== 'clusters' || tab !== 'Services' || !row.kubeconfig_ready) {
      clusterServices = undefined;
      return;
    }
    clusterServices = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/services', {
      params: {
        path: { projectID: row.project_id, clusterID: row.id },
        query: {
          ...(serviceNamespace ? { namespace: serviceNamespace } : {}),
          ...(force ? { refresh: true } : {})
        }
      }
    })).catch((err): { error: string } => ({ error: message(err) }));
    clusterLoadBalancers = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/load-balancers', {
      params: { path: { projectID: row.project_id, clusterID: row.id } }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  $effect(() => {
    tick;
    if (kind !== 'clusters' || tab !== 'Backups') {
      clusterEtcdSnapshots = undefined;
      return;
    }
    clusterEtcdSnapshots = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots', {
      params: { path: { projectID: row.project_id, clusterID: row.id } }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  $effect(() => {
    tick;
    if (kind !== 'vms' || tab !== 'Snapshots') {
      snapshotPolicies = undefined;
      return;
    }
    snapshotPolicies = unwrap(client.GET('/api/v1/projects/{projectID}/snapshot-policies', {
      params: { path: { projectID: row.project_id } }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  $effect(() => {
    tick;
    if (kind !== 'clusters' || row.state !== 'upgrading' || (tab !== 'Details' && tab !== 'Nodes')) {
      clusterUpgradePlan = undefined;
      return;
    }
    clusterUpgradePlan = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/upgrade-plan', {
      params: { path: { projectID: row.project_id, clusterID: row.id } }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  $effect(() => {
    const seq = healthForceSeq;
    const force = seq !== lastHealthSeq;
    lastHealthSeq = seq;
    tick;
    if (kind !== 'clusters' || tab !== 'Details') {
      clusterHealth = undefined;
      return;
    }
    clusterHealth = unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/health', {
      params: {
        path: { projectID: row.project_id, clusterID: row.id },
        query: force ? { refresh: true } : undefined
      }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  function workloadResourceKind(k: LiveWorkload['kind']): 'deployments' | 'statefulsets' | 'daemonsets' {
    if (k === 'Deployment') return 'deployments';
    if (k === 'StatefulSet') return 'statefulsets';
    return 'daemonsets';
  }

  function filterWorkloads(items: LiveWorkload[] | undefined, kindFilter: string, query: string): LiveWorkload[] {
    if (!items?.length) return [];
    const q = query.trim().toLowerCase();
    return items.filter(w => {
      if (kindFilter && w.kind !== kindFilter) return false;
      if (!q) return true;
      return w.name.toLowerCase().includes(q) || w.namespace.toLowerCase().includes(q) || w.images.some(img => img.toLowerCase().includes(q));
    });
  }

  function filterEvents(items: LiveEvent[] | undefined, query: string): LiveEvent[] {
    if (!items?.length) return [];
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(ev =>
      ev.reason.toLowerCase().includes(q) ||
      ev.message.toLowerCase().includes(q) ||
      (ev.namespace ?? '').toLowerCase().includes(q) ||
      (ev.involved_name ?? '').toLowerCase().includes(q) ||
      (ev.involved_kind ?? '').toLowerCase().includes(q)
    );
  }

  function filterServices(items: LiveService[] | undefined, typeFilter: string, query: string): LiveService[] {
    if (!items?.length) return [];
    const q = query.trim().toLowerCase();
    return items.filter(s => {
      if (typeFilter && s.type !== typeFilter) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.namespace.toLowerCase().includes(q) ||
        (s.cluster_ip ?? '').toLowerCase().includes(q) ||
        (s.external_ips ?? []).some(ip => ip.toLowerCase().includes(q))
      );
    });
  }

  function formatServicePorts(ports: LiveService['ports']): string {
    if (!ports?.length) return '—';
    return ports.map(p => {
      let s = `${p.port}/${p.protocol}`;
      if (p.target_port && p.target_port !== String(p.port)) s += `→${p.target_port}`;
      if (p.node_port) s += ` (:${p.node_port})`;
      return s;
    }).join(', ');
  }

  function autoscalerStatusLabel(status: string): string {
    switch (status) {
      case 'disabled': return 'Disabled';
      case 'scaling': return 'Scaling';
      case 'cooldown': return 'Cooldown';
      case 'at_max': return 'At max';
      case 'pressure': return 'Pending pressure';
      default: return 'Idle';
    }
  }

  function pct(used: number | undefined, cap: number | undefined): number {
    if (used == null || !cap || cap <= 0) return 0;
    return Math.min(100, Math.max(0, Math.round((used / cap) * 100)));
  }

  async function runNodeAction(nodeName: string, action: 'cordon' | 'uncordon' | 'drain') {
    if (mutationBlocked || k8sActionBusy) return;
    if (action !== 'uncordon' && !window.confirm(`${title(action)} Kubernetes node ${nodeName}?`)) return;
    k8sActionBusy = true;
    try {
      const res = await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/live-nodes/{nodeName}/action', {
        params: { path: { projectID: row.project_id, clusterID: row.id, nodeName } },
        body: { action }
      }));
      nodesForceSeq++;
      podsForceSeq++;
      localTick++;
      if (action === 'drain') {
        notify(`Drained ${res.node}: ${res.evicted} evicted${res.pdb_blocked ? `, ${res.pdb_blocked} blocked by PDB` : ''}`);
      } else {
        notify(`${title(action)}ed node ${res.node}`);
      }
    } catch (e) { notify(message(e)); }
    finally { k8sActionBusy = false; }
  }

  async function downloadCSIManifest() {
    if (k8sActionBusy) return;
    k8sActionBusy = true;
    try {
      const yaml = await unwrap(client.GET('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/csi-manifest', {
        params: { path: { projectID: row.project_id, clusterID: row.id } },
        parseAs: 'text'
      }));
      const blob = new Blob([yaml], { type: 'application/yaml' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `latticeve-csi-${row.name || row.id}.yaml`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify(`Downloaded CSI manifest for ${row.name}.`);
    } catch (e) { notify(message(e)); }
    finally { k8sActionBusy = false; }
  }

  async function replaceK3sNode(node: components['schemas']['K3sNode']) {
    if (mutationBlocked || k8sActionBusy || node.replace_requested_at || node.state === 'deleting') return;
    const label = node.node_name || `${node.role}-${node.ordinal}`;
    if (!window.confirm(`Replace ${node.role} node ${label}? A replacement VM will be provisioned and become ready before this node is drained and removed.`)) return;
    k8sActionBusy = true;
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/nodes/{nodeID}/replace', {
        params: { path: { projectID: row.project_id, clusterID: row.id, nodeID: node.id } },
        body: { reason: 'operator requested replacement from UI' }
      }));
      nodesForceSeq++;
      localTick++;
      refreshAll();
      notify(`Queued replacement for ${node.role} node ${label}`);
    } catch (e) { notify(message(e)); }
    finally { k8sActionBusy = false; }
  }

  async function deleteK8sPod(pod: LivePod) {
    if (mutationBlocked || k8sActionBusy) return;
    if (!window.confirm(`Delete pod ${pod.namespace}/${pod.name}?`)) return;
    k8sActionBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/pods/{namespace}/{podName}', {
        params: { path: { projectID: row.project_id, clusterID: row.id, namespace: pod.namespace, podName: pod.name } }
      }));
      podsForceSeq++;
      nodesForceSeq++;
      localTick++;
      notify(`Deleted pod ${pod.namespace}/${pod.name}`);
    } catch (e) { notify(message(e)); }
    finally { k8sActionBusy = false; }
  }

  async function restartK8sWorkload(w: LiveWorkload) {
    if (mutationBlocked || k8sActionBusy) return;
    if (!window.confirm(`Trigger rolling restart of ${w.kind} ${w.namespace}/${w.name}?`)) return;
    k8sActionBusy = true;
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/workloads/{kind}/{namespace}/{name}/restart', {
        params: { path: { projectID: row.project_id, clusterID: row.id, kind: workloadResourceKind(w.kind), namespace: w.namespace, name: w.name } }
      }));
      workloadsForceSeq++;
      podsForceSeq++;
      localTick++;
      notify(`Restart triggered for ${w.namespace}/${w.name}`);
    } catch (e) { notify(message(e)); }
    finally { k8sActionBusy = false; }
  }

  async function scaleK8sWorkload(w: LiveWorkload) {
    if (mutationBlocked || k8sActionBusy || w.kind === 'DaemonSet') return;
    const raw = window.prompt(`Scale ${w.kind} ${w.namespace}/${w.name} replicas (0-100):`, String(w.desired));
    if (raw == null) return;
    const replicas = Number(raw.trim());
    if (!Number.isInteger(replicas) || replicas < 0 || replicas > 100) {
      notify('Replicas must be an integer between 0 and 100');
      return;
    }
    k8sActionBusy = true;
    try {
      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/workloads/{kind}/{namespace}/{name}/scale', {
        params: { path: { projectID: row.project_id, clusterID: row.id, kind: w.kind === 'Deployment' ? 'deployments' : 'statefulsets', namespace: w.namespace, name: w.name } },
        body: { replicas }
      }));
      workloadsForceSeq++;
      podsForceSeq++;
      localTick++;
      notify(`Scaled ${w.namespace}/${w.name} to ${replicas}`);
    } catch (e) { notify(message(e)); }
    finally { k8sActionBusy = false; }
  }

  function toggleNodePods(nodeName: string) {
    expandedNodes = { ...expandedNodes, [nodeName]: !expandedNodes[nodeName] };
  }

  function openNodeInPodsTab(nodeName: string) {
    podNamespace = '';
    podNode = nodeName;
    tab = 'Pods';
  }

  function podsForNode(res: PodsResponse | { error: string } | undefined, nodeName: string): LivePod[] {
    if (!res || 'error' in res) return [];
    return res.pods.filter(p => p.node_name === nodeName);
  }

  function formatMillicores(m?: number) {
    if (m == null) return '—';
    if (m >= 1000) {
      const cores = Number((m / 1000).toFixed(2));
      return `${cores} ${cores === 1 ? 'core' : 'cores'}`;
    }
    return `${m}m`;
  }

  function liveResponse(live: LiveNodesResponse | { error: string } | undefined): LiveNodesResponse | undefined {
    return live && !('error' in live) ? live : undefined;
  }

  function filterPods(pods: LivePod[] | undefined, query: string): LivePod[] {
    if (!pods?.length) return [];
    const q = query.trim().toLowerCase();
    if (!q) return pods;
    return pods.filter(p =>
      p.name.toLowerCase().includes(q) ||
      p.namespace.toLowerCase().includes(q) ||
      p.phase.toLowerCase().includes(q) ||
      (p.node_name ?? '').toLowerCase().includes(q) ||
      (p.pod_ip ?? '').toLowerCase().includes(q)
    );
  }

  let vpcDetailData = $state<VPCDetail | undefined>(undefined);
  let vpcDetailLoading = $state(false);
  let vpcDetailError = $state('');
  let vpcDetailSeq = 0;

  $effect(() => {
    tick;
    if (kind !== 'vpcs') {
      vpcDetailData = undefined;
      vpcDetailLoading = false;
      vpcDetailError = '';
      return;
    }
    const projectID = row.project_id;
    const vpcID = row.id;
    const seq = ++vpcDetailSeq;
    vpcDetailLoading = true;
    vpcDetailError = '';
    unwrap(client.GET('/api/v1/projects/{projectID}/vpcs/{vpcID}', {
      params: { path: { projectID, vpcID } }
    })).then(res => {
      if (seq !== vpcDetailSeq) return;
      vpcDetailData = res;
      vpcDetailLoading = false;
    }).catch(err => {
      if (seq !== vpcDetailSeq) return;
      vpcDetailError = message(err);
      vpcDetailLoading = false;
    });
  });

  const vpcTabCounts = $derived<Record<string, number | undefined>>(
    kind === 'vpcs' && vpcDetailData && vpcDetailData.vpc.id === row.id
      ? {
          Subnets: vpcDetailData.subnets?.length ?? 0,
          Routes: vpcDetailData.routes?.length ?? 0,
          Peerings: vpcDetailData.peerings?.length ?? 0,
          'Load balancers': vpcDetailData.load_balancers?.length ?? 0,
          DNS: vpcDetailData.dns_records?.length ?? 0,
          VPN: catalog.data['vpn-tunnels'].filter(t => t.vpc_id === row.id).length,
          BGP: catalog.data['bgp-peers'].filter(p => p.vpc_id === row.id).length
        }
      : {}
  );

  let netPortsData = $state<Port[] | undefined>(undefined);
  let netPortsLoading = $state(false);
  let netPortsError = $state('');
  let netPortsSeq = 0;
  let netSGByPortID = $state<Record<string, { id: string; name: string }[]>>({});
  let netSGSeq = 0;

  $effect(() => {
    tick;
    if (kind !== 'networks') {
      netPortsData = undefined;
      netPortsLoading = false;
      netPortsError = '';
      netSGByPortID = {};
      return;
    }
    const projectID = row.project_id;
    const networkID = row.id;
    const seq = ++netPortsSeq;
    netPortsLoading = true;
    netPortsError = '';
    networkPorts(projectID, networkID)
      .then(list => {
        if (seq !== netPortsSeq) return;
        netPortsData = list;
        netPortsLoading = false;
      })
      .catch(err => {
        if (seq !== netPortsSeq) return;
        netPortsData = undefined;
        netPortsError = message(err);
        netPortsLoading = false;
      });
  });

  $effect(() => {
    tick;
    const portsList = netPortsData ?? [];
    if (kind !== 'networks' || !portsList.length) {
      netSGByPortID = {};
      return;
    }
    const projectID = row.project_id;
    const sgs = (catalog.data['security-groups'] ?? []).filter(s => s.project_id === projectID);
    const seq = ++netSGSeq;
    const portSet = new Set(portsList.map(p => p.id));
    Promise.allSettled(
      sgs.map(async s => {
        const res = await unwrap(client.GET('/api/v1/projects/{projectID}/security-groups/{securityGroupID}', {
          params: { path: { projectID, securityGroupID: s.id } }
        }));
        return res.security_group;
      })
    ).then(results => {
      if (seq !== netSGSeq) return;
      const next: Record<string, { id: string; name: string }[]> = {};
      for (const r of results) {
        if (r.status !== 'fulfilled') continue;
        const sg = r.value;
        for (const pid of sg.port_ids ?? []) {
          if (!portSet.has(pid)) continue;
          (next[pid] ??= []).push({ id: sg.id, name: sg.name });
        }
      }
      netSGByPortID = next;
    });
  });

  const fipForwardingRules = $derived(
    kind === 'floating-ips' ? catalog.data['port-forwarding'].filter(r => r.floating_ip_id === row.id) : []
  );
  const fipMode = $derived(
    kind !== 'floating-ips' ? '' : row.port_id ? '1:1 NAT' : fipForwardingRules.length ? 'Port forwarding' : 'Unassigned'
  );
  const fipBoundVM = $derived(
    kind === 'floating-ips' && row.fixed_ip
      ? catalog.data.vms.find(v => (v.ip_addresses ?? []).includes(row.fixed_ip))
      : undefined
  );
  const vpcVPNS = $derived(kind === 'vpcs' ? catalog.data['vpn-tunnels'].filter(t => t.vpc_id === row.id) : []);
  const vpcBGPs = $derived(kind === 'vpcs' ? catalog.data['bgp-peers'].filter(p => p.vpc_id === row.id) : []);
  const parentVPC = $derived(
    kind === 'networks' && row.vpc_id ? catalog.data.vpcs.find(v => v.id === row.vpc_id) : undefined
  );

  function tabCount(label: string): number | undefined {
    if (kind === 'vpcs') return vpcTabCounts[label];
    if (kind === 'networks' && label === 'Ports') return netPortsData?.length;
    if (kind === 'floating-ips' && label === 'Port forwarding') return fipForwardingRules.length;
    return undefined;
  }

  async function removeForwardingRule(ruleID: string) {
    if (mutationBlocked) return;
    vpcBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/port-forwarding/{ruleID}', {
        params: { path: { projectID: row.project_id, ruleID } }
      }));
      localTick++;
      void catalog.refresh();
      notify('Port forwarding rule deleted');
    } catch (e) { notify(message(e)); }
    finally { vpcBusy = false; }
  }

  async function removeVPNTunnel(tunnelID: string) {
    if (mutationBlocked) return;
    vpcBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/vpn-tunnels/{tunnelID}', {
        params: { path: { projectID: row.project_id, tunnelID } }
      }));
      localTick++;
      void catalog.refresh();
      notify('VPN tunnel deleted');
    } catch (e) { notify(message(e)); }
    finally { vpcBusy = false; }
  }

  async function removeBGPPeer(peerID: string) {
    if (mutationBlocked) return;
    vpcBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/bgp-peers/{peerID}', {
        params: { path: { projectID: row.project_id, peerID } }
      }));
      localTick++;
      void catalog.refresh();
      notify('BGP peer deleted');
    } catch (e) { notify(message(e)); }
    finally { vpcBusy = false; }
  }

  async function removeVPCRoute(routeID: string) {
    if (mutationBlocked) return;
    vpcBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/vpcs/{vpcID}/routes/{routeID}', {
        params: { path: { projectID: row.project_id, vpcID: row.id, routeID } }
      }));
      localTick++;
      notify('Route removed');
    } catch (e) { notify(message(e)); }
    finally { vpcBusy = false; }
  }

  const sgDetail = $derived.by(() => {
    tick;
    if (kind !== 'security-groups' || (tab !== 'Rules' && tab !== 'Ports')) return undefined;
    return unwrap(client.GET('/api/v1/projects/{projectID}/security-groups/{securityGroupID}', {
      params: { path: { projectID: row.project_id, securityGroupID: row.id } }
    })).then(r => r.security_group);
  });

  function addPresetRule(protocol: 'tcp' | 'icmp', port?: string) {
    request('add-rule', [row], port ? { protocol, port_start: port, port_end: port } : { protocol });
  }

  function networkPorts(projectID: string, networkID: string) {
    return unwrap(client.GET('/api/v1/projects/{projectID}/networks/{networkID}/ports', {
      params: { path: { projectID, networkID } }
    })).then(r => r.ports);
  }

  const attachedPorts = $derived.by(() => {
    if (tab !== 'Ports' || !sgDetail) return undefined;
    const projectID = row.project_id;
    const networkIDs = catalog.data.networks.filter(n => n.project_id === projectID).map(n => n.id);
    const cachedPorts = catalog.data.ports;
    return sgDetail.then(async sg => {
      const ids = sg.port_ids ?? [];
      const missing = new Set(ids);
      const found = new Map<string, Row>();
      for (const port of cachedPorts) {
        if (port.project_id === projectID && port.network_id && missing.delete(port.id)) found.set(port.id, port);
      }
      if (missing.size) {
        // The security group returns IDs, not network assignments. Resolve them from the project's port lists.
        const lists = await Promise.allSettled(networkIDs.map(networkID => networkPorts(projectID, networkID)));
        for (const result of lists) {
          if (result.status !== 'fulfilled') continue;
          for (const port of result.value) {
            if (missing.delete(port.id)) found.set(port.id, port);
          }
        }
      }
      return { ids, found, unresolved: missing.size > 0 };
    });
  });

  async function removeRule(ruleID: string) {
    if (mutationBlocked) return;
    sgBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/security-groups/{securityGroupID}/rules/{ruleID}', {
        params: { path: { projectID: row.project_id, securityGroupID: row.id, ruleID } }
      }));
      localTick++;
      notify('Rule removed');
    } catch (e) { notify(message(e)); }
    finally { sgBusy = false; }
  }

  async function detachPort(portID: string) {
    if (mutationBlocked) return;
    sgBusy = true;
    try {
      await unwrap(client.DELETE('/api/v1/projects/{projectID}/ports/{portID}/security-groups/{securityGroupID}', {
        params: { path: { projectID: row.project_id, portID, securityGroupID: row.id } }
      }));
      localTick++;
      notify('Port detached');
    } catch (e) { notify(message(e)); }
    finally { sgBusy = false; }
  }

  async function interfaces(projectID: string, vmID: string, networks: Row[]): Promise<Port[]> {
    if (catalog.errors.networks) throw new Error(catalog.errors.networks);
    const results = await Promise.all(networks.filter(n => n.project_id === projectID).map(async n => {
      const ports = await networkPorts(projectID, n.id);
      return ports.filter(p => p.owner_type === 'vm' && p.owner_id === vmID);
    }));
    return results.flat();
  }
  let vmPortsData = $state<Port[] | undefined>(undefined);
  let vmPortsLoading = $state(false);
  let vmPortsError = $state('');
  let vmPortsSeq = 0;
  let vmSGByPortID = $state<Record<string, { id: string; name: string }[]>>({});
  let vmSGSeq = 0;
  let vmMigrations = $state<Promise<VMMigrationListResponse | { error: string }> | undefined>(undefined);

  $effect(() => {
    tick;
    if (kind !== 'vms' || (tab !== 'Networking' && tab !== 'Security groups')) {
      vmPortsData = undefined;
      vmPortsLoading = false;
      vmPortsError = '';
      return;
    }
    const seq = ++vmPortsSeq;
    vmPortsLoading = true;
    vmPortsError = '';
    interfaces(row.project_id, row.id, catalog.data.networks)
      .then(list => {
        if (seq !== vmPortsSeq) return;
        vmPortsData = list;
        vmPortsLoading = false;
      })
      .catch(err => {
        if (seq !== vmPortsSeq) return;
        vmPortsData = undefined;
        vmPortsError = message(err);
        vmPortsLoading = false;
      });
  });

  $effect(() => {
    tick;
    const portsList = vmPortsData ?? [];
    if (kind !== 'vms' || tab !== 'Networking' || !portsList.length) {
      vmSGByPortID = {};
      return;
    }
    const projectID = row.project_id;
    const sgs = (catalog.data['security-groups'] ?? []).filter(s => s.project_id === projectID);
    const seq = ++vmSGSeq;
    const portSet = new Set(portsList.map(p => p.id));
    Promise.allSettled(
      sgs.map(async s => {
        const res = await unwrap(client.GET('/api/v1/projects/{projectID}/security-groups/{securityGroupID}', {
          params: { path: { projectID, securityGroupID: s.id } }
        }));
        return res.security_group;
      })
    ).then(results => {
      if (seq !== vmSGSeq) return;
      const next: Record<string, { id: string; name: string }[]> = {};
      for (const r of results) {
        if (r.status !== 'fulfilled') continue;
        const sg = r.value;
        for (const pid of sg.port_ids ?? []) {
          if (!portSet.has(pid)) continue;
          (next[pid] ??= []).push({ id: sg.id, name: sg.name });
        }
      }
      vmSGByPortID = next;
    });
  });

  $effect(() => {
    tick;
    if (kind !== 'vms' || tab !== 'Events / Jobs') {
      vmMigrations = undefined;
      return;
    }
    vmMigrations = unwrap(client.GET('/api/v1/projects/{projectID}/vms/{vmID}/migrations', {
      params: { path: { projectID: row.project_id, vmID: row.id } }
    })).catch((err): { error: string } => ({ error: message(err) }));
  });

  const scopeMembers = $derived.by(() => {
    tick;
    if (tab !== 'Members') return undefined;
    if (kind === 'projects') {
      return unwrap(client.GET('/api/v1/projects/{projectID}/members', { params: { path: { projectID: row.id } } })).then(r => r.members);
    }
    if (kind === 'accounts') {
      return unwrap(client.GET('/api/v1/accounts/{accountID}/members', { params: { path: { accountID: row.id } } })).then(r => r.members);
    }
    return undefined;
  });

  const scopeInvites = $derived.by(() => {
    tick;
    if (tab !== 'Invites') return undefined;
    if (kind === 'projects') {
      return unwrap(client.GET('/api/v1/projects/{projectID}/invites', { params: { path: { projectID: row.id } } })).then(r => r.invites);
    }
    if (kind === 'accounts') {
      return unwrap(client.GET('/api/v1/accounts/{accountID}/invites', { params: { path: { accountID: row.id } } })).then(r => r.invites);
    }
    return undefined;
  });

  const projectQuotas = $derived.by(() => {
    tick;
    if (kind !== 'projects' || tab !== 'Quotas') return undefined;
    return unwrap(client.GET('/api/v1/projects/{projectID}/quotas', { params: { path: { projectID: row.id } } })).then(r => r.quotas);
  });

  const accountProjects = $derived(kind === 'accounts' ? catalog.data.projects.filter(p => p.account_id === row.id) : []);

  const copyable = (key: string) => /^(id|fingerprint|name|vip)$|_id$|address|_ip|ipv[46]|sha256|endpoint|cidr/.test(key);
</script>

{#snippet properties(entries: [string, unknown][])}
  <dl>
    {#each entries as [key, value]}
      {const targetKind = $derived(mapping[key])}
      {const foreign = $derived(targetKind && catalog.data[targetKind].find(r => r.id === value))}
      {const href = $derived(linkable(targetKind, value, foreign || undefined))}
      {const text = $derived(value == null || value === '' ? '' : Array.isArray(value) ? value.join(', ') : String(value))}
      {const displayName = $derived(foreign ? nameOf(foreign) : (key === 'k3s_cluster_id' && row.k3s_cluster_name ? String(row.k3s_cluster_name) : ''))}
      {const labelOverride = $derived(
        key === 'control_plane_offering_id' ? 'Control plane instance type'
        : key === 'worker_offering_id' ? 'Worker instance type'
        : key === 'offering_id' ? (kind === 'networks' ? 'Network profile' : 'Instance type')
        : ''
      )}
      {const rawLabel = $derived(labelOverride || title(key.replace(/_bytes$/, '')).replace(/\b(id|ids|ip|mac|cidr|kvm|cni|mtu|api|vlan|os|ca|sha256|vm|vms|vpc|vpcs|bgp|vpn|iso|isos|ssh|dns|nat|ovn|lb|url|uuid|cpu|k3s)\b/gi, s => s.toLowerCase() === 'ids' ? 'IDs' : s.toLowerCase() === 'k3s' ? 'K3s' : s.toUpperCase()).replace(/cpus/i,'CPUs').replace(/ipv([46])/i,'IPv$1'))}
      <div class="property">
        <dt>{displayName ? rawLabel.replace(/ ID$/, '') : rawLabel}</dt>
        <dd>
          {#if key === 'firmware'}
            {value === 'uefi_secure' ? 'UEFI + Secure Boot' : value === 'uefi' ? 'UEFI' : 'BIOS'}
          {:else if key === 'state' || key === 'status'}<Badge value={String(value)}/>
          {:else if value == null || value === ''}<span class="muted">—</span>
          {:else if typeof value === 'boolean'}{value ? 'Yes' : 'No'}
          {:else if key.endsWith('_bytes')}<span class="mono" title={String(value)}>{bytes(Number(value))}</span>
          {:else if key.endsWith('_percent') && typeof value === 'number'}<span class="mono" title={String(value)}>{value.toFixed(1)}%</span>
          {:else if key.endsWith('_at')}<span class="mono" title={String(value)}>{time(String(value))}</span>
          {:else if key.endsWith('_pem')}<pre>{value}</pre>
          {:else if key === 'backends' && Array.isArray(value)}<span class="mono">{value.map((b: { ip: string; port: number }) => `${b.ip}:${b.port}`).join(', ') || '—'}</span>
          {:else if displayName}
            {#if href}<a class="link" {href} title={text}>{displayName}</a>{:else}<span title={text}>{displayName}</span>{/if}
          {:else}
            <div class="copy-value">
              <span class="mono">{text || '—'}</span>
              {#if text && copyable(key)}<Copy value={text}/>{/if}
            </div>
          {/if}
        </dd>
      </div>
    {/each}
  </dl>
{/snippet}

<div class="detail-page">
  {#if !embedded}
  <div class="detail-header">
    <div class="detail-title">
      <button class="btn back-btn" type="button" onclick={back} aria-label={`Back to ${views[kind][0]}`} title={`Back to ${views[kind][0]}`}>
        <ArrowLeft size={15}/><span>Back</span>
      </button>
      <span class="detail-icon"><Icon size={19}/></span>
      <div class="detail-heading">
        <div class="row detail-name-row">
          <h1 class="detail-name" title={nameOf(row)}>{nameOf(row)}</h1>
          {#if statusValue}<Badge value={String(statusValue)}/>{/if}
          {#if kind === 'vms'}
            <span class={['pill text-xs font-medium', isFirecracker ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300' : 'border-primary/30 bg-primary/10 text-primary']}>
              {isFirecracker ? 'Firecracker microVM' : 'KVM / libvirt'}
            </span>
          {:else if kind === 'networks' && parentVPC}
            <a href={resourceHref('vpcs', parentVPC.id, parentVPC)} class="pill text-xs font-medium border-primary/30 bg-primary/10 text-primary hover:underline">
              VPC subnet · {parentVPC.name}
            </a>
          {:else if kind === 'floating-ips' && fipMode}
            <span class={['pill text-xs font-medium', fipMode === 'Unassigned' ? 'border-border bg-(--raised) text-(--muted)' : 'border-primary/30 bg-primary/10 text-primary']}>
              {fipMode === 'Port forwarding' ? `Port forwarding · ${fipForwardingRules.length} ${fipForwardingRules.length === 1 ? 'rule' : 'rules'}` : fipMode === '1:1 NAT' ? `1:1 NAT · ${fipBoundVM ? nameOf(fipBoundVM) : (row.fixed_ip ?? 'attached')}` : 'Unassigned'}
            </span>
          {/if}
        </div>
        <p class="text-xs muted">{views[kind][0]}{#if sectionName && sectionName !== views[kind][0]}{' · '}{sectionName}{/if}</p>
      </div>
    </div>
    <div class="detail-actions">
      <button class="btn refresh" type="button" disabled={catalog.loading} aria-label="Refresh resource" title="Refresh resource" onclick={refreshAll}>
        <RefreshCw size={15} class={catalog.loading ? 'animate-spin' : ''}/>
      </button>
      {#if kind === 'vms'}
        {#if busy && row.state !== 'error'}<span class="text-xs muted">Waiting for pending operation…</span>
        {:else}
          {#if row.state === 'stopped'}<button class="btn primary" type="button" onclick={() => request('start', [row])}><Play size={14}/>Start</button>{/if}
          {#if row.state === 'running'}<button class="btn" type="button" onclick={() => request('stop', [row])}><Square size={14}/>Stop</button>{/if}
          {#if row.state === 'stopped'}
            <button class="btn" type="button" onclick={() => request('create-template', [row])}><Disc3 size={14}/>Create template</button>
          {/if}
          {#if row.iso_id && (row.state === 'running' || row.state === 'stopped' || row.state === 'error')}
            <button class="btn" type="button" onclick={() => request('eject-iso', [row])}><Disc size={14}/>Eject ISO</button>
          {/if}
          {#if row.state === 'stopped' || row.state === 'running'}
            <button
              class="btn"
              type="button"
              disabled={isFirecracker && row.state === 'running'}
              title={isFirecracker && row.state === 'running' ? 'Stop this Firecracker microVM before cloning' : 'Clone this instance into a new VM'}
              onclick={() => {
                vmCloneError = '';
                vmCloneName = `${row.name}-clone`;
                vmCloneOfferingID = row.offering_id ?? '';
                vmCloneNetworkID = '';
                vmCloneIncludeVolumes = false;
                vmCloneQuiesce = false;
                cloneModalOpen = true;
              }}
            ><Plus size={14}/>Clone</button>
            <button
              class="btn"
              type="button"
              disabled={row.state !== 'stopped' || !!row.k3s_cluster_id}
              title={row.k3s_cluster_id ? 'Managed K3s node instance types cannot be resized directly' : row.state !== 'stopped' ? 'Stop the instance before resizing its instance type' : 'Change vCPU and memory instance type'}
              onclick={() => resizeModalOpen = true}
            ><ArrowUpCircle size={14}/>Resize</button>
            <button
              class="btn"
              type="button"
              disabled={isFirecracker && row.state === 'running'}
              title={isFirecracker && row.state === 'running' ? 'Firecracker microVMs support cold migration only — stop the instance first' : undefined}
              onclick={() => migrateModalOpen = true}
            ><ArrowRight size={14}/>Migrate</button>
          {/if}
          {#if row.state === 'running' || row.state === 'stopped' || row.state === 'error'}<button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>{/if}
        {/if}
        {#if !isConsoleTab}
          <button class="btn" type="button" disabled={!!unavailable} aria-describedby={unavailable ? consoleReasonID : undefined} onclick={() => tab = consoleTabLabel}><SquareTerminal size={14}/>{consoleTabLabel}</button>
          {#if unavailable}<p class="console-reason text-xs muted" id={consoleReasonID}>{unavailable}</p>{/if}
        {/if}
      {:else if kind === 'clusters' && !['deleted', 'deleting'].includes(row.state)}
        <button class="btn primary" type="button" disabled={row.state === 'upgrading'} onclick={() => upgradeModalOpen = true}><ArrowUpCircle size={14}/>Upgrade</button>
        <button class="btn" type="button" onclick={() => request('scale', [row])}>Scale or upgrade</button>
        {#if row.kubeconfig_ready}<button class="btn" type="button" onclick={() => request('kubeconfig', [row])}><Download size={14}/>Kubeconfig</button>{/if}
        <button class="btn" type="button" disabled={k8sActionBusy} onclick={() => void downloadCSIManifest()}><Download size={14}/>CSI Manifest</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'hosts' && row.state === 'discovered'}
        <button class="btn primary" type="button" onclick={() => request('enrollment', [row])}><KeyRound size={14}/>Issue enrollment token</button>
      {:else if kind === 'instance-types'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'templates'}
        {#if row.state === 'preparing' && !row.importing}
          <button class="btn primary" type="button" onclick={() => request('import', [row])}>Upload raw image</button>
        {/if}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'agent-ca'}
        {#if row.state === 'staged'}<button class="btn primary" type="button" onclick={() => request('promote', [row])}>Promote CA</button>{/if}
        {#if ['staged', 'retiring'].includes(row.state)}<button class="btn danger-outline" type="button" onclick={() => request('retire', [row])}>Retire CA</button>{/if}
      {:else if kind === 'members'}
        <button class="btn" type="button" onclick={() => request('edit', [row])}><Pencil size={14}/>Change role</button>
        <button class="btn danger-outline" type="button" onclick={() => request('revoke', [row])}>Revoke access</button>
      {:else if kind === 'ports'}
        <button class="btn" type="button" onclick={() => request('allocate', [row])}>Allocate IP</button>
        <button class="btn" type="button" onclick={() => request('attach-sg', [row])}><Shield size={14}/>Attach security group</button>
      {:else if kind === 'security-groups' && row.state !== 'deleting'}
        <button class="btn primary" type="button" onclick={() => request('add-rule', [row])}><Plus size={14}/>Add rule</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'floating-ips' && row.state !== 'deleting'}
        {#if !row.port_id}<button class={['btn', { primary: !fipForwardingRules.length }]} type="button" onclick={() => request('associate', [row])}><Link2 size={14}/>Associate 1:1 to port</button>
        {:else}<button class="btn" type="button" onclick={() => request('disassociate', [row])}><Unlink size={14}/>Disassociate</button>{/if}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Release</button>
      {:else if kind === 'networks'}
        <a href={scopedHref('/vms/new', { ...catalog.scope, projectID: row.project_id, zoneID: row.zone_id, networkID: row.id })} class="btn primary"><Plus size={14}/>Launch instance</a>
        {#if row.state !== 'deleting'}<button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>{/if}
      {:else if (kind === 'vpc-peerings' || kind === 'port-forwarding' || kind === 'vpn-tunnels' || kind === 'bgp-peers') && row.state !== 'deleting'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'load-balancers' && row.state !== 'deleting'}
        <button class="btn" type="button" onclick={() => request('update-backends', [row])}><Pencil size={14}/>Update backends</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'ssh-keys'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'volumes' && row.state !== 'deleting'}
        {#if row.state === 'available'}
          <button class="btn primary" type="button" onclick={() => request('attach', [row])}><Link2 size={14}/>Attach to instance</button>
        {:else if row.state === 'attached'}
          <button class="btn" type="button" onclick={() => request('detach', [row])}><Unlink size={14}/>Detach</button>
        {/if}
        <button class="btn" type="button" onclick={() => request('resize', [row])}>Resize</button>
        {#if createResource}
          <button class="btn" type="button" onclick={() => createResource('volume-snapshots', { volume_id: row.id })}><Plus size={14}/>Create snapshot</button>
        {/if}
        {#if row.state !== 'attached'}
          <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
        {/if}
      {:else if kind === 'volume-snapshots' && row.state !== 'deleting'}
        {#if createResource}
          <button class="btn primary" type="button" onclick={() => createResource('volumes', { source_snapshot_id: row.id, size_bytes: String(row.size_bytes) })}><Plus size={14}/>Create volume</button>
        {/if}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'vm-snapshots' && row.state !== 'deleting'}
        <button class="btn primary" type="button" onclick={() => request('revert', [row])}>Revert instance</button>
        {#if row.state === 'ready'}
          <button class="btn" type="button" onclick={() => request('create-template', [row])}><Disc3 size={14}/>Create template</button>
        {/if}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'instance-groups' || kind === 'affinity-groups'}
        <button class="btn primary" type="button" onclick={() => request('attach', [row])}><Plus size={14}/>Add instance</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'autoscale-groups'}
        <button class="btn primary" type="button" onclick={() => request('scale', [row])}>Scale / configure</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'isos' && row.state !== 'deleting'}
        {#if row.state === 'preparing' && !row.importing}
          <button class="btn primary" type="button" onclick={() => request('import', [row])}><Upload size={14}/>Upload ISO</button>
        {/if}
        {#if !row.attached_vm_id}
          {#if row.state === 'ready' && row.stored}
            <button class="btn primary" type="button" onclick={() => request('attach', [row])}><Link2 size={14}/>Attach to instance</button>
          {/if}
          <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
        {:else}
          <button class="btn" type="button" onclick={() => request('detach', [row])}><Unlink size={14}/>Detach</button>
        {/if}
      {:else if kind === 'invites' && row.state === 'pending'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Revoke</button>
      {:else if kind === 'api-keys' && row.state === 'active'}
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Revoke API key</button>
      {:else if kind === 'alerts'}
        {#if row.state === 'open'}<button class="btn" type="button" onclick={() => request('acknowledge', [row])}>Acknowledge</button>{/if}
        {#if row.state !== 'resolved'}<button class="btn primary" type="button" onclick={() => request('resolve', [row])}>Resolve</button>{/if}
      {:else if kind === 'provider-networks'}
        <button class="btn" type="button" disabled={!row.ipv4_cidr} title={!row.ipv4_cidr ? 'Provider network has no IPv4 CIDR' : undefined} onclick={() => request('edit', [row])}><Pencil size={14}/>Edit pool range</button>
        {#if row.state !== 'enabled'}<button class="btn primary" type="button" onclick={() => request('enable', [row])}>Enable</button>{/if}
        {#if row.state !== 'disabled'}<button class="btn" type="button" onclick={() => request('disable', [row])}>Disable</button>{/if}
      {:else if kind === 'accounts'}
        {#if createResource}<button class="btn primary" type="button" onclick={() => createResource('projects', { account_id: row.id })}><Plus size={14}/>Create project</button>{/if}
      {:else if kind === 'projects'}
        <a class="btn primary" href={scopedHref('/', { ...catalog.scope, projectID: row.id, networkID: '' })}>Select project</a>
        <button class="btn" type="button" onclick={() => request('edit', [row])}><Pencil size={14}/>Rename</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {:else if kind === 'zones'}
        <a class="btn primary" href={scopedHref('/', { ...catalog.scope, zoneID: row.id })}>Select zone</a>
        <button class="btn" type="button" onclick={() => request('edit', [row])}><Pencil size={14}/>Rename</button>
        <button class="btn danger-outline" type="button" onclick={() => request('delete', [row])}><Trash2 size={14}/>Delete</button>
      {/if}
    </div>
  </div>
  {/if}

  <div class={['detail-layout', { 'console-mode': hideInfoCard }]}>
    {#if !hideInfoCard}
      <aside class="panel info-card">
        <div class="info-head">
          <div class="info-id">
            <span class="text-xs muted">{keyLabel}</span>
            <span class="mono text-xs">{primaryKey}</span>
            <Copy value={primaryKey}/>
          </div>
          {#if row.created_at || row.updated_at}
            <div class="info-timestamps text-xs muted">
              {#if row.created_at}<span>Created <span class="mono">{time(row.created_at)}</span></span>{/if}
              {#if row.updated_at}<span>Updated <span class="mono">{time(row.updated_at)}</span></span>{/if}
            </div>
          {/if}
        </div>
        {#if summaryFields.length}
          <div class="info-body">
            {#each summaryFields as f (f.key)}
              {const raw = $derived(row[f.key])}
              {const targetKind = $derived(f.reference)}
              {const refRow = $derived(targetKind && catalog.data[targetKind].find(r => keyOf(r) === raw))}
              {const href = $derived(linkable(targetKind, raw, refRow || undefined))}
              <div class="info-row">
                <span class="info-key text-xs muted">{f.label}</span>
                <div class="info-val">
                  {#if raw == null || raw === '' || (Array.isArray(raw) && !raw.length)}
                    <span class="muted">—</span>
                  {:else if f.key === 'k3s_cluster_id'}
                    {const clusterLabel = $derived(refRow ? nameOf(refRow) : (row.k3s_cluster_name ? String(row.k3s_cluster_name) : shortKey(String(raw))))}
                    {#if href}
                      <a class="link cluster-link" {href}><Boxes size={14}/><span>{clusterLabel}</span><ArrowUpRight size={13}/></a>
                    {:else}
                      <span class="cluster-link"><Boxes size={14}/><span>{clusterLabel}</span></span>
                    {/if}
                  {:else}
                    <div class="copy-value">
                      {#if href && refRow}
                        <a class="link" {href} title={String(raw)}>{nameOf(refRow)}</a>
                      {:else}
                        <span class={{ mono: !!f.format && f.format !== 'boolean' && f.format !== 'enum' }}>{f.format === 'id' ? raw : display(f, row)}</span>
                      {/if}
                      {#if copyable(f.key) && !(href && refRow)}<Copy value={Array.isArray(raw) ? raw.join(', ') : String(raw)}/>{/if}
                    </div>
                  {/if}
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </aside>
    {/if}

    <section class="panel detail-main">
      <Tabs.Root bind:value={tab} class="flex flex-col min-h-0 flex-1">
        <Tabs.List class={['row overflow-x-auto border-b border-border px-5 shrink-0', {'vpc-tabs': kind === 'vpcs' || kind === 'networks' || kind === 'floating-ips'}]} aria-label="Resource details">
          {#each tabs as label}
            {const count = $derived(tabCount(label))}
            <Tabs.Trigger class={['detail-tab', {'json-tab': (kind === 'vpcs' || kind === 'networks' || kind === 'floating-ips') && label === 'Raw JSON'}]} value={label}>
              {#if kind==='vpcs' && label==='Topology'}<Waypoints size={15}/>{:else if kind==='networks' && label==='Ports'}<Cable size={14}/>{:else if kind==='floating-ips' && label==='Port forwarding'}<Share2 size={14}/>{:else if (kind === 'vpcs' || kind === 'networks' || kind === 'floating-ips') && label==='Raw JSON'}<Braces size={14}/>{/if}
              {label}{#if count !== undefined}<span class="tab-badge mono">{count}</span>{/if}
            </Tabs.Trigger>
          {/each}
        </Tabs.List>
        {#each tabs as label}
          <Tabs.Content value={label} class={kind === 'vms' && label === consoleTabLabel ? 'console-wrap' : kind === 'vpcs' && label === 'Topology' ? 'topology-wrap' : 'detail-content overflow-x-auto'}>
            {#if label === 'Details'}
              {#if kind === 'jobs'}<JobProgress job={row}/>{/if}
              {#if kind === 'hosts'}
                {const hostCPUPct = $derived(Math.min(100, Math.max(0, Number(row.cpu_percent ?? 0))))}
                {const hostMemTotal = $derived(Number(row.memory_bytes ?? 0))}
                {const hostMemUsed = $derived(Number(row.memory_used_bytes ?? 0))}
                {const hostMemPct = $derived(hostMemTotal > 0 ? Math.min(100, Math.round((hostMemUsed / hostMemTotal) * 100)) : 0)}
                {const hostLoad = $derived(Number(row.load_1m ?? 0))}
                <div class="panel p-4 mb-6 grid sm:grid-cols-3 gap-4 bg-(--raised)">
                  <div class="grid gap-1.5 text-xs">
                    <div class="row justify-between"><span class="muted">CPU utilization</span><span class="mono font-medium">{hostCPUPct.toFixed(1)}% · {row.cpus} cores</span></div>
                    <div class="h-1.5 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={hostCPUPct + '%'}></div></div>
                  </div>
                  <div class="grid gap-1.5 text-xs">
                    <div class="row justify-between"><span class="muted">Memory used</span><span class="mono font-medium">{hostMemTotal > 0 ? `${bytes(hostMemUsed)} / ${bytes(hostMemTotal)} (${hostMemPct}%)` : '—'}</span></div>
                    <div class="h-1.5 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={hostMemPct + '%'}></div></div>
                  </div>
                  <div class="grid gap-1 text-xs">
                    <span class="muted">Load average (1m)</span>
                    <span class="mono font-semibold text-sm">{Number.isFinite(hostLoad) ? hostLoad.toFixed(2) : '—'}</span>
                  </div>
                </div>
              {/if}
              {#if kind === 'templates'}
                {#if row.state === 'preparing' && !row.importing}
                  <div class="panel p-4 mb-5 row flex-wrap gap-3 border-amber-500/40 bg-amber-500/5">
                    <Info size={16} class="text-amber-600 dark:text-amber-400 shrink-0"/>
                    <div class="flex-1 min-w-0 text-xs">
                      <strong>Awaiting image upload.</strong> No download URL is set for this template, so nothing is running in the background. Upload a sector-aligned raw image to make it ready, or delete this template.
                    </div>
                    <button class="btn primary small" type="button" onclick={() => request('import', [row])}>Upload raw image</button>
                  </div>
                {:else if row.state === 'preparing' && row.importing}
                  <div class="panel p-4 mb-5 row gap-3 border-primary/30 bg-primary/5 text-xs">
                    <Info size={16} class="text-primary shrink-0"/>
                    <div class="min-w-0">
                      <strong>{row.source_vm_id ? 'Exporting template from instance.' : 'Importing image in the background.'}</strong>
                      {row.source_vm_id
                        ? ' The compute host is converting and streaming the instance root disk into Secondary Storage. This template will become ready automatically once complete.'
                        : ' The controller is downloading and verifying the configured HTTPS source image. This template will become ready automatically once complete.'}
                    </div>
                  </div>
                {:else if row.state === 'error' && row.import_error}
                  <div class="error mb-5" role="alert">
                    <strong>Import failed:</strong> {row.import_error}
                  </div>
                {/if}
              {/if}
              {#if kind === 'isos'}
                {#if row.state === 'preparing' && !row.importing}
                  <div class="panel p-4 mb-5 row flex-wrap gap-3 border-amber-500/40 bg-amber-500/5">
                    <Info size={16} class="text-amber-600 dark:text-amber-400 shrink-0"/>
                    <div class="flex-1 min-w-0 text-xs">
                      <strong>Awaiting ISO upload.</strong> Upload a local <code class="mono">.iso</code> file to store it in Secondary Storage, or delete this ISO record.
                    </div>
                    <button class="btn primary small" type="button" onclick={() => request('import', [row])}><Upload size={13}/>Upload ISO</button>
                  </div>
                {:else if row.state === 'preparing' && row.importing}
                  <div class="panel p-4 mb-5 row gap-3 border-primary/30 bg-primary/5 text-xs">
                    <Info size={16} class="text-primary shrink-0"/>
                    <div class="min-w-0">
                      <strong>Importing ISO into Secondary Storage.</strong> The controller is downloading and verifying the ISO image. It will become ready for bootable installs automatically once complete.
                    </div>
                  </div>
                {:else if row.state === 'error' && row.import_error}
                  <div class="error mb-5" role="alert">
                    <strong>ISO import failed:</strong> {row.import_error}
                  </div>
                {/if}
              {/if}
              {#if kind === 'invites'}
                <p class="muted mb-4">The email is for tracking only. No email is sent or verified. Share the token only through a trusted channel: any authenticated holder can redeem it.</p>
              {/if}
              {#if kind === 'ssh-keys'}
                {const pubKey = $derived(String(row.public_key ?? '').trim())}
                {const algo = $derived(pubKey.split(/\s+/)[0] || 'ssh-key')}
                {const safeName = $derived(String(row.name ?? 'key').replace(/[^a-z0-9._-]/gi, '-'))}
                <div class="panel p-4 mb-6 grid gap-3 bg-(--raised)">
                  <div class="row flex-wrap gap-2">
                    <span class="row gap-2 font-medium text-sm"><KeyRound size={15} class="muted"/>SSH Public Key</span>
                    <span class="pill mono text-xs">{algo}</span>
                    <span class="spacer"></span>
                    <button type="button" class="btn small" onclick={() => {
                      const link = document.createElement('a');
                      link.href = URL.createObjectURL(new Blob([pubKey + '\n'], { type: 'text/plain' }));
                      link.download = `${safeName}.pub`;
                      link.click();
                      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
                    }}><Download size={13}/>Download .pub</button>
                  </div>
                  <div class="grid gap-1">
                    <span class="text-xs muted">Fingerprint (SHA-256)</span>
                    <div class="row gap-2"><code class="mono text-xs flex-1 break-all">{row.fingerprint}</code><Copy value={row.fingerprint}/></div>
                  </div>
                  <div class="grid gap-1">
                    <span class="text-xs muted">OpenSSH public key</span>
                    <div class="panel p-2.5 bg-(--bg) row items-start gap-2">
                      <pre class="mono text-xs flex-1 whitespace-pre-wrap break-all m-0">{pubKey}</pre>
                      <Copy value={pubKey}/>
                    </div>
                  </div>
                  <div class="grid gap-1">
                    <span class="text-xs muted">Quick connect</span>
                    <div class="row gap-2"><code class="mono text-xs flex-1 break-all">ssh -i ~/.ssh/{safeName}.pem &lt;user&gt;@&lt;instance-ip&gt;</code><Copy value={`ssh -i ~/.ssh/${safeName}.pem <user>@<instance-ip>`}/></div>
                  </div>
                </div>
              {/if}
              {#if kind === 'vms'}
                {const vmTemplate = $derived(row.template_id ? catalog.data.templates.find(t => t.id === row.template_id) : undefined)}
                {const vmBootISO = $derived(row.iso_id ? catalog.data.isos.find(i => i.id === row.iso_id) : undefined)}
                {const vmOffering = $derived(catalog.data['instance-types'].find(o => o.id === row.offering_id))}
                {const vmHost = $derived(row.host_id ? catalog.data.hosts.find(h => h.id === row.host_id) : undefined)}
                {const vmCPUPct = $derived(row.cpu_percent != null ? Math.min(100, Math.max(0, Number(row.cpu_percent))) : null)}
                {const vmMemTotal = $derived(Number(row.memory_bytes ?? 0))}
                {const vmMemUsed = $derived(row.memory_used_bytes != null ? Number(row.memory_used_bytes) : null)}
                {const vmMemPct = $derived(vmMemUsed != null && vmMemTotal > 0 ? Math.min(100, Math.round((vmMemUsed / vmMemTotal) * 100)) : null)}
                {const vmIGs = $derived((catalog.data['instance-groups'] ?? []).filter(g => (g.vm_ids ?? []).includes(row.id)))}
                {const vmAGs = $derived((catalog.data['affinity-groups'] ?? []).filter(g => (g.vm_ids ?? []).includes(row.id)))}
                {const vmISOs = $derived((catalog.data.isos ?? []).filter(i => i.attached_vm_id === row.id))}
                <div class="grid gap-4 mb-6">
                  <!-- Telemetry & Capacity Strip -->
                  <div class="panel p-4 bg-(--raised) grid sm:grid-cols-3 gap-4">
                    <div class="grid gap-1.5 text-xs">
                      <div class="row justify-between">
                        <span class="muted">Compute (vCPUs)</span>
                        <span class="mono font-medium">{vmCPUPct != null ? `${vmCPUPct.toFixed(1)}% · ` : ''}{row.cpus} vCPU{row.cpus === 1 ? '' : 's'}</span>
                      </div>
                      {#if vmCPUPct != null}
                        <div class="h-1.5 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={vmCPUPct + '%'}></div></div>
                      {:else}
                        <div class="muted">Live CPU telemetry pending</div>
                      {/if}
                    </div>
                    <div class="grid gap-1.5 text-xs">
                      <div class="row justify-between">
                        <span class="muted">Memory</span>
                        <span class="mono font-medium">{vmMemUsed != null && vmMemTotal > 0 ? `${bytes(vmMemUsed)} / ${bytes(vmMemTotal)} (${vmMemPct}%)` : bytes(vmMemTotal)}</span>
                      </div>
                      {#if vmMemPct != null}
                        <div class="h-1.5 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={vmMemPct + '%'}></div></div>
                      {:else}
                        <div class="muted">Allocated capacity</div>
                      {/if}
                    </div>
                    <div class="grid gap-1 text-xs">
                      <div class="row justify-between">
                        <span class="muted">{isFirecracker ? 'Rootfs (ext4)' : 'Root disk'}</span>
                        <span class="mono font-medium">{bytes(Number(row.root_disk_bytes ?? 0))}</span>
                      </div>
                      <div class="muted truncate">{vmOffering ? `${vmOffering.name} instance type` : 'Custom allocation'}</div>
                    </div>
                  </div>

                  <!-- Runtime-Specific Profile Card -->
                  {#if isFirecracker}
                    <div class="panel p-4 grid gap-3">
                      <div class="row flex-wrap justify-between gap-2">
                        <h3 class="text-sm font-semibold">Firecracker microVM Profile</h3>
                        <span class="pill text-xs">Jailer isolation · Serial ttyS0</span>
                      </div>
                      <div class="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                        <div class="grid gap-0.5"><span class="muted">Hypervisor</span><span class="font-medium">Firecracker microVM</span></div>
                        <div class="grid gap-0.5"><span class="muted">Rootfs format</span><span class="mono font-medium">firecracker_ext4</span></div>
                        <div class="grid gap-0.5"><span class="muted">Boot source</span><span class="font-medium">{#if vmTemplate}{vmTemplate.name} ({vmTemplate.os_type}){:else if row.template_id}{row.template_id}{:else if vmBootISO}<a class="link" href={resourceHref('isos', vmBootISO.id, vmBootISO)}>ISO: {vmBootISO.name}</a>{:else if row.iso_id}ISO: {shortKey(row.iso_id)}{:else}Installed from ISO{/if}</span></div>
                        <div class="grid gap-0.5"><span class="muted">Host</span><span>{#if vmHost}<a class="link font-medium" href={resourceHref('hosts', vmHost.id, vmHost)}>{vmHost.name}</a>{:else}<span class="muted">{row.host_id || 'Unassigned'}</span>{/if}</span></div>
                        <div class="grid gap-0.5"><span class="muted">Metadata service</span><span class="font-medium">MMDS / cloud-init</span></div>
                        <div class="grid gap-0.5"><span class="muted">Console</span><span class="font-medium">Serial (ttyS0)</span></div>
                        <div class="grid gap-0.5"><span class="muted">Migration</span><span class="font-medium">Cold only (stop first)</span></div>
                        <div class="grid gap-0.5"><span class="muted">Snapshots / Volumes</span><span class="font-medium">Cold snapshots · raw volumes</span></div>
                      </div>
                      {#if row.k3s_cluster_id}
                        <div class="pt-2 border-t border-border text-xs row gap-2">
                          <Boxes size={14} class="muted"/>
                          <span class="muted">Kubernetes node in cluster</span>
                          <a class="link font-medium" href={resourceHref('clusters', row.k3s_cluster_id)}>{row.k3s_cluster_name || shortKey(row.k3s_cluster_id)}</a>
                        </div>
                      {/if}
                    </div>
                  {:else}
                    <div class="panel p-4 grid gap-3">
                      <div class="row flex-wrap justify-between gap-2">
                        <h3 class="text-sm font-semibold">KVM / libvirt VM Profile</h3>
                        <span class="pill text-xs">Full virtualization · VNC display</span>
                      </div>
                      <div class="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                        <div class="grid gap-0.5"><span class="muted">Hypervisor</span><span class="font-medium">libvirt / QEMU-KVM</span></div>
                        <div class="grid gap-0.5"><span class="muted">Image format</span><span class="mono font-medium">{vmTemplate?.format || 'raw'}</span></div>
                        <div class="grid gap-0.5"><span class="muted">Boot source</span><span class="font-medium">{#if vmTemplate}{vmTemplate.name} ({vmTemplate.os_type}){:else if row.template_id}{row.template_id}{:else if vmBootISO}<a class="link" href={resourceHref('isos', vmBootISO.id, vmBootISO)}>ISO: {vmBootISO.name}</a>{:else if row.iso_id}ISO: {shortKey(row.iso_id)}{:else}Installed from ISO{/if}</span></div>
                        <div class="grid gap-0.5"><span class="muted">Host</span><span>{#if vmHost}<a class="link font-medium" href={resourceHref('hosts', vmHost.id, vmHost)}>{vmHost.name}</a>{:else}<span class="muted">{row.host_id || 'Unassigned'}</span>{/if}</span></div>
                        <div class="grid gap-0.5"><span class="muted">Console</span><span class="font-medium">VNC graphical</span></div>
                        <div class="grid gap-0.5"><span class="muted">Migration</span><span class="font-medium">Live &amp; cold</span></div>
                        <div class="grid gap-0.5"><span class="muted">Storage</span><span class="font-medium">raw / qcow2 · hot-plug</span></div>
                        <div class="grid gap-0.5"><span class="muted">Snapshots</span><span class="font-medium">Online, quiesce &amp; memory</span></div>
                      </div>
                      {#if row.iso_id}
                        <div class="pt-2 border-t border-border text-xs row flex-wrap gap-2">
                          <Disc size={14} class="muted"/>
                          <span class="muted">Boot ISO (CD-ROM):</span>
                          {#if vmBootISO}
                            <a class="link font-medium" href={resourceHref('isos', vmBootISO.id, vmBootISO)}>{vmBootISO.name}</a>
                          {:else}
                            <span class="mono">{row.iso_id}</span>
                          {/if}
                          {#if row.state === 'running' || row.state === 'stopped' || row.state === 'error'}
                            <button type="button" class="btn small" onclick={() => request('eject-iso', [row])}>Eject ISO</button>
                          {/if}
                        </div>
                      {/if}
                      {#if vmISOs.length}
                        <div class="pt-2 border-t border-border text-xs row flex-wrap gap-2">
                          <span class="muted">Attached ISO{vmISOs.length === 1 ? '' : 's'}:</span>
                          {#each vmISOs as iso (iso.id)}
                            <span class="pill row gap-1.5">
                              <a class="link font-medium" href={resourceHref('isos', iso.id, iso)}>{iso.name}</a>
                              {#if row.state === 'running' || row.state === 'stopped' || row.state === 'error'}
                                <button type="button" class="muted hover:text-ink" aria-label={`Detach ${iso.name}`} onclick={() => request('detach', [iso])}>×</button>
                              {/if}
                            </span>
                          {/each}
                        </div>
                      {/if}
                      {#if row.k3s_cluster_id}
                        <div class="pt-2 border-t border-border text-xs row gap-2">
                          <Boxes size={14} class="muted"/>
                          <span class="muted">Kubernetes node in cluster</span>
                          <a class="link font-medium" href={resourceHref('clusters', row.k3s_cluster_id)}>{row.k3s_cluster_name || shortKey(row.k3s_cluster_id)}</a>
                        </div>
                      {/if}
                    </div>
                  {/if}

                  <!-- Groups & Placement -->
                  {#if vmIGs.length || vmAGs.length}
                    <div class="panel p-4 grid sm:grid-cols-2 gap-3 text-xs">
                      <div class="grid gap-1.5">
                        <span class="muted font-medium">Instance groups</span>
                        {#if vmIGs.length}
                          <div class="row flex-wrap gap-1.5">
                            {#each vmIGs as g (g.id)}<a class="pill link" href={resourceHref('instance-groups', g.id, g)}>{g.name}</a>{/each}
                          </div>
                        {:else}<span class="muted">None</span>{/if}
                      </div>
                      <div class="grid gap-1.5">
                        <span class="muted font-medium">Affinity groups</span>
                        {#if vmAGs.length}
                          <div class="row flex-wrap gap-1.5">
                            {#each vmAGs as g (g.id)}<a class="pill link" href={resourceHref('affinity-groups', g.id, g)}>{g.name} ({title(g.type)})</a>{/each}
                          </div>
                        {:else}<span class="muted">None</span>{/if}
                      </div>
                    </div>
                  {/if}
                </div>
  <VmMigrateModal
    open={migrateModalOpen}
    projectID={row.project_id}
    vmID={row.id}
    vmName={row.name}
    vmRuntime={row.runtime}
    vmState={row.state}
    currentHostID={row.host_id ?? ''}
    {catalog}
    {client}
    onClose={() => migrateModalOpen = false}
    onMigrated={() => { notify(`Migration started for ${row.name}.`); refreshAll(); }}
  />
{/if}
{#if kind === 'clusters'}
                {#if row.state === 'upgrading'}
                  {#await clusterUpgradePlan then up}
                    {#if up && !('error' in up)}
                      <div class="panel p-4 mb-6 grid gap-2 bg-(--raised)">
                        <div class="row flex-wrap gap-2">
                          <span class="font-semibold text-sm">Rolling Upgrade Progress</span>
                          <span class="pill text-xs">{title(up.progress.phase.replace('_', ' '))}</span>
                          <span class="spacer"></span>
                          <span class="mono text-xs muted">Target {up.progress.target_version}</span>
                        </div>
                        <div class="grid sm:grid-cols-2 gap-3 text-xs">
                          <div>Control plane: <span class="mono font-medium">{up.progress.control_plane_ready}/{up.progress.control_plane_target}</span> ready</div>
                          <div>Workers: <span class="mono font-medium">{up.progress.workers_ready}/{up.progress.workers_target}</span> ready</div>
                        </div>
                      </div>
                    {/if}
                  {/await}
                {/if}
                {#await clusterHealth}
                  <div class="panel p-4 mb-6 text-xs muted">Loading cluster health &amp; autoscaler status…</div>
                {:then h}
                  {#if h && 'error' in h}
                    <div class="panel p-3 mb-6 row text-xs">
                      <span class="error">Unable to load cluster health: {h.error}</span>
                      <span class="spacer"></span>
                      <button class="btn small" type="button" onclick={() => { healthForceSeq++; localTick++; }}><RefreshCw size={12}/>Retry</button>
                    </div>
                  {:else if h}
                    <div class="mb-6 grid gap-3">
                      <div class="row flex-wrap gap-2">
                        <h3 class="text-sm font-semibold">Cluster Health &amp; Autoscaler</h3>
                        <span class="spacer"></span>
                        <span class="text-xs muted">Observed {time(h.live.observed_at)}</span>
                        <button class="btn small" type="button" onclick={() => { healthForceSeq++; localTick++; }}><RefreshCw size={12}/>Refresh</button>
                      </div>
                      {#if h.last_error}
                        <div class="panel p-3 text-xs border-danger/40 bg-danger/10 text-danger">Last error: {h.last_error}</div>
                      {/if}
                      {#if !h.live.api_reachable}
                        <div class="panel p-3 text-xs muted">{h.live.api_error || 'Kubernetes API is currently unreachable.'}</div>
                      {/if}
                      <div class="grid sm:grid-cols-2 gap-4">
                        <div class="panel p-4 grid gap-3 bg-(--raised)">
                          <div class="row flex-wrap gap-2">
                            <span class="font-medium text-sm">Kubernetes Health</span>
                            <span class="spacer"></span>
                            <Badge value={h.live.api_reachable ? 'ready' : 'warning'}/>
                            <span class="pill text-xs">{h.live.metrics_available ? 'Metrics active' : 'Metrics unavailable'}</span>
                          </div>
                          <div class="grid grid-cols-2 gap-3 text-xs">
                            <div>
                              <div class="muted">Nodes ready</div>
                              <div class="font-medium mono mt-0.5">{h.live.api_reachable ? `${h.live.nodes_ready}/${h.live.nodes_total}` : '—'}{#if h.live.nodes_cordoned > 0} <span class="muted">({h.live.nodes_cordoned} cordoned)</span>{/if}</div>
                            </div>
                            <div>
                              <div class="muted">Warning events</div>
                              <div class="mt-0.5">
                                {#if h.live.warning_events_available}
                                  <button type="button" class="link font-medium mono" onclick={() => { eventType = 'Warning'; tab = 'Events'; }}>{h.live.warning_events}</button>
                                {:else}
                                  <span class="muted">—</span>
                                {/if}
                              </div>
                            </div>
                            <div>
                              <div class="muted">Pods (Run / Pend / Fail)</div>
                              <div class="font-medium mono mt-0.5">
                                {#if h.live.api_reachable}
                                  {h.live.pods_running} / {h.live.pods_pending} / {h.live.pods_failed}
                                {:else}—{/if}
                              </div>
                            </div>
                            <div>
                              <div class="muted">Unschedulable pending</div>
                              <div class={['font-medium mono mt-0.5', { 'text-warning': h.live.unschedulable_pending_pods > 0 }]}>
                                {h.live.api_reachable ? h.live.unschedulable_pending_pods : '—'}
                              </div>
                            </div>
                          </div>
                          {#if h.live.api_reachable && h.live.metrics_available}
                            {const cpuPct = $derived(pct(h.live.cpu_usage_millicores, h.live.cpu_capacity_millicores))}
                            {const memPct = $derived(pct(h.live.memory_usage_bytes, h.live.memory_capacity_bytes))}
                            <div class="grid gap-2 text-xs pt-1 border-t border-border">
                              <div>
                                <div class="row mb-1"><span class="muted">CPU</span><span class="spacer"></span><span class="mono">{formatMillicores(h.live.cpu_usage_millicores)} / {formatMillicores(h.live.cpu_capacity_millicores)} ({cpuPct}%)</span></div>
                                <div class="h-1.5 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={cpuPct + '%'}></div></div>
                              </div>
                              <div>
                                <div class="row mb-1"><span class="muted">Memory</span><span class="spacer"></span><span class="mono">{h.live.memory_usage_bytes != null ? bytes(h.live.memory_usage_bytes) : '—'} / {h.live.memory_capacity_bytes ? bytes(h.live.memory_capacity_bytes) : '—'} ({memPct}%)</span></div>
                                <div class="h-1.5 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={memPct + '%'}></div></div>
                              </div>
                            </div>
                          {/if}
                        </div>

                        <div class="panel p-4 grid gap-3 bg-(--raised)">
                          <div class="row flex-wrap gap-2">
                            <span class="font-medium text-sm">Worker Autoscaler</span>
                            <span class="spacer"></span>
                            <Badge value={h.autoscaler.status === 'pressure' || h.autoscaler.status === 'scaling' ? 'warning' : h.autoscaler.status === 'disabled' ? 'disabled' : 'ready'}/>
                            <span class="pill text-xs">{autoscalerStatusLabel(h.autoscaler.status)}</span>
                          </div>
                          <div class="grid grid-cols-2 gap-3 text-xs">
                            <div>
                              <div class="muted">Workers (Obs / Des)</div>
                              <div class="font-medium mono mt-0.5">{h.autoscaler.observed_workers} / {h.autoscaler.desired_workers}{#if h.autoscaler.provisioning_workers > 0} <span class="muted">(+{h.autoscaler.provisioning_workers} prov.)</span>{/if}</div>
                            </div>
                            <div>
                              <div class="muted">Bounds (Min–Max)</div>
                              <div class="font-medium mono mt-0.5">{h.autoscaler.min_workers}–{h.autoscaler.max_workers}</div>
                            </div>
                            <div>
                              <div class="muted">CPU thresholds (Up / Down)</div>
                              <div class="font-medium mono mt-0.5">{h.autoscaler.scale_up_cpu_percent}% / {h.autoscaler.scale_down_cpu_percent}%</div>
                            </div>
                            <div>
                              <div class="muted">Cooldown</div>
                              <div class="font-medium mono mt-0.5">
                                {#if h.autoscaler.cooldown_remaining_seconds > 0}
                                  {h.autoscaler.cooldown_remaining_seconds}s left ({h.autoscaler.cooldown_seconds}s)
                                {:else}
                                  Ready ({h.autoscaler.cooldown_seconds}s)
                                {/if}
                              </div>
                            </div>
                          </div>
                          <div class="text-xs pt-1 border-t border-border grid gap-1">
                            <div class="row"><span class="muted">Last scaled</span><span class="spacer"></span><span class="mono">{h.autoscaler.last_scaled_at ? time(h.autoscaler.last_scaled_at) : 'Never'}</span></div>
                            {#if h.autoscaler.last_scale_reason}
                              <div class="muted truncate" title={h.autoscaler.last_scale_reason}>Reason: {h.autoscaler.last_scale_reason}</div>
                            {/if}
                          </div>
                        </div>
                      </div>
                    </div>
                  {/if}
                {/await}
              {/if}
              {@render properties(detailFields)}
            {:else if kind === 'vms' && label === consoleTabLabel && tab === consoleTabLabel}
              <VmConsole vmID={row.id} projectID={row.project_id} name={row.name} {unavailable} {consoleClient}/>
            {:else if label === 'Security groups'}
              <VmSecurityGroups
                vm={row}
                ports={vmPortsData}
                portsLoading={vmPortsLoading}
                portsError={vmPortsError}
                {catalog}
                {client}
                refreshTick={tick}
                {mutationBlocked}
                {resourceHref}
                {notify}
                onChanged={() => { localTick++; void catalog.refresh(); }}
              />
            {:else if label === 'Raw JSON'}
              <pre>{JSON.stringify(kind === 'vpcs' && vpcDetailData?.vpc.id === row.id ? vpcDetailData : row, null, 2)}</pre>
            {:else if label === 'Storage'}
              <div class="row mb-2">
                <h3 class="text-sm font-semibold">{isFirecracker ? 'Rootfs (firecracker_ext4)' : 'Root Disk'}</h3>
              </div>
              {@render properties(disk.map(key => [key, row[key]]))}
              {#if isFirecracker}
                <p class="text-xs muted mt-3 panel p-3 bg-(--raised)">Firecracker microVMs require <code class="mono">raw</code> format for attached data volumes.</p>
              {/if}
              {const attachedVolumes = $derived((catalog.data.volumes ?? []).filter(v => v.attached_vm_id === row.id))}
              {const attachedISOs = $derived((catalog.data.isos ?? []).filter(i => i.attached_vm_id === row.id))}
              <div class="row mt-6 mb-3">
                <h3 class="text-sm font-semibold">Attached Data Volumes</h3>
                <span class="spacer"></span>
                {#if createResource}
                  <button class="btn small primary" type="button" onclick={() => createResource('volumes', { zone_id: catalog.scope.zoneID })}><Plus size={13}/>Create volume</button>
                {/if}
              </div>
              {#if attachedVolumes.length}
                <table class="sub-table">
                  <thead><tr><th>Volume</th><th>Device</th><th>Format</th><th>Size</th><th>State</th><th></th></tr></thead>
                  <tbody>
                    {#each attachedVolumes as vol (vol.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('volumes', vol.id, vol)}>{vol.name}</a></td>
                        <td class="mono">{vol.device_name || '—'}</td>
                        <td class="mono text-xs">{vol.format || 'raw'}</td>
                        <td class="mono">{bytes(vol.size_bytes)}</td>
                        <td><Badge value={vol.state}/></td>
                        <td class="text-right"><button class="btn small" type="button" onclick={() => request('detach', [vol])}>Detach</button></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No data volumes attached to this instance.</p>{/if}
              {#if !isFirecracker}
                <div class="row mt-6 mb-3">
                  <h3 class="text-sm font-semibold">Attached ISOs</h3>
                  <span class="spacer"></span>
                  <a class="link text-xs" href={scopedHref('/isos', catalog.scope)}>Manage ISOs</a>
                </div>
                {#if attachedISOs.length}
                  <table class="sub-table">
                    <thead><tr><th>ISO</th><th>OS</th><th>Bootable</th><th>State</th><th></th></tr></thead>
                    <tbody>
                      {#each attachedISOs as iso (iso.id)}
                        <tr>
                          <td><a class="link font-medium" href={resourceHref('isos', iso.id, iso)}>{iso.name}</a></td>
                          <td>{iso.os_type || '—'}</td>
                          <td>{iso.bootable ? 'Yes' : 'No'}</td>
                          <td><Badge value={iso.state}/></td>
                          <td class="text-right"><button class="btn small" type="button" onclick={() => request('detach', [iso])}>Detach</button></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No ISOs attached to this instance.</p>{/if}
              {/if}
            {:else if label === 'Snapshots'}
              {const vmSnaps = $derived((catalog.data['vm-snapshots'] ?? []).filter(s => s.vm_id === row.id))}
              {#if isFirecracker}
                <p class="text-xs muted mb-3 panel p-3 bg-(--raised)">Firecracker microVMs support cold snapshots only — stop the instance before creating or reverting a snapshot. Filesystem quiesce and memory capture are KVM-only.</p>
              {/if}
              <div class="row mb-4">
                <span class="text-xs muted">Point-in-time snapshots for this instance</span>
                <span class="spacer"></span>
                {#if createResource}
                  <button
                    class="btn small primary"
                    type="button"
                    disabled={isFirecracker && row.state === 'running'}
                    title={isFirecracker && row.state === 'running' ? 'Stop this Firecracker microVM before creating a snapshot' : undefined}
                    onclick={() => createResource('vm-snapshots', { vm_id: row.id })}
                  ><Plus size={13}/>Create snapshot</button>
                {/if}
              </div>
              {#if vmSnaps.length}
                <table class="sub-table">
                  <thead><tr><th>Name</th><th>Size</th>{#if !isFirecracker}<th>Memory</th>{/if}<th>State</th><th>Created</th><th></th></tr></thead>
                  <tbody>
                    {#each vmSnaps as snap (snap.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('vm-snapshots', snap.id, snap)}>{snap.name}</a></td>
                        <td class="mono">{bytes(snap.size_bytes)}</td>
                        {#if !isFirecracker}<td>{snap.include_memory ? 'Yes' : 'No'}</td>{/if}
                        <td><Badge value={snap.state}/></td>
                        <td class="mono text-xs muted">{time(snap.created_at)}</td>
                        <td class="text-right row justify-end">
                          {#if snap.state === 'ready'}
                            <button class="btn small" type="button" onclick={() => { snapTplID = ''; cloneSnapID = snap.id; cloneName = `${row.name}-clone`; }}>Clone VM</button>
                            <button class="btn small" type="button" onclick={() => { cloneSnapID = ''; snapTplID = snap.id; snapTplName = `${snap.name}-template`; }}>Create template</button>
                          {/if}
                          <button
                            class="btn small"
                            type="button"
                            disabled={isFirecracker && row.state === 'running'}
                            title={isFirecracker && row.state === 'running' ? 'Stop this Firecracker microVM before reverting a snapshot' : undefined}
                            onclick={() => request('revert', [snap])}
                          >Revert</button>
                          <button class="icon" type="button" aria-label={`Delete ${snap.name}`} onclick={() => request('delete', [snap])}><Trash2 size={14}/></button>
                        </td>
                      </tr>
                      {#if cloneSnapID === snap.id}
                        <tr>
                          <td colspan={isFirecracker ? 5 : 6}>
                            <form
                              class="row flex-wrap gap-2 py-1"
                              onsubmit={async (e) => {
                                e.preventDefault();
                                if (!cloneName.trim() || cloneBusy) return;
                                cloneBusy = true;
                                try {
                                  await unwrap(client.POST('/api/v1/projects/{projectID}/vm-snapshots/{snapshotID}/clone', {
                                    params: { path: { projectID: row.project_id, snapshotID: snap.id } },
                                    body: { name: cloneName.trim() }
                                  }));
                                  notify(`Cloning VM ${cloneName.trim()} from snapshot ${snap.name}.`);
                                  cloneSnapID = '';
                                  cloneName = '';
                                  refreshAll();
                                } catch (err) {
                                  notify(message(err));
                                } finally {
                                  cloneBusy = false;
                                }
                              }}
                            >
                              <input class="input small" type="text" required placeholder="Cloned VM name" bind:value={cloneName} disabled={cloneBusy}/>
                              <button class="btn small primary" type="submit" disabled={cloneBusy || !cloneName.trim()}>{cloneBusy ? 'Cloning…' : 'Create Cloned VM'}</button>
                              <button class="btn small" type="button" disabled={cloneBusy} onclick={() => { cloneSnapID = ''; }}>Cancel</button>
                            </form>
                          </td>
                        </tr>
                      {/if}
                      {#if snapTplID === snap.id}
                        <tr>
                          <td colspan={isFirecracker ? 5 : 6}>
                            <form
                              class="row flex-wrap gap-2 py-1"
                              onsubmit={async (e) => {
                                e.preventDefault();
                                if (!snapTplName.trim() || snapTplBusy) return;
                                snapTplBusy = true;
                                try {
                                  await unwrap(client.POST('/api/v1/projects/{projectID}/vm-snapshots/{snapshotID}/create-template', {
                                    params: { path: { projectID: row.project_id, snapshotID: snap.id } },
                                    body: {
                                      name: snapTplName.trim(),
                                      minimum_cpus: Math.max(1, Number(row.cpus ?? 1)),
                                      minimum_memory_bytes: Math.max(1, Number(row.memory_bytes ?? 536870912))
                                    }
                                  }));
                                  notify(`Queued template ${snapTplName.trim()} from snapshot ${snap.name}.`);
                                  snapTplID = '';
                                  snapTplName = '';
                                  refreshAll();
                                } catch (err) {
                                  notify(message(err));
                                } finally {
                                  snapTplBusy = false;
                                }
                              }}
                            >
                              <input class="input small" type="text" required placeholder="Template name" bind:value={snapTplName} disabled={snapTplBusy}/>
                              <button class="btn small primary" type="submit" disabled={snapTplBusy || !snapTplName.trim()}>{snapTplBusy ? 'Exporting…' : 'Export Template'}</button>
                              <button class="btn small" type="button" disabled={snapTplBusy} onclick={() => { snapTplID = ''; }}>Cancel</button>
                            </form>
                          </td>
                        </tr>
                      {/if}
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No snapshots for this instance yet.</p>{/if}

              <div class="mt-6 pt-5 border-t border-[var(--line)] grid gap-3">
                <h3 class="text-sm font-semibold">Scheduled Snapshot Retention Policies</h3>
                <form
                  class="panel p-4 grid sm:grid-cols-[1.4fr_1fr_1fr_1fr_auto] gap-3 items-end"
                  onsubmit={async (e) => {
                    e.preventDefault();
                    if (!policyName.trim() || policyBusy) return;
                    policyBusy = true;
                    try {
                      await unwrap(client.POST('/api/v1/projects/{projectID}/snapshot-policies', {
                        params: { path: { projectID: row.project_id } },
                        body: {
                          name: policyName.trim(),
                          target_type: 'vm',
                          target_id: row.id,
                          interval_minutes: Number(policyInterval),
                          retention_count: Number(policyKeepCount),
                          retention_days: Number(policyKeepDays)
                        }
                      }));
                      notify(`Created snapshot policy ${policyName.trim()}.`);
                      policyName = '';
                      localTick++;
                    } catch (err) {
                      notify(message(err));
                    } finally {
                      policyBusy = false;
                    }
                  }}
                >
                  <label class="grid gap-1 text-xs">
                    <span class="font-medium">Policy name</span>
                    <input class="input" type="text" required placeholder="e.g. daily-vm" bind:value={policyName} disabled={policyBusy}/>
                  </label>
                  <label class="grid gap-1 text-xs">
                    <span class="font-medium">Interval (min)</span>
                    <input class="input mono" type="number" min="15" max="43200" bind:value={policyInterval} disabled={policyBusy}/>
                  </label>
                  <label class="grid gap-1 text-xs">
                    <span class="font-medium">Keep count</span>
                    <input class="input mono" type="number" min="1" max="100" bind:value={policyKeepCount} disabled={policyBusy}/>
                  </label>
                  <label class="grid gap-1 text-xs">
                    <span class="font-medium">Keep days (0=off)</span>
                    <input class="input mono" type="number" min="0" max="3650" bind:value={policyKeepDays} disabled={policyBusy}/>
                  </label>
                  <button class="btn primary" type="submit" disabled={policyBusy || !policyName.trim()}>
                    <Plus size={14}/>{policyBusy ? 'Saving…' : 'Add Policy'}
                  </button>
                </form>

                {#await snapshotPolicies}
                  <p class="text-xs muted">Loading snapshot policies…</p>
                {:then polRes}
                  {#if polRes && 'error' in polRes}
                    <p class="text-xs error">{polRes.error}</p>
                  {:else if polRes}
                    {const vmPolicies = polRes.policies.filter(p => p.target_type === 'vm' && p.target_id === row.id)}
                    {#if vmPolicies.length}
                      <table class="sub-table">
                        <thead><tr><th>Name</th><th>Schedule</th><th>Retention</th><th>Next Run</th><th>State</th><th>Actions</th></tr></thead>
                        <tbody>
                          {#each vmPolicies as pol (pol.id)}
                            <tr>
                              <td>
                                <div class="font-medium text-xs">{pol.name}</div>
                                {#if pol.last_error}<div class="text-xs error">{pol.last_error}</div>{/if}
                              </td>
                              <td class="mono text-xs">Every {pol.interval_minutes}m</td>
                              <td class="mono text-xs">Keep {pol.retention_count}{pol.retention_days > 0 ? ` / ${pol.retention_days}d` : ''}</td>
                              <td class="mono text-xs muted">{time(pol.next_run_at)}</td>
                              <td><Badge value={pol.enabled ? 'enabled' : 'disabled'}/></td>
                              <td>
                                <div class="row gap-1.5">
                                  <button
                                    class="btn small"
                                    type="button"
                                    disabled={policyBusy}
                                    onclick={async () => {
                                      policyBusy = true;
                                      try {
                                        await unwrap(client.POST('/api/v1/projects/{projectID}/snapshot-policies/{policyID}/run', {
                                          params: { path: { projectID: row.project_id, policyID: pol.id } }
                                        }));
                                        notify(`Triggered snapshot policy ${pol.name}.`);
                                        localTick++;
                                        refreshAll();
                                      } catch (err) {
                                        notify(message(err));
                                      } finally {
                                        policyBusy = false;
                                      }
                                    }}
                                  >Run Now</button>
                                  <button
                                    class="btn small"
                                    type="button"
                                    disabled={policyBusy}
                                    onclick={async () => {
                                      policyBusy = true;
                                      try {
                                        await unwrap(client.PATCH('/api/v1/projects/{projectID}/snapshot-policies/{policyID}', {
                                          params: { path: { projectID: row.project_id, policyID: pol.id } },
                                          body: { enabled: !pol.enabled }
                                        }));
                                        localTick++;
                                      } catch (err) {
                                        notify(message(err));
                                      } finally {
                                        policyBusy = false;
                                      }
                                    }}
                                  >{pol.enabled ? 'Pause' : 'Enable'}</button>
                                  <button
                                    class="btn small danger-outline"
                                    type="button"
                                    disabled={policyBusy}
                                    onclick={async () => {
                                      policyBusy = true;
                                      try {
                                        await unwrap(client.DELETE('/api/v1/projects/{projectID}/snapshot-policies/{policyID}', {
                                          params: { path: { projectID: row.project_id, policyID: pol.id } }
                                        }));
                                        notify(`Deleted policy ${pol.name}.`);
                                        localTick++;
                                      } catch (err) {
                                        notify(message(err));
                                      } finally {
                                        policyBusy = false;
                                      }
                                    }}
                                  ><Trash2 size={12}/></button>
                                </div>
                              </td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {:else}
                      <p class="text-xs muted">No scheduled snapshot policies configured for this instance.</p>
                    {/if}
                  {/if}
                {/await}
              </div>
            {:else if label === 'Events / Jobs'}
              <div class="stack">
                <section aria-labelledby="vm-jobs-heading">
                  <div class="row mb-3">
                    <h3 id="vm-jobs-heading" class="text-sm font-semibold">Jobs</h3>
                    <span class="text-xs muted">{related.length}</span>
                    <span class="spacer"></span>
                    <a class="link" href={scopedHref('/jobs', catalog.scope)}>View all jobs</a>
                  </div>
                  {#if related.length}
                    <table class="sub-table">
                      <thead><tr><th>Action</th><th>Status</th><th>Attempts</th><th>Updated</th><th></th></tr></thead>
                      <tbody>
                        {#each related as job (keyOf(job))}
                          <tr>
                            <td class="font-medium">{title(job.action)} VM</td>
                            <td><Badge value={job.status}/></td>
                            <td class="mono">{job.attempts} / {job.max_attempts}</td>
                            <td class="mono text-xs muted">{time(job.updated_at)}</td>
                            <td class="text-right"><a class="link" href={resourceHref('jobs', keyOf(job), job)}>Inspect</a></td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  {:else}<p class="muted">No tracked jobs for this VM.</p>{/if}
                </section>
                <section aria-labelledby="vm-events-heading">
                  <div class="row mb-3">
                    <h3 id="vm-events-heading" class="text-sm font-semibold">Events</h3>
                    <span class="text-xs muted">{relatedEvents.length}</span>
                    <span class="spacer"></span>
                    <a class="link" href={scopedHref('/events', catalog.scope)}>View all events</a>
                  </div>
                  {#if relatedEvents.length}
                    <table class="sub-table">
                      <thead><tr><th>Event</th><th>Level</th><th>When</th><th></th></tr></thead>
                      <tbody>
                        {#each relatedEvents as event (keyOf(event))}
                          <tr>
                            <td>
                              <span class="font-medium">{title(event.action)}</span>
                              {#if event.message}<div class="text-xs muted">{event.message}</div>{/if}
                            </td>
                            <td><Badge value={event.level}/></td>
                            <td class="mono text-xs muted">{time(event.created_at)}</td>
                            <td class="text-right"><a class="link" href={resourceHref('events', keyOf(event), event)}>Inspect</a></td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  {:else}<p class="muted">No audit events recorded for this VM.</p>{/if}
                </section>
                <section aria-labelledby="vm-migrations-heading">
                  <div class="row mb-3">
                    <h3 id="vm-migrations-heading" class="text-sm font-semibold">Migration History</h3>
                  </div>
                  {#await vmMigrations}
                    <p class="text-xs muted">Loading migration history…</p>
                  {:then migRes}
                    {#if migRes && 'error' in migRes}
                      <p class="text-xs error">{migRes.error}</p>
                    {:else if migRes?.migrations?.length}
                      <table class="sub-table">
                        <thead><tr><th>Mode</th><th>Source → Target</th><th>State</th><th>Created</th></tr></thead>
                        <tbody>
                          {#each migRes.migrations as mig (mig.id)}
                            {const srcHost = $derived(catalog.data.hosts.find(h => h.id === mig.source_host_id))}
                            {const dstHost = $derived(catalog.data.hosts.find(h => h.id === mig.target_host_id))}
                            <tr>
                              <td><span class="pill text-xs">{title(mig.mode)}</span></td>
                              <td class="text-xs">
                                <span>{srcHost?.name ?? shortKey(mig.source_host_id)}</span>
                                <span class="muted"> → </span>
                                <span>{dstHost?.name ?? shortKey(mig.target_host_id)}</span>
                                {#if mig.error}<div class="text-xs error mt-0.5">{mig.error}</div>{/if}
                              </td>
                              <td><Badge value={mig.state}/></td>
                              <td class="mono text-xs muted">{time(mig.created_at)}</td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {:else}
                      <p class="muted text-xs">No migrations recorded for this instance.</p>
                    {/if}
                  {/await}
                </section>
              </div>
            {:else if label === 'PCI / GPU' && kind === 'hosts'}
              <HostPciTab
                zoneID={row.zone_id}
                hostID={row.id}
                iommuEnabled={!!row.iommu_enabled}
                refreshTick={refreshTick + localTick}
                {mutationBlocked}
                {client}
                {notify}
              />
            {:else if label === 'PCI / GPU' && kind === 'vms'}
              <VmPciTab
                projectID={row.project_id}
                vmID={row.id}
                vmState={row.state}
                vmHostID={row.host_id ?? ''}
                isFirecracker={row.runtime === 'firecracker'}
                refreshTick={refreshTick + localTick}
                {mutationBlocked}
                {client}
                {notify}
              />
            {:else if label === 'Networking'}
              <VmNetworkTab
                projectID={row.project_id}
                vmID={row.id}
                vmState={row.state}
                vmZoneID={row.host_id ? catalog.data.hosts.find(h => h.id === row.host_id)?.zone_id : undefined}
                isK3sNode={!!row.k3s_cluster_id}
                refreshTick={refreshTick + localTick}
                {catalog}
                {client}
                sgByPortID={vmSGByPortID}
                {resourceHref}
                onOpenSecurityGroups={() => tab = 'Security groups'}
                onChanged={() => refreshAll()}
                {notify}
              />
            {:else if label === 'Instances'}
              {const memberIDs = $derived((row.vm_ids ?? []) as string[])}
              <div class="row mb-4">
                <span class="text-xs muted">Instances in this group</span>
                <span class="spacer"></span>
                <button class="btn small primary" type="button" onclick={() => request('attach', [row])}><Plus size={13}/>Add instance</button>
              </div>
              {#if memberIDs.length}
                <table class="sub-table">
                  <thead><tr><th>Instance</th><th>State</th><th></th></tr></thead>
                  <tbody>
                    {#each memberIDs as vmID (vmID)}
                      {const vm = $derived(catalog.data.vms.find(v => v.id === vmID))}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('vms', vmID, vm)}>{vm?.name ?? vmID}</a></td>
                        <td>{#if vm}<Badge value={vm.state}/>{:else}<span class="muted">—</span>{/if}</td>
                        <td class="text-right">
                          <button class="btn small" type="button" onclick={async () => {
                            try {
                              if (kind === 'instance-groups') {
                                await unwrap(client.DELETE('/api/v1/projects/{projectID}/instance-groups/{groupID}/vms/{vmID}', {
                                  params: { path: { projectID: row.project_id, groupID: row.id, vmID } }
                                }));
                              } else {
                                await unwrap(client.DELETE('/api/v1/projects/{projectID}/affinity-groups/{groupID}/vms/{vmID}', {
                                  params: { path: { projectID: row.project_id, groupID: row.id, vmID } }
                                }));
                              }
                              refreshAll();
                              notify('Instance removed from group');
                            } catch (e) { notify(message(e)); }
                          }}>Remove</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No instances in this group yet.</p>{/if}
            {:else if label === 'Nodes'}
              {#if row.state === 'upgrading'}
                {#await clusterUpgradePlan}
                  <div class="panel p-3 mb-4 text-xs muted">Rolling upgrade in progress toward <span class="mono">{row.k3s_version}</span> — surging replacement nodes before draining old nodes.</div>
                {:then up}
                  {#if up && !('error' in up)}
                    <div class="panel p-3 mb-4 grid gap-1.5 text-xs">
                      <div class="row flex-wrap gap-2">
                        <span class="font-semibold">Rolling upgrade in progress toward <span class="mono">{up.progress.target_version}</span></span>
                        <span class="pill">{title(up.progress.phase.replace('_', ' '))}</span>
                        <span class="spacer"></span>
                        <span class="mono muted">CP {up.progress.control_plane_ready}/{up.progress.control_plane_target} · Workers {up.progress.workers_ready}/{up.progress.workers_target}</span>
                      </div>
                    </div>
                  {:else}
                    <div class="panel p-3 mb-4 text-xs muted">Rolling upgrade in progress toward <span class="mono">{row.k3s_version}</span> — surging replacement nodes before draining old nodes.</div>
                  {/if}
                {/await}
              {/if}
              {#if !clusterDetailData && clusterDetailLoading}
                <p class="muted">Loading nodes…</p>
              {:else if !clusterDetailData && clusterDetailError}
                <p class="error">{clusterDetailError}</p>
              {:else}
                {const live = $derived(liveNodesData)}
                {const liveSnap = $derived(liveResponse(live))}
                {const orphaned = $derived(orphanedLiveK3sNodes(liveSnap?.nodes, clusterDetailData?.nodes))}
                <div class="row mb-3">
                  {#if liveNodesLoading}
                    <span class="text-xs muted">Refreshing live Kubernetes metrics…</span>
                  {:else if live && 'error' in live}
                    <span class="text-xs muted">Live Kubernetes status unavailable: {live.error}</span>
                  {:else if liveSnap && !liveSnap.metrics_available}
                    <span class="text-xs muted">Kubernetes metrics-server unavailable — showing node status without CPU/memory usage.</span>
                  {:else if liveSnap && !liveSnap.pod_counts_available}
                    <span class="text-xs muted">Live pod counts unavailable.</span>
                  {:else if liveSnap?.nodes_truncated}
                    <span class="text-xs muted">Live node list is truncated; only the first 1,000 nodes are shown.</span>
                  {:else if !row.kubeconfig_ready}
                    <span class="text-xs muted">Waiting for initial cluster kubeconfig before querying live Kubernetes nodes.</span>
                  {/if}
                  <span class="spacer"></span>
                  {#if row.kubeconfig_ready}
                    <button class="btn small" type="button" disabled={liveNodesLoading || clusterDetailLoading} onclick={() => { nodesForceSeq++; localTick++; }}><RefreshCw size={13}/>{liveNodesLoading ? 'Refreshing…' : 'Refresh'}</button>
                  {/if}
                </div>
                {#if clusterDetailData?.nodes?.length || liveSnap?.nodes?.length}
                  <table class="sub-table">
                    <thead><tr><th>Role</th><th>Ordinal</th><th>Version</th><th>Status</th><th>Pods</th><th>CPU</th><th>Memory</th><th>Node IP</th><th>VM</th><th>Actions</th></tr></thead>
                    <tbody>
                      {#each clusterDetailData?.nodes ?? [] as node (node.id)}
                        {const liveNode = $derived(matchLiveK3sNode(liveSnap?.nodes, node))}
                        {const nodeStatus = $derived(k3sNodeDisplayState(node, liveNode, !!liveSnap))}
                        {const nodeHealthDetail = $derived(k3sNodeHealthDetail(node, nodeStatus))}
                        <tr>
                          <td class="font-medium">
                            <div class="row gap-1 flex-wrap">
                              <span>{title(node.role)}</span>
                              {#if node.node_pool_name}<span class="pill mono text-xs">{node.node_pool_name}</span>{/if}
                            </div>
                          </td>
                          <td class="mono">{node.ordinal}</td>
                          <td class="mono">{liveNode?.kubelet_version || node.k3s_version || '—'}</td>
                          <td>
                            <div class="row gap-1 flex-wrap">
                              <Badge value={nodeStatus}/>
                              {#if node.replace_requested_at}<span title={node.replace_reason || 'Replacement requested'}><Badge value="replacing"/></span>{/if}
                              {#if liveNode?.unschedulable}<Badge value="cordoned"/>{/if}
                            </div>
                            {#if nodeHealthDetail}
                              <div class="text-xs muted mt-1">{nodeHealthDetail}</div>
                            {/if}
                          </td>
                          <td class="mono">
                            {#if liveNode}
                              <button
                                class="node-pods-btn"
                                type="button"
                                aria-expanded={!!expandedNodes[liveNode.name]}
                                onclick={() => toggleNodePods(liveNode.name)}
                              >
                                {#if expandedNodes[liveNode.name]}
                                  <ChevronDown size={13}/>
                                {:else}
                                  <ChevronRight size={13}/>
                                {/if}
                                <span>{liveNode.pod_count ?? '—'}</span>
                              </button>
                            {:else}<span class="muted">—</span>{/if}
                          </td>
                          <td class="mono text-xs">{liveNode ? `${formatMillicores(liveNode.cpu_usage_millicores)} / ${formatMillicores(liveNode.cpu_capacity_millicores)}` : '—'}</td>
                          <td class="mono text-xs">{liveNode ? `${liveNode.memory_usage_bytes != null ? bytes(liveNode.memory_usage_bytes) : '—'} / ${liveNode.memory_capacity_bytes ? bytes(liveNode.memory_capacity_bytes) : '—'}` : '—'}</td>
                          <td class="mono">{node.node_ip || '—'}</td>
                          <td class="mono text-xs">{#if node.vm_id}<a class="link" href={resourceHref('vms', node.vm_id)}>{node.vm_id}</a>{:else}<span class="muted">—</span>{/if}</td>
                          <td>
                            <div class="row gap-1 flex-wrap">
                              {#if liveNode}
                                <button
                                  class="btn small"
                                  type="button"
                                  disabled={k8sActionBusy || !!mutationBlocked}
                                  title={mutationBlocked || (liveNode.unschedulable ? 'Uncordon node' : 'Cordon node')}
                                  onclick={() => void runNodeAction(liveNode.name, liveNode.unschedulable ? 'uncordon' : 'cordon')}
                                >{liveNode.unschedulable ? 'Uncordon' : 'Cordon'}</button>
                                <button
                                  class="btn small"
                                  type="button"
                                  disabled={k8sActionBusy || !!mutationBlocked}
                                  title={mutationBlocked || 'Drain node'}
                                  onclick={() => void runNodeAction(liveNode.name, 'drain')}
                                >Drain</button>
                              {/if}
                              <button
                                class="btn small"
                                type="button"
                                disabled={k8sActionBusy || !!mutationBlocked || !!node.replace_requested_at || node.state === 'deleting'}
                                title={mutationBlocked || (node.replace_requested_at ? 'Replacement already in progress' : node.state === 'deleting' ? 'Node is deleting' : 'Replace node with zero-downtime surge and drain')}
                                onclick={() => void replaceK3sNode(node)}
                              >Replace</button>
                            </div>
                          </td>
                        </tr>
                        {#if liveNode && expandedNodes[liveNode.name]}
                          <tr class="node-pods-row">
                            <td colspan="10">
                              <div class="node-pods-panel">
                                <div class="row mb-2">
                                  <span class="text-xs font-medium">Pods on <span class="mono">{liveNode.name}</span></span>
                                  <span class="spacer"></span>
                                  <button class="btn small" type="button" onclick={() => openNodeInPodsTab(liveNode.name)}>Open in Pods tab<ArrowRight size={13}/></button>
                                </div>
                                {#await nodeTabPods ?? emptyNodePods}
                                  <p class="muted text-xs">Loading pods…</p>
                                {:then nodePods}
                                  {const nodePodRes = $derived(nodePods?.[liveNode.name])}
                                  {#if nodePodRes && 'error' in nodePodRes}
                                    <p class="error text-xs">Unable to load pods: {nodePodRes.error}</p>
                                  {:else if !nodePodRes}
                                    <p class="muted text-xs">Loading pods…</p>
                                  {:else if nodePodRes.truncated}
                                    <p class="muted text-xs">Pod list for this node is truncated; narrow by namespace in the Pods tab.</p>
                                  {/if}
                                  {#if nodePodRes && !('error' in nodePodRes)}
                                    {#if podsForNode(nodePodRes, liveNode.name).length}
                                      <table class="sub-table">
                                        <thead><tr><th>Namespace</th><th>Name</th><th>Phase</th><th>Ready</th><th>Restarts</th><th>Pod IP</th><th>CPU</th><th>Memory</th><th></th></tr></thead>
                                        <tbody>
                                          {#each podsForNode(nodePodRes, liveNode.name) as pod (`${pod.namespace}/${pod.name}`)}
                                            <tr>
                                              <td class="mono text-xs muted">{pod.namespace}</td>
                                              <td class="font-medium mono text-xs">{pod.name}</td>
                                              <td>
                                <div class="row gap-1 flex-wrap">
                                  <Badge value={pod.phase.toLowerCase()}/>
                                  {#if pod.unschedulable}<span class="pill text-xs">Unschedulable</span>{/if}
                                </div>
                              </td>
                                              <td class="mono">{pod.ready}</td>
                                              <td class="mono">{pod.restarts}</td>
                                              <td class="mono text-xs">{pod.pod_ip || '—'}</td>
                                              <td class="mono text-xs">{formatMillicores(pod.cpu_millicores)}</td>
                                              <td class="mono text-xs">{pod.memory_bytes != null ? bytes(pod.memory_bytes) : '—'}</td>
                                              <td class="text-right">
                                                <div class="row justify-end gap-1">
                                                  <button class="icon" type="button" disabled={!!mutationBlocked} aria-label="View logs" title={mutationBlocked || 'View logs'} onclick={() => logPod = pod}><FileText size={14}/></button>
                                                  <button class="icon" type="button" disabled={k8sActionBusy || !!mutationBlocked} aria-label="Delete pod" title={mutationBlocked || 'Delete pod'} onclick={() => void deleteK8sPod(pod)}><Trash2 size={14}/></button>
                                                </div>
                                              </td>
                                            </tr>
                                          {/each}
                                        </tbody>
                                      </table>
                                    {:else}
                                      <p class="muted text-xs">No pods scheduled on this node.</p>
                                    {/if}
                                  {/if}
                                {/await}
                              </div>
                            </td>
                          </tr>
                        {/if}
                      {/each}
                      {#each orphaned as liveNode (liveNode.name)}
                        <tr>
                          <td class="font-medium">
                            <div class="row gap-1 flex-wrap">
                              <span>{liveNode.roles?.length ? title(liveNode.roles[0]) : 'Node'}</span>
                              <Badge value="orphaned"/>
                            </div>
                          </td>
                          <td class="mono muted">—</td>
                          <td class="mono">{liveNode.kubelet_version || '—'}</td>
                          <td>
                            <div class="row gap-1 flex-wrap">
                              <Badge value={liveNode.ready ? 'ready' : 'not_ready'}/>
                              {#if liveNode.unschedulable}<Badge value="cordoned"/>{/if}
                            </div>
                          </td>
                          <td class="mono">{liveNode.pod_count ?? '—'}</td>
                          <td class="mono text-xs">{`${formatMillicores(liveNode.cpu_usage_millicores)} / ${formatMillicores(liveNode.cpu_capacity_millicores)}`}</td>
                          <td class="mono text-xs">{`${liveNode.memory_usage_bytes != null ? bytes(liveNode.memory_usage_bytes) : '—'} / ${liveNode.memory_capacity_bytes ? bytes(liveNode.memory_capacity_bytes) : '—'}`}</td>
                          <td class="mono">{liveNode.internal_ip || '—'}</td>
                          <td class="mono text-xs muted" title={liveNode.name}>{liveNode.name}</td>
                          <td><span class="muted text-xs">Stale K8s node</span></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No nodes reported.</p>{/if}
              {/if}
            {:else if label === 'Node Pools'}
              <K3sNodePoolsTab
                projectID={row.project_id}
                clusterID={row.id}
                clusterRuntime={row.runtime}
                clusterArchitecture={row.architecture}
                offerings={catalog.data['instance-types']}
                templates={catalog.data.templates}
                refreshTick={localTick}
                {mutationBlocked}
                {client}
                onChanged={() => { localTick++; refreshAll(); }}
                {notify}
              />
            {:else if label === 'Pods'}
              {#if !row.kubeconfig_ready}
                <p class="muted">Kubeconfig is not ready yet; live pods will appear once the control plane initializes.</p>
              {:else}
                {#await clusterPods}<p class="muted">Loading pods…</p>{:then res}
                  {#if res && 'error' in res}
                    <div class="row mb-3">
                      <p class="error">Unable to query cluster pods: {res.error}</p>
                      <span class="spacer"></span>
                      <button class="btn small" type="button" onclick={() => { podsForceSeq++; localTick++; }}><RefreshCw size={13}/>Retry</button>
                    </div>
                  {:else if res}
                    <div class="row flex-wrap mb-3">
                      <select class="input small" aria-label="Namespace filter" bind:value={podNamespace}>
                        <option value="">All namespaces</option>
                        {#each res.namespaces as ns (ns)}
                          <option value={ns}>{ns}</option>
                        {/each}
                      </select>
                      <select class="input small" aria-label="Node filter" bind:value={podNode}>
                        <option value="">All nodes</option>
                        {#each res.nodes ?? [] as n (n)}
                          <option value={n}>{n}</option>
                        {/each}
                      </select>
                      <input class="input small" type="search" placeholder="Filter pods, node, IP…" bind:value={podFilter}/>
                      <span class="spacer"></span>
                      <span class="text-xs muted">{res.pods.length} pod{res.pods.length === 1 ? '' : 's'}</span>
                      <button class="btn small" type="button" onclick={() => { podsForceSeq++; localTick++; }}><RefreshCw size={13}/>Refresh</button>
                    </div>
                    {#if !res.metrics_available}
                      <div class="panel p-2 mb-3 text-xs muted">Kubernetes metrics-server unavailable — CPU and memory usage are omitted.</div>
                    {/if}
                    {#if res.truncated}
                      <div class="panel p-2 mb-3 text-xs muted">Pod list is truncated; filter by namespace or node to narrow results.</div>
                    {/if}
                    {#if filterPods(res.pods, podFilter).length}
                      <table class="sub-table">
                        <thead><tr><th>Namespace</th><th>Name</th><th>Phase</th><th>Ready</th><th>Restarts</th><th>Node</th><th>Pod IP</th><th>CPU</th><th>Memory</th><th>Created</th><th></th></tr></thead>
                        <tbody>
                          {#each filterPods(res.pods, podFilter) as pod (`${pod.namespace}/${pod.name}`)}
                            <tr>
                              <td class="mono text-xs muted">{pod.namespace}</td>
                              <td class="font-medium mono text-xs">{pod.name}</td>
                              <td>
                                <div class="row gap-1 flex-wrap">
                                  <Badge value={pod.phase.toLowerCase()}/>
                                  {#if pod.unschedulable}<span class="pill text-xs">Unschedulable</span>{/if}
                                </div>
                              </td>
                              <td class="mono">{pod.ready}</td>
                              <td class="mono">{pod.restarts}</td>
                              <td class="mono text-xs">{pod.node_name || '—'}</td>
                              <td class="mono text-xs">{pod.pod_ip || '—'}</td>
                              <td class="mono text-xs">{formatMillicores(pod.cpu_millicores)}</td>
                              <td class="mono text-xs">{pod.memory_bytes != null ? bytes(pod.memory_bytes) : '—'}</td>
                              <td class="mono text-xs muted">{pod.created_at ? time(pod.created_at) : '—'}</td>
                              <td class="text-right">
                                <div class="row justify-end gap-1">
                                  <button class="icon" type="button" disabled={!!mutationBlocked} aria-label="View logs" title={mutationBlocked || 'View logs'} onclick={() => logPod = pod}><FileText size={14}/></button>
                                  <button class="icon" type="button" disabled={k8sActionBusy || !!mutationBlocked} aria-label="Delete pod" title={mutationBlocked || 'Delete pod'} onclick={() => void deleteK8sPod(pod)}><Trash2 size={14}/></button>
                                </div>
                              </td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {:else}<p class="muted">No matching pods found.</p>{/if}
                  {/if}
                {/await}
              {/if}
            {:else if label === 'Workloads'}
              {#if !row.kubeconfig_ready}
                <p class="muted">Kubeconfig is not ready yet; live workloads will appear once the control plane initializes.</p>
              {:else}
                {#await clusterWorkloads}<p class="muted">Loading workloads…</p>{:then res}
                  {#if res && 'error' in res}
                    <div class="row mb-3">
                      <p class="error">Unable to query cluster workloads: {res.error}</p>
                      <span class="spacer"></span>
                      <button class="btn small" type="button" onclick={() => { workloadsForceSeq++; localTick++; }}><RefreshCw size={13}/>Retry</button>
                    </div>
                  {:else if res}
                    <div class="row flex-wrap mb-3">
                      <select class="input small" aria-label="Workload namespace filter" bind:value={workloadNamespace}>
                        <option value="">All namespaces</option>
                        {#each res.namespaces as ns (ns)}
                          <option value={ns}>{ns}</option>
                        {/each}
                      </select>
                      <select class="input small" aria-label="Workload kind filter" bind:value={workloadKind}>
                        <option value="">All kinds</option>
                        <option value="Deployment">Deployment</option>
                        <option value="StatefulSet">StatefulSet</option>
                        <option value="DaemonSet">DaemonSet</option>
                      </select>
                      <input class="input small" type="search" placeholder="Filter name or image…" bind:value={workloadFilter}/>
                      <span class="spacer"></span>
                      <span class="text-xs muted">{filterWorkloads(res.workloads, workloadKind, workloadFilter).length} workload{filterWorkloads(res.workloads, workloadKind, workloadFilter).length === 1 ? '' : 's'}</span>
                      <button class="btn small" type="button" onclick={() => { workloadsForceSeq++; localTick++; }}><RefreshCw size={13}/>Refresh</button>
                    </div>
                    {#if res.truncated}
                      <div class="panel p-2 mb-3 text-xs muted">Workload list is truncated; filter by namespace to narrow results.</div>
                    {/if}
                    {#if filterWorkloads(res.workloads, workloadKind, workloadFilter).length}
                      <table class="sub-table">
                        <thead><tr><th>Kind</th><th>Namespace</th><th>Name</th><th>Ready</th><th>Updated</th><th>Available</th><th>Images</th><th>Created</th><th>Actions</th></tr></thead>
                        <tbody>
                          {#each filterWorkloads(res.workloads, workloadKind, workloadFilter) as w (`${w.kind}/${w.namespace}/${w.name}`)}
                            <tr>
                              <td><span class="pill">{w.kind}</span></td>
                              <td class="mono text-xs muted">{w.namespace}</td>
                              <td class="font-medium mono text-xs">{w.name}</td>
                              <td class="mono">{w.ready}/{w.desired}</td>
                              <td class="mono">{w.updated}</td>
                              <td class="mono">{w.available}</td>
                              <td class="mono text-xs muted">{w.images.join(', ') || '—'}</td>
                              <td class="mono text-xs muted">{w.created_at ? time(w.created_at) : '—'}</td>
                              <td>
                                <div class="row gap-1">
                                  <button class="btn small" type="button" disabled={k8sActionBusy || !!mutationBlocked} title={mutationBlocked || 'Rolling restart'} onclick={() => void restartK8sWorkload(w)}><RotateCw size={12}/>Restart</button>
                                  {#if w.kind !== 'DaemonSet'}
                                    <button class="btn small" type="button" disabled={k8sActionBusy || !!mutationBlocked} title={mutationBlocked || 'Scale replicas'} onclick={() => void scaleK8sWorkload(w)}>Scale</button>
                                  {/if}
                                </div>
                              </td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {:else}<p class="muted">No matching workloads found.</p>{/if}
                  {/if}
                {/await}
              {/if}
            {:else if label === 'Services'}
              {#if !row.kubeconfig_ready}
                <p class="muted">Kubeconfig is not ready yet; live services will appear once the control plane initializes.</p>
              {:else}
                {#await clusterServices}<p class="muted">Loading services…</p>{:then res}
                  {#if res && 'error' in res}
                    <div class="row mb-3">
                      <p class="error">Unable to query cluster services: {res.error}</p>
                      <span class="spacer"></span>
                      <button class="btn small" type="button" onclick={() => { servicesForceSeq++; localTick++; }}><RefreshCw size={13}/>Retry</button>
                    </div>
                  {:else if res}
                    <div class="row flex-wrap mb-3">
                      <select class="input small" aria-label="Service namespace filter" bind:value={serviceNamespace}>
                        <option value="">All namespaces</option>
                        {#each res.namespaces as ns (ns)}
                          <option value={ns}>{ns}</option>
                        {/each}
                      </select>
                      <select class="input small" aria-label="Service type filter" bind:value={serviceType}>
                        <option value="">All types</option>
                        <option value="ClusterIP">ClusterIP</option>
                        <option value="NodePort">NodePort</option>
                        <option value="LoadBalancer">LoadBalancer</option>
                        <option value="ExternalName">ExternalName</option>
                      </select>
                      <input class="input small" type="search" placeholder="Filter name or IP…" bind:value={serviceFilter}/>
                      <span class="spacer"></span>
                      <span class="text-xs muted">{filterServices(res.services, serviceType, serviceFilter).length} service{filterServices(res.services, serviceType, serviceFilter).length === 1 ? '' : 's'}</span>
                      <button class="btn small" type="button" onclick={() => { servicesForceSeq++; localTick++; }}><RefreshCw size={13}/>Refresh</button>
                    </div>
                    {#if !res.endpoints_available}
                      <div class="panel p-2 mb-3 text-xs muted">Kubernetes Endpoints unavailable — endpoint counts are omitted.</div>
                    {/if}
                    {#if res.truncated}
                      <div class="panel p-2 mb-3 text-xs muted">Service list is truncated; filter by namespace to narrow results.</div>
                    {/if}
                    {#if filterServices(res.services, serviceType, serviceFilter).length}
                      <table class="sub-table">
                        <thead><tr><th>Namespace</th><th>Name</th><th>Type</th><th>Cluster IP</th><th>External IPs</th><th>Ports</th><th>Endpoints</th><th>Created</th></tr></thead>
                        <tbody>
                          {#each filterServices(res.services, serviceType, serviceFilter) as svc (`${svc.namespace}/${svc.name}`)}
                            <tr>
                              <td class="mono text-xs muted">{svc.namespace}</td>
                              <td class="font-medium mono text-xs">{svc.name}</td>
                              <td><span class="pill">{svc.type}</span></td>
                              <td class="mono text-xs">{svc.cluster_ip || '—'}</td>
                              <td class="mono text-xs muted">{svc.external_ips?.join(', ') || '—'}</td>
                              <td class="mono text-xs">{formatServicePorts(svc.ports)}</td>
                              <td class="mono text-xs">{svc.ready_endpoints != null && svc.total_endpoints != null ? `${svc.ready_endpoints}/${svc.total_endpoints}` : '—'}</td>
                              <td class="mono text-xs muted">{svc.created_at ? time(svc.created_at) : '—'}</td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {:else}<p class="muted">No matching services found.</p>{/if}
                  {/if}
                {/await}
                <div class="mt-6 pt-5 border-t border-[var(--line)] grid gap-3">
                  <div class="row flex-wrap gap-2">
                    <h3 class="text-sm font-semibold">OVN L4 Load Balancers</h3>
                    <span class="spacer"></span>
                    <button
                      class="btn small"
                      type="button"
                      disabled={lbSyncBusy || !row.kubeconfig_ready}
                      onclick={async () => {
                        lbSyncBusy = true;
                        try {
                          await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/load-balancers/sync', {
                            params: { path: { projectID: row.project_id, clusterID: row.id } }
                          }));
                          notify('Synced Kubernetes LoadBalancer services to OVN.');
                          servicesForceSeq++;
                          localTick++;
                        } catch (err) {
                          notify(message(err));
                        } finally {
                          lbSyncBusy = false;
                        }
                      }}
                    >
                      <RefreshCw size={13} class={lbSyncBusy ? 'animate-spin' : ''}/>
                      {lbSyncBusy ? 'Syncing…' : 'Sync LoadBalancers'}
                    </button>
                  </div>
                  {#await clusterLoadBalancers}
                    <p class="text-xs muted">Loading OVN load balancers…</p>
                  {:then lbRes}
                    {#if lbRes && 'error' in lbRes}
                      <p class="text-xs error">{lbRes.error}</p>
                    {:else if lbRes?.load_balancers?.length}
                      <table class="sub-table">
                        <thead><tr><th>Service</th><th>VIP</th><th>Port</th><th>Backends</th><th>OVN State</th><th>Error</th></tr></thead>
                        <tbody>
                          {#each lbRes.load_balancers as lb (lb.id)}
                            <tr>
                              <td class="mono text-xs">{lb.k3s_service_namespace}/{lb.k3s_service_name}</td>
                              <td class="mono text-xs font-medium">{lb.vip}</td>
                              <td class="mono text-xs">{lb.protocol.toUpperCase()} {lb.vip_port}</td>
                              <td class="mono text-xs">{lb.backends.length}</td>
                              <td><Badge value={lb.state}/></td>
                              <td class="text-xs muted">{lb.ovn_error || '—'}</td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {:else}
                      <p class="text-xs muted">No OVN load balancers synced yet. Create a Kubernetes Service with <span class="mono">type: LoadBalancer</span> and click Sync.</p>
                    {/if}
                  {/await}
                </div>
              {/if}
            {:else if label === 'Backups'}
              <div class="grid gap-4">
                <form
                  class="panel p-4 grid sm:grid-cols-[1fr_1.5fr_auto] gap-3 items-end"
                  onsubmit={async (e) => {
                    e.preventDefault();
                    if (!etcdSnapName.trim() || etcdSnapBusy) return;
                    etcdSnapBusy = true;
                    try {
                      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots', {
                        params: { path: { projectID: row.project_id, clusterID: row.id } },
                        body: { name: etcdSnapName.trim(), ...(etcdSnapDesc.trim() ? { description: etcdSnapDesc.trim() } : {}) }
                      }));
                      notify(`Snapshot ${etcdSnapName.trim()} queued.`);
                      etcdSnapName = '';
                      etcdSnapDesc = '';
                      localTick++;
                    } catch (err) {
                      notify(message(err));
                    } finally {
                      etcdSnapBusy = false;
                    }
                  }}
                >
                  <label class="grid gap-1 text-xs">
                    <span class="font-medium">Snapshot name</span>
                    <input class="input" type="text" required placeholder="e.g. pre-upgrade-20261229" bind:value={etcdSnapName} disabled={etcdSnapBusy}/>
                  </label>
                  <label class="grid gap-1 text-xs">
                    <span class="font-medium">Description (optional)</span>
                    <input class="input" type="text" placeholder="Control-plane backup before upgrade" bind:value={etcdSnapDesc} disabled={etcdSnapBusy}/>
                  </label>
                  <button class="btn primary" type="submit" disabled={etcdSnapBusy || !etcdSnapName.trim()}>
                    <Plus size={14}/>{etcdSnapBusy ? 'Creating…' : 'Create Snapshot'}
                  </button>
                </form>

                {#await clusterEtcdSnapshots}
                  <p class="muted">Loading etcd / control-plane snapshots…</p>
                {:then snapRes}
                  {#if snapRes && 'error' in snapRes}
                    <p class="error">{snapRes.error}</p>
                  {:else if snapRes?.snapshots?.length}
                    <table class="sub-table">
                      <thead><tr><th>Name</th><th>K3s Version</th><th>CP Nodes</th><th>Size</th><th>State</th><th>Created</th><th>Actions</th></tr></thead>
                      <tbody>
                        {#each snapRes.snapshots as snap (snap.id)}
                          <tr>
                            <td>
                              <div class="font-medium text-xs">{snap.name}</div>
                              {#if snap.description}<div class="text-xs muted">{snap.description}</div>{/if}
                              {#if snap.last_error}<div class="text-xs error">{snap.last_error}</div>{/if}
                            </td>
                            <td class="mono text-xs">{snap.k3s_version}</td>
                            <td class="mono text-xs">{snap.control_plane_count}</td>
                            <td class="mono text-xs">{bytes(snap.size_bytes)}</td>
                            <td><Badge value={snap.state}/></td>
                            <td class="mono text-xs muted">{time(snap.created_at)}</td>
                            <td>
                              <div class="row gap-1.5">
                                <button
                                  class="btn small"
                                  type="button"
                                  disabled={etcdSnapBusy || (snap.state !== 'ready' && snap.state !== 'error')}
                                  onclick={async () => {
                                    if (!confirm(`Restore control-plane state from snapshot "${snap.name}"? Stop Firecracker control-plane VMs first.`)) return;
                                    etcdSnapBusy = true;
                                    try {
                                      await unwrap(client.POST('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots/{snapshotID}/restore', {
                                        params: { path: { projectID: row.project_id, clusterID: row.id, snapshotID: snap.id } }
                                      }));
                                      notify(`Restore from ${snap.name} queued.`);
                                      localTick++;
                                    } catch (err) {
                                      notify(message(err));
                                    } finally {
                                      etcdSnapBusy = false;
                                    }
                                  }}
                                >Restore</button>
                                <button
                                  class="btn small danger-outline"
                                  type="button"
                                  disabled={etcdSnapBusy}
                                  onclick={async () => {
                                    etcdSnapBusy = true;
                                    try {
                                      await unwrap(client.DELETE('/api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots/{snapshotID}', {
                                        params: { path: { projectID: row.project_id, clusterID: row.id, snapshotID: snap.id } }
                                      }));
                                      notify(`Deleted snapshot ${snap.name}.`);
                                      localTick++;
                                    } catch (err) {
                                      notify(message(err));
                                    } finally {
                                      etcdSnapBusy = false;
                                    }
                                  }}
                                ><Trash2 size={12}/></button>
                              </div>
                            </td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  {:else}
                    <p class="muted">No etcd / control-plane snapshots yet.</p>
                  {/if}
                {/await}
              </div>
            {:else if label === 'Events'}
              {#if !row.kubeconfig_ready}
                <p class="muted">Kubeconfig is not ready yet; live events will appear once the control plane initializes.</p>
              {:else}
                {#await clusterEvents}<p class="muted">Loading events…</p>{:then res}
                  {#if res && 'error' in res}
                    <div class="row mb-3">
                      <p class="error">Unable to query cluster events: {res.error}</p>
                      <span class="spacer"></span>
                      <button class="btn small" type="button" onclick={() => { eventsForceSeq++; localTick++; }}><RefreshCw size={13}/>Retry</button>
                    </div>
                  {:else if res}
                    <div class="row flex-wrap mb-3">
                      <select class="input small" aria-label="Event namespace filter" bind:value={eventNamespace}>
                        <option value="">All namespaces</option>
                        {#each res.namespaces as ns (ns)}
                          <option value={ns}>{ns}</option>
                        {/each}
                      </select>
                      <select class="input small" aria-label="Event type filter" bind:value={eventType}>
                        <option value="">All types</option>
                        <option value="Warning">Warning</option>
                        <option value="Normal">Normal</option>
                      </select>
                      <input class="input small" type="search" placeholder="Filter reason, object, message…" bind:value={eventFilter}/>
                      <span class="spacer"></span>
                      <span class="text-xs muted">{filterEvents(res.events, eventFilter).length} event{filterEvents(res.events, eventFilter).length === 1 ? '' : 's'}</span>
                      <button class="btn small" type="button" onclick={() => { eventsForceSeq++; localTick++; }}><RefreshCw size={13}/>Refresh</button>
                    </div>
                    {#if res.truncated}
                      <div class="panel p-2 mb-3 text-xs muted">Event list is truncated; filter by namespace or type to narrow results.</div>
                    {/if}
                    {#if filterEvents(res.events, eventFilter).length}
                      <table class="sub-table">
                        <thead><tr><th>Type</th><th>Reason</th><th>Object</th><th>Namespace</th><th>Count</th><th>Last seen</th><th>Message</th></tr></thead>
                        <tbody>
                          {#each filterEvents(res.events, eventFilter) as ev, idx (`${ev.namespace ?? ''}/${ev.involved_name ?? ''}/${ev.reason}/${idx}`)}
                            <tr>
                              <td><Badge value={ev.type === 'Warning' ? 'warning' : 'info'}/></td>
                              <td class="font-medium text-xs">{ev.reason}</td>
                              <td class="mono text-xs">{ev.involved_kind ? `${ev.involved_kind}/${ev.involved_name}` : (ev.involved_name || '—')}</td>
                              <td class="mono text-xs muted">{ev.namespace || '—'}</td>
                              <td class="mono">{ev.count}</td>
                              <td class="mono text-xs muted">{ev.last_seen ? time(ev.last_seen) : '—'}</td>
                              <td class="text-xs">{ev.message}</td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {:else}<p class="muted">No matching events found.</p>{/if}
                  {/if}
                {/await}
              {/if}
            {:else if label === 'Rules'}
              <div class="row flex-wrap mb-4">
                <span class="text-xs muted">Quick ingress:</span>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('tcp', '22')}>+ SSH 22</button>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('tcp', '80')}>+ HTTP 80</button>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('tcp', '443')}>+ HTTPS 443</button>
                <button class="btn small" type="button" disabled={sgBusy} onclick={() => addPresetRule('icmp')}>+ ICMP</button>
                <span class="spacer"></span>
                <button class="btn small primary" type="button" onclick={() => request('add-rule', [row])}><Plus size={13}/>Add rule</button>
              </div>
              {#await sgDetail}<p class="muted">Loading rules…</p>{:then sg}
                {#if sg?.rules?.length}
                  <table class="sub-table">
                    <thead><tr><th>Action</th><th>Direction</th><th>Protocol &amp; Ports</th><th>Remote CIDR</th><th>Priority</th><th></th></tr></thead>
                    <tbody>
                      {#each sg.rules as rule (rule.id)}
                        <tr>
                          <td><Badge value={rule.action === 'allow' ? 'enabled' : 'error'}/></td>
                          <td>{title(rule.direction)}</td>
                          <td class="mono">{rule.protocol.toUpperCase()}{#if rule.port_start} {rule.port_start}{rule.port_end && rule.port_end !== rule.port_start ? `–${rule.port_end}` : ''}{/if}</td>
                          <td class="mono">{rule.remote_cidr}</td>
                          <td class="mono muted">{rule.priority}</td>
                          <td class="text-right"><button class="icon" type="button" disabled={sgBusy || !!mutationBlocked} aria-label="Remove rule" title={mutationBlocked || 'Remove rule'} onclick={() => removeRule(rule.id)}><Trash2 size={14}/></button></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No firewall rules defined yet.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Ports'}
              {#await attachedPorts}<p class="muted">Loading ports…</p>{:then result}
                {#if result?.ids.length}
                  {#if result.unresolved}<p class="muted mb-4">Ports without a known network are shown by ID only.</p>{/if}
                  <table class="sub-table">
                    <thead><tr><th>Port</th><th>IP addresses</th><th></th></tr></thead>
                    <tbody>
                      {#each result.ids as portID (portID)}
                        {const port = $derived(result.found.get(portID))}
                        <tr>
                          <td>
                            {#if port?.network_id}
                              <a class="link mono" href={resourceHref('ports', portID, port)}>{port.mac_address}</a>
                              <div class="mono text-xs muted">{portID}</div>
                            {:else}<span class="mono">{portID}</span>{/if}
                          </td>
                          <td class="mono">{port?.ip_addresses?.join(', ') || '—'}</td>
                          <td class="text-right"><button class="btn small" type="button" disabled={sgBusy || !!mutationBlocked} title={mutationBlocked} onclick={() => detachPort(portID)}>Detach</button></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No ports attached to this security group.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Topology'}
              {#if vpcDetailError}
                <div class="p-6"><p class="error">{vpcDetailError}</p></div>
              {:else if vpcDetailLoading && (!vpcDetailData || vpcDetailData.vpc.id !== row.id)}
                <div class="p-8 text-center muted">Loading VPC topology…</div>
              {:else if vpcDetailData && vpcDetailData.vpc.id === row.id}
                <VpcTopology
                  detail={vpcDetailData}
                  {catalog}
                  {client}
                  refreshTick={tick}
                  {mutationBlocked}
                  flush
                  {resourceHref}
                  onRename={() => request('edit', [row])}
                  onAddRoute={() => request('add-route', [row])}
                  onCreate={createResource}
                  onSelectTab={next => { tab = next; }}
                />
              {/if}
            {:else if label === 'Subnets'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">Routed subnet tiers attached to this VPC</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('networks', { zone_id: row.zone_id, vpc_id: row.id })}><Plus size={13}/>Add subnet</button>
                </div>
              {/if}
              {#if vpcDetailError}
                <p class="error">{vpcDetailError}</p>
              {:else if vpcDetailLoading && (!vpcDetailData || vpcDetailData.vpc.id !== row.id)}
                <p class="muted">Loading subnets…</p>
              {:else if vpcDetailData?.subnets?.length}
                <table class="sub-table">
                  <thead><tr><th>Name</th><th>IPv4 CIDR</th><th>Gateway</th><th>State</th></tr></thead>
                  <tbody>
                    {#each vpcDetailData.subnets as sub (sub.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('networks', sub.id, sub)}>{sub.name}</a></td>
                        <td class="mono">{sub.ipv4_cidr}</td>
                        <td class="mono muted">{sub.ipv4_gateway}</td>
                        <td><Badge value={sub.state}/></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No subnets in this VPC.</p>{/if}
            {:else if label === 'Routes'}
              <div class="row mb-4">
                <span class="text-xs muted">Static routes for VPC traffic steering</span>
                <span class="spacer"></span>
                <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => request('add-route', [row])}><Plus size={13}/>Add static route</button>
              </div>
              {#if vpcDetailError}
                <p class="error">{vpcDetailError}</p>
              {:else if vpcDetailLoading && (!vpcDetailData || vpcDetailData.vpc.id !== row.id)}
                <p class="muted">Loading routes…</p>
              {:else if vpcDetailData?.routes?.length}
                <table class="sub-table">
                  <thead><tr><th>Destination CIDR</th><th>Next hop</th><th></th></tr></thead>
                  <tbody>
                    {#each vpcDetailData.routes as r (r.id)}
                      <tr>
                        <td class="mono">{r.destination_cidr}</td>
                        <td class="mono">{r.next_hop}</td>
                        <td class="text-right"><button class="icon" type="button" disabled={vpcBusy || !!mutationBlocked} aria-label="Remove route" title={mutationBlocked || 'Remove route'} onclick={() => removeVPCRoute(r.id)}><Trash2 size={14}/></button></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No custom static routes.</p>{/if}
            {:else if label === 'Peerings'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">Transit peerings to other VPCs in this zone</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('vpc-peerings', { zone_id: row.zone_id, vpc_a_id: row.id })}><Plus size={13}/>Add peering</button>
                </div>
              {/if}
              {#if vpcDetailError}
                <p class="error">{vpcDetailError}</p>
              {:else if vpcDetailLoading && (!vpcDetailData || vpcDetailData.vpc.id !== row.id)}
                <p class="muted">Loading peerings…</p>
              {:else if vpcDetailData?.peerings?.length}
                <table class="sub-table">
                  <thead><tr><th>Name</th><th>Transit CIDR</th><th>State</th></tr></thead>
                  <tbody>
                    {#each vpcDetailData.peerings as p (p.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('vpc-peerings', p.id, p)}>{p.name}</a></td>
                        <td class="mono">{p.transit_cidr}</td>
                        <td><Badge value={p.state}/></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No VPC peerings attached.</p>{/if}
            {:else if label === 'Ports' && kind === 'networks'}
              <div class="row mb-4">
                <span class="text-xs muted">Virtual network interfaces (NICs) attached to <strong>{row.name}</strong></span>
                <span class="spacer"></span>
                {#if createResource}
                  <button class="btn small" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('ports', { network_id: row.id })}><Plus size={13}/>Create port</button>
                {/if}
              </div>
              {#if netPortsError}
                <p class="error">{netPortsError}</p>
              {:else if netPortsLoading && !netPortsData}
                <p class="muted">Loading ports…</p>
              {:else if netPortsData?.length}
                <table class="sub-table">
                  <thead><tr><th>Instance / Owner</th><th>Private IP</th><th>MAC address</th><th>Floating IP</th><th>Security groups</th><th>State</th></tr></thead>
                  <tbody>
                    {#each netPortsData as port (port.id)}
                      {const ownerVM = $derived(port.owner_type === 'vm' ? catalog.data.vms.find(v => v.id === port.owner_id) : undefined)}
                      {const matchedFip = $derived(catalog.data['floating-ips'].find(f => f.port_id === port.id))}
                      {const attachedSGs = $derived(netSGByPortID[port.id] ?? [])}
                      <tr>
                        <td>
                          <div class="net-owner-cell">
                            <span class="net-owner-ico"><Server size={13}/></span>
                            <div class="grid">
                              {#if ownerVM}
                                <a class="link font-medium" href={resourceHref('vms', ownerVM.id, ownerVM)}>{ownerVM.name}</a>
                                <span class="text-xs muted">{ownerVM.runtime === 'firecracker' ? 'VM · Firecracker' : 'VM · KVM'}</span>
                              {:else}
                                <span class="font-medium">{title(port.owner_type)}</span>
                                <span class="mono text-xs muted">{shortKey(port.owner_id)}</span>
                              {/if}
                            </div>
                          </div>
                        </td>
                        <td class="mono">{port.ip_addresses?.map(ip => ip.split('/')[0]).join(', ') || '—'}</td>
                        <td><a class="link mono" href={resourceHref('ports', port.id, port)}>{port.mac_address}</a></td>
                        <td>
                          {#if matchedFip}
                            <a class="link mono" href={resourceHref('floating-ips', matchedFip.id, matchedFip)}>{matchedFip.address}</a>
                          {:else if port.floating_ip}
                            <span class="mono">{port.floating_ip}</span>
                          {:else}
                            <span class="muted">—</span>
                          {/if}
                        </td>
                        <td>
                          {#if attachedSGs.length}
                            <div class="row flex-wrap gap-1.5">
                              {#each attachedSGs as sg (sg.id)}
                                <a class="sg-pill" href={resourceHref('security-groups', sg.id)}><Shield size={11}/>{sg.name}</a>
                              {/each}
                            </div>
                          {:else}<span class="muted">—</span>{/if}
                        </td>
                        <td><Badge value={port.state}/></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No ports attached to this network yet.</p>{/if}
              <div class="tip-note mt-4">
                <Info size={15}/>
                <span>Ports are created automatically when launching instances into this network. Click an instance to manage its NICs or firewall rules directly.</span>
              </div>
            {:else if label === 'Port forwarding' && kind === 'floating-ips'}
              <div class="fip-callout mb-4">
                <Info size={16}/>
                {#if row.port_id}
                  <span>This Floating IP is currently associated <strong>1:1 NAT</strong> to <span class="mono">{row.fixed_ip ?? 'an attached port'}</span>. Disassociate it above if you want to share it across multiple instances via port forwarding rules instead.</span>
                {:else}
                  <span>This Floating IP forwards specific TCP/UDP ports to private instances. To route all traffic 1:1 to a single instance instead, use <strong>Associate 1:1 to port</strong> above.</span>
                {/if}
              </div>
              <div class="row mb-4">
                <span class="text-xs muted">Forward TCP/UDP ports from <strong class="mono">{row.address}</strong> to private instance IPs</span>
                <span class="spacer"></span>
                {#if createResource}
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('port-forwarding', { floating_ip_id: row.id })}><Plus size={13}/>Add forwarding rule</button>
                {/if}
              </div>
              {#if fipForwardingRules.length}
                <table class="sub-table">
                  <thead><tr><th>Rule</th><th>Protocol</th><th>Public port</th><th>Target instance / IP</th><th>Private port</th><th>State</th><th></th></tr></thead>
                  <tbody>
                    {#each fipForwardingRules as r (r.id)}
                      {const targetVM = $derived(catalog.data.vms.find(v => (v.ip_addresses ?? []).includes(r.target_ip)))}
                      <tr>
                        <td class="font-medium">{r.name}</td>
                        <td><span class="proto-badge">{String(r.protocol).toUpperCase()}</span></td>
                        <td class="mono font-medium">:{r.public_port}</td>
                        <td>
                          {#if targetVM}
                            <div class="grid">
                              <a class="link font-medium" href={resourceHref('vms', targetVM.id, targetVM)}>{targetVM.name}</a>
                              <span class="mono text-xs muted">{r.target_ip}</span>
                            </div>
                          {:else}
                            <span class="mono">{r.target_ip}</span>
                          {/if}
                        </td>
                        <td class="mono">:{r.private_port}</td>
                        <td><Badge value={r.state}/></td>
                        <td class="text-right">
                          <button class="icon" type="button" disabled={vpcBusy || !!mutationBlocked} aria-label="Delete forwarding rule" title={mutationBlocked || 'Delete rule'} onclick={() => removeForwardingRule(r.id)}><Trash2 size={14}/></button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No port forwarding rules configured on this Floating IP.</p>{/if}
              <div class="mode-hint-grid mt-5">
                <div class={['mode-card', { 'active-mode': !row.port_id && fipForwardingRules.length > 0 }]}>
                  <div class="mode-card-head">
                    <span>Port forwarding</span>
                    {#if !row.port_id && fipForwardingRules.length > 0}<span class="pill-active">Active</span>{/if}
                  </div>
                  <p>Share this single public IP across multiple private VMs and services by TCP/UDP port number.</p>
                </div>
                <div class={['mode-card', { 'active-mode': !!row.port_id }]}>
                  <div class="mode-card-head">
                    <span>1:1 NAT (Static association)</span>
                    {#if row.port_id}<span class="pill-active">Active</span>{/if}
                  </div>
                  <p>Bind this entire public IP directly to one VM’s network interface (all ports, filtered by Security Groups).</p>
                </div>
              </div>
            {:else if label === 'VPN' && kind === 'vpcs'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">Site-to-site IPsec and WireGuard tunnels attached to this VPC</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('vpn-tunnels', { vpc_id: row.id })}><Plus size={13}/>Create VPN tunnel</button>
                </div>
              {/if}
              {#if vpcVPNS.length}
                <table class="sub-table">
                  <thead><tr><th>Name</th><th>Protocol</th><th>Peer gateway</th><th>Peer CIDR</th><th>State</th><th></th></tr></thead>
                  <tbody>
                    {#each vpcVPNS as t (t.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('vpn-tunnels', t.id, t)}>{t.name}</a></td>
                        <td><span class="proto-badge">{String(t.protocol).toUpperCase()}</span></td>
                        <td class="mono">{t.peer_gateway_ip}</td>
                        <td class="mono muted">{t.peer_cidr}</td>
                        <td><Badge value={t.state}/></td>
                        <td class="text-right">
                          <button class="icon" type="button" disabled={vpcBusy || !!mutationBlocked} aria-label="Delete VPN tunnel" title={mutationBlocked || 'Delete VPN tunnel'} onclick={() => removeVPNTunnel(t.id)}><Trash2 size={14}/></button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No site-to-site VPN tunnels configured for this VPC.</p>{/if}
            {:else if label === 'BGP' && kind === 'vpcs'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">eBGP/iBGP neighbors for dynamic route exchange on this VPC</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('bgp-peers', { vpc_id: row.id })}><Plus size={13}/>Add BGP peer</button>
                </div>
              {/if}
              {#if vpcBGPs.length}
                <table class="sub-table">
                  <thead><tr><th>Name</th><th>Peer IP</th><th>Peer ASN</th><th>Local ASN</th><th>Hold time</th><th>State</th><th></th></tr></thead>
                  <tbody>
                    {#each vpcBGPs as p (p.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('bgp-peers', p.id, p)}>{p.name}</a></td>
                        <td class="mono">{p.peer_ip}</td>
                        <td class="mono">{p.peer_asn}</td>
                        <td class="mono">{p.local_asn}</td>
                        <td class="mono muted">{p.hold_time_seconds}s</td>
                        <td><Badge value={p.state}/></td>
                        <td class="text-right">
                          <button class="icon" type="button" disabled={vpcBusy || !!mutationBlocked} aria-label="Delete BGP peer" title={mutationBlocked || 'Delete BGP peer'} onclick={() => removeBGPPeer(p.id)}><Trash2 size={14}/></button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No BGP peers configured for this VPC.</p>{/if}
            {:else if label === 'Load balancers'}
              {#if createResource}
                <div class="row mb-4">
                  <span class="text-xs muted">OVN L4 load balancers attached to this VPC</span>
                  <span class="spacer"></span>
                  <button class="btn small primary" type="button" disabled={!!mutationBlocked} title={mutationBlocked} onclick={() => createResource('load-balancers', { vpc_id: row.id })}><Plus size={13}/>Add load balancer</button>
                </div>
              {/if}
              {#if vpcDetailError}
                <p class="error">{vpcDetailError}</p>
              {:else if vpcDetailLoading && (!vpcDetailData || vpcDetailData.vpc.id !== row.id)}
                <p class="muted">Loading load balancers…</p>
              {:else if vpcDetailData?.load_balancers?.length}
                <table class="sub-table">
                  <thead><tr><th>Name</th><th>VIP</th><th>Backends</th><th>State</th></tr></thead>
                  <tbody>
                    {#each vpcDetailData.load_balancers as lb (lb.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('load-balancers', lb.id, lb)}>{lb.name}</a></td>
                        <td class="mono">{lb.protocol.toUpperCase()} {lb.vip}:{lb.vip_port}</td>
                        <td class="mono muted">{lb.backends.map(b => `${b.ip}:${b.port}`).join(', ') || '—'}</td>
                        <td><Badge value={lb.state}/></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No load balancers in this VPC.</p>{/if}
            {:else if label === 'DNS'}
              <VpcDnsTab
                projectID={row.project_id}
                vpcID={row.id}
                refreshTick={tick}
                {mutationBlocked}
                {client}
                {resourceHref}
                onChanged={() => refreshAll()}
                {notify}
              />
            {:else if label === 'Projects'}
              {#if accountProjects.length}
                <table class="sub-table">
                  <thead><tr><th>Project</th><th>State</th><th>Created</th></tr></thead>
                  <tbody>
                    {#each accountProjects as p (p.id)}
                      <tr>
                        <td><a class="link font-medium" href={resourceHref('projects', p.id, p)}>{p.name}</a></td>
                        <td><Badge value={p.state}/></td>
                        <td class="mono text-xs muted">{time(p.created_at)}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {:else}<p class="muted">No projects in this account.</p>{/if}
            {:else if label === 'Members'}
              {#if kind === 'accounts'}
                <div class="row mb-3">
                  <span class="text-xs muted">Account role assignments</span>
                  <span class="spacer"></span>
                  <a class="btn small" href={accountAccessHref(row.id, 'members')}>Manage members</a>
                </div>
              {/if}
              {#await scopeMembers}<p class="muted">Loading members…</p>{:then list}
                {#if list?.length}
                  <table class="sub-table">
                    <thead><tr><th>Subject</th><th>Role</th><th>Principal</th><th>Issuer</th></tr></thead>
                    <tbody>
                      {#each list as m (m.id)}
                        <tr>
                          <td class="font-medium">{m.subject}</td>
                          <td><Badge value={m.role}/></td>
                          <td class="muted">{title(m.principal_type)}</td>
                          <td class="mono text-xs muted">{m.issuer}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No members assigned in this {kind === 'projects' ? 'project' : 'account'}.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Invites'}
              {#if kind === 'accounts'}
                <div class="row mb-3">
                  <span class="text-xs muted">Account invites</span>
                  <span class="spacer"></span>
                  <a class="btn small" href={accountAccessHref(row.id, 'invites')}>Manage invites</a>
                </div>
              {/if}
              <p class="muted mb-4">Emails are recorded for tracking only. LatticeVE does not send or verify them. Share one-time tokens only through a trusted channel; any authenticated holder can redeem them.</p>
              {#await scopeInvites}<p class="muted">Loading invites…</p>{:then list}
                {#if list?.length}
                  <table class="sub-table">
                    <thead><tr><th>Tracking email</th><th>Role</th><th>State</th><th>Expires</th><th>Invited by</th></tr></thead>
                    <tbody>
                      {#each list as inv (inv.id)}
                        <tr>
                          <td class="font-medium">{inv.email}</td>
                          <td><Badge value={inv.role}/></td>
                          <td><Badge value={inv.state}/></td>
                          <td class="mono text-xs muted">{time(inv.expires_at)}</td>
                          <td class="muted">{inv.invited_by_subject}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                {:else}<p class="muted">No invites in this {kind === 'projects' ? 'project' : 'account'}.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {:else if label === 'Quotas'}
              {#await projectQuotas}<p class="muted">Loading quotas…</p>{:then quotas}
                {#if quotas?.length}
                  <div class="grid sm:grid-cols-2 gap-4">
                    {#each quotas as q (q.resource)}
                      {const ratio = $derived(q.limit ? Math.round(q.used / q.limit * 100) : 0)}
                      {const fmt = (n: number) => q.resource.endsWith('_bytes') ? bytes(n) : String(n)}
                      <div class="panel p-4 grid gap-2 bg-(--raised)">
                        <div class="row">
                          <span class="font-medium">{title(q.resource.replace(/_bytes$/, ''))}</span>
                          <span class="spacer"></span>
                          <span class="mono text-xs">{fmt(q.used)}{#if q.limit !== undefined} / {fmt(q.limit)}{:else} · Unlimited{/if}</span>
                        </div>
                        {#if q.limit !== undefined}
                          <div class="h-2 rounded bg-border overflow-hidden"><div class="h-full bg-primary" style:width={Math.min(ratio, 100) + '%'}></div></div>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {:else}<p class="muted">No quota data reported.</p>{/if}
              {:catch error}<p class="error">{message(error)}</p>{/await}
            {/if}
          </Tabs.Content>
        {/each}
      </Tabs.Root>
    </section>
  </div>
</div>

{#if kind === 'vms'}
  <VmResizeModal
    open={resizeModalOpen}
    projectID={row.project_id}
    vmID={row.id}
    vmName={row.name}
    vmState={row.state}
    templateID={row.template_id}
    currentOfferingID={row.offering_id}
    currentCPUs={row.cpus}
    currentMemoryBytes={row.memory_bytes}
    currentRootDiskBytes={row.root_disk_bytes}
    {catalog}
    {client}
    onClose={() => resizeModalOpen = false}
    onResized={(name) => { notify(`Resized ${row.name} to ${name}.`); refreshAll(); }}
  />
  <VmMigrateModal
    open={migrateModalOpen}
    projectID={row.project_id}
    vmID={row.id}
    vmName={row.name}
    vmRuntime={row.runtime}
    vmState={row.state}
    currentHostID={row.host_id ?? ''}
    {catalog}
    {client}
    onClose={() => migrateModalOpen = false}
    onMigrated={() => { notify(`Migration started for ${row.name}.`); refreshAll(); }}
  />
  <Dialog.Root bind:open={cloneModalOpen}>
    <Dialog.Portal>
      <Dialog.Overlay class="fixed inset-0 bg-black/40 z-40" />
      <Dialog.Content class="dialog-panel z-50">
        <div class="row justify-between mb-3">
          <Dialog.Title class="font-semibold">Clone {row.name}</Dialog.Title>
          <Dialog.Close class="btn icon"><X size={16} /></Dialog.Close>
        </div>
        {#if vmCloneError}<div class="error mb-3" role="alert">{vmCloneError}</div>{/if}
        <p class="text-xs muted mb-3">Create a new instance from {row.name}'s root disk{row.state === 'running' ? ' (pauses briefly while copying)' : ''} on the same host and storage pool.</p>
        <form
          class="stack gap-3"
          onsubmit={async (e) => {
            e.preventDefault();
            if (!vmCloneName.trim() || vmCloneBusy) return;
            vmCloneBusy = true;
            vmCloneError = '';
            try {
              await unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/clone', {
                params: { path: { projectID: row.project_id, vmID: row.id } },
                body: {
                  name: vmCloneName.trim(),
                  ...(vmCloneOfferingID ? { offering_id: vmCloneOfferingID } : {}),
                  ...(vmCloneNetworkID ? { network_id: vmCloneNetworkID } : {}),
                  include_volumes: vmCloneIncludeVolumes,
                  quiesce: !isFirecracker && row.state === 'running' && vmCloneQuiesce
                }
              }));
              cloneModalOpen = false;
              notify(`Cloning ${row.name} into ${vmCloneName.trim()}.`);
              refreshAll();
            } catch (err) {
              vmCloneError = message(err);
            } finally {
              vmCloneBusy = false;
            }
          }}
        >
          <label class="stack gap-1 text-xs">
            <span>New instance name</span>
            <input class="input" required maxlength="128" bind:value={vmCloneName} />
          </label>
          <div class="row gap-3">
            <label class="stack gap-1 text-xs flex-1">
              <span>Instance type (optional)</span>
              <select class="input" bind:value={vmCloneOfferingID}>
                <option value="">Same as source</option>
                {#each catalog.data['instance-types'] as t (t.id)}
                  <option value={t.id}>{t.name}</option>
                {/each}
              </select>
            </label>
            <label class="stack gap-1 text-xs flex-1">
              <span>Network (optional)</span>
              <select class="input" bind:value={vmCloneNetworkID}>
                <option value="">Same as source</option>
                {#each catalog.data.networks as n (n.id)}
                  <option value={n.id}>{n.name}</option>
                {/each}
              </select>
            </label>
          </div>
          <div class="row gap-4 text-xs">
            <label class="row gap-2"><input type="checkbox" bind:checked={vmCloneIncludeVolumes} /> Include attached data volumes</label>
            {#if !isFirecracker && row.state === 'running'}
              <label class="row gap-2"><input type="checkbox" bind:checked={vmCloneQuiesce} /> Quiesce guest filesystem</label>
            {/if}
          </div>
          <div class="row justify-end gap-2 mt-2">
            <Dialog.Close class="btn">Cancel</Dialog.Close>
            <button class="btn primary" type="submit" disabled={vmCloneBusy || !vmCloneName.trim()}>
              {vmCloneBusy ? 'Cloning…' : 'Clone instance'}
            </button>
          </div>
        </form>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>
{/if}
{#if kind === 'clusters'}
  <K3sPodLogsModal
    open={logPod !== null}
    projectID={row.project_id}
    clusterID={row.id}
    pod={logPod}
    {client}
    onClose={() => logPod = null}
  />
  <K3sUpgradeModal
    open={upgradeModalOpen}
    projectID={row.project_id}
    clusterID={row.id}
    clusterName={row.name}
    currentVersion={row.k3s_version}
    clusterRuntime={row.runtime}
    clusterArchitecture={row.architecture}
    autoHealEnabled={!!row.auto_heal_enabled}
    templates={catalog.data.templates}
    {client}
    {notify}
    onClose={() => upgradeModalOpen = false}
    onUpgraded={() => { notify(`Rolling upgrade started for ${row.name}.`); localTick++; refreshAll(); }}
    onChanged={() => { localTick++; refreshAll(); }}
  />
{/if}

<style>
  .detail-page { display: grid; grid-template-columns: minmax(0, 1fr); gap: 18px; container: detail / inline-size; }
  .detail-header { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
  .detail-title { display: flex; align-items: center; gap: 12px; min-width: 0; flex: 1 1 22rem; }
  .back-btn { flex: none; }
  .detail-icon { width: 38px; height: 38px; border-radius: 9px; background: var(--active); color: var(--accent); display: grid; place-items: center; flex: none; }
  .detail-heading { min-width: 0; }
  .detail-name-row { flex-wrap: wrap; gap: 8px; min-width: 0; }
  .detail-name { font-size: 20px; line-height: 1.3; font-weight: 610; letter-spacing: -.02em; min-width: 0; overflow-wrap: anywhere; }
  .detail-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
  .console-reason { max-width: 40ch; }
  .refresh { padding: 0; width: 34px; background: var(--panel); color: var(--soft); }
  .danger-outline { color: var(--danger); border-color: color-mix(in srgb, var(--danger) 35%, var(--border-strong)); }
  .danger-outline:enabled:hover { background: color-mix(in srgb, var(--danger) 12%, var(--raised)); border-color: var(--danger); color: var(--danger); }

  .detail-layout { display: grid; grid-template-columns: minmax(0, 1fr); gap: 18px; align-items: start; }
  .info-head { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px 18px; padding: 12px 18px; border-bottom: 1px solid var(--line); background: color-mix(in srgb, var(--raised) 40%, transparent); }
  .info-head:last-child { border-bottom: none; }
  .info-id { display: flex; align-items: center; gap: 6px; padding: 5px 9px; border-radius: 7px; background: var(--raised); border: 1px solid var(--line); max-width: 100%; }
  .info-id .mono { min-width: 0; overflow-wrap: anywhere; }
  .info-timestamps { display: flex; align-items: center; flex-wrap: wrap; gap: 6px 16px; }
  .info-body { padding: 14px 18px; display: grid; grid-template-columns: repeat(auto-fill, minmax(185px, 1fr)); gap: 14px 20px; }
  .info-row { display: grid; gap: 3px; align-content: start; min-width: 0; overflow-wrap: anywhere; }
  .info-key { line-height: 1.3; }
  .info-val { min-width: 0; font-size: 13px; }
  .info-val .copy-value { justify-content: flex-start; }
  .cluster-link { display: inline-flex; align-items: center; gap: 5px; font-weight: 500; }

  .detail-main { container: detail-panel / inline-size; min-width: 0; overflow: hidden; }
  .detail-main :global(.detail-tab) { flex: none; display: inline-flex; align-items: center; gap: 6px; padding: 12px 6px; color: var(--muted); font-weight: 500; border-bottom: 2px solid transparent; white-space: nowrap; }
  .detail-main :global(.detail-tab[data-state=active]) { color: var(--fg); border-color: var(--accent); }
  .detail-main :global(.detail-tab:focus-visible) { outline-offset: -2px; }
  .detail-main :global(.vpc-tabs) { gap:clamp(16px,2vw,26px); }
  .detail-main :global(.vpc-tabs .detail-tab) { height:48px; padding:0; color:var(--soft); }
  .detail-main :global(.vpc-tabs .detail-tab[data-state=active]) { color:var(--accent); font-weight:560; }
  .detail-main :global(.vpc-tabs .json-tab) { margin-left:auto; font-size:12px; }
  .detail-main :global(.tab-badge) { font-size: 10.5px; line-height: 16px; padding: 0 5px; border-radius: 999px; background: var(--raised); border: 1px solid var(--line); color: var(--muted); }
  .detail-main :global(.detail-content) { padding: 24px; }
  .detail-main :global(.topology-wrap) { padding: 0; overflow: hidden; }
  .detail-main :global(.console-wrap) { padding: 14px; height: max(21rem, calc(100dvh - 210px)); }
  .property { display: grid; grid-template-columns: minmax(120px, 28%) minmax(0, 1fr); gap: 12px; align-items: center; padding: 11px 0; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
  .property:last-child { border-bottom: none; }
  dt { color: var(--muted); }
  dd { font-size: 12.5px; }
  .copy-value { display: flex; align-items: center; gap: 6px; }
  .copy-value > span, .copy-value > a { min-width: 0; }
  .copy-value > a, dd a { display: inline; }
  .copy-value :global(.copy), .info-id :global(.copy) { border: 1px solid var(--border-strong); }
  pre { white-space: pre-wrap; font-size: 12px; overflow-wrap: anywhere; line-height: 1.7; }
  .sub-table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
  .sub-table th { font-size: 12px; font-weight: 500; color: var(--muted); padding: 8px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
  .sub-table td { padding: 10px; border-bottom: 1px solid var(--line); vertical-align: middle; overflow-wrap: anywhere; }
  .sub-table tbody tr:last-child td { border-bottom: none; }
  .node-pods-btn { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 6px; border: 1px solid var(--border-strong); background: var(--raised); color: var(--fg); font: inherit; font-size: 12px; cursor: pointer; }
  .node-pods-btn:hover { border-color: var(--accent); color: var(--accent); }
  .node-pods-row > td { padding: 0 10px 12px; background: color-mix(in srgb, var(--raised) 55%, transparent); }
  .node-pods-panel { padding: 12px 14px; border: 1px solid var(--line); border-radius: 8px; background: var(--panel); margin-top: 6px; }
  .net-owner-cell { display: inline-flex; align-items: center; gap: 9px; }
  .net-owner-ico { width: 26px; height: 26px; border-radius: 6px; border: 1px solid var(--line); background: var(--raised); color: var(--soft); display: grid; place-items: center; flex: none; }
  .sg-pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11.5px; font-weight: 500; padding: 2px 7px; border-radius: 5px; color: #ad6800; background: color-mix(in srgb, #faad14 14%, var(--panel)); border: 1px solid color-mix(in srgb, #faad14 40%, transparent); }
  .sg-pill:hover { border-color: #d48806; }
  .proto-badge { display: inline-block; font: 600 11.5px/18px var(--mono); padding: 0 7px; border-radius: 4px; background: var(--raised); border: 1px solid var(--border-strong); color: var(--soft); }
  .tip-note { display: flex; align-items: center; gap: 8px; padding: 11px 14px; border-radius: 6px; background: var(--raised); border: 1px solid var(--line); font-size: 12px; color: var(--soft); }
  .fip-callout { display: flex; align-items: flex-start; gap: 10px; padding: 12px 14px; border-radius: 6px; background: color-mix(in srgb, var(--primary) 7%, var(--panel)); border: 1px solid color-mix(in srgb, var(--primary) 30%, var(--line)); color: var(--accent); font-size: 12.5px; line-height: 1.5; }
  .fip-callout :global(svg) { flex: none; margin-top: 2px; }
  .mode-hint-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .mode-card { padding: 12px 14px; border-radius: 6px; border: 1px solid var(--line); background: var(--raised); display: grid; gap: 4px; }
  .mode-card.active-mode { border-color: color-mix(in srgb, var(--primary) 50%, var(--line)); background: color-mix(in srgb, var(--primary) 5%, var(--panel)); }
  .mode-card-head { display: flex; align-items: center; gap: 8px; font-size: 12.5px; font-weight: 600; }
  .mode-card p { font-size: 12px; color: var(--muted); line-height: 1.45; }
  .pill-active { margin-left: auto; font-size: 10.5px; font-weight: 600; padding: 1px 6px; border-radius: 4px; background: var(--primary); color: #fff; }
  @container detail (max-width: 34rem) {
    .detail-title { flex: 1 1 100%; align-items: flex-start; flex-wrap: wrap; }
    .detail-heading { flex: 1 1 10rem; }
    .back-btn span { display: none; }
    .back-btn { width: 34px; padding: 0; }
    .info-body { grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); }
  }
  @container detail-panel (max-width: 30rem) {
    .property { grid-template-columns: minmax(0, 1fr); gap: 4px; }
    .detail-main :global(.detail-content) { padding: 16px; }
    .detail-main :global(.console-wrap) { padding: 8px; }
  }
  @media (any-pointer: coarse) {
    .copy-value :global(.copy), .info-id :global(.copy) { min-width: 44px; min-height: 44px; }
  }
</style>
