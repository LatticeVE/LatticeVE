import type { components } from './schema';

export type CatalogK3sNode = components['schemas']['K3sNode'];
export type LiveK3sNode = components['schemas']['K3sLiveNode'];

export function matchLiveK3sNode(
  liveNodes: LiveK3sNode[] | undefined,
  node: Pick<CatalogK3sNode, 'node_name' | 'node_ip'>
): LiveK3sNode | undefined {
  if (!liveNodes?.length) return undefined;
  const wantName = node.node_name?.trim().toLowerCase();
  if (wantName) {
    const byName = liveNodes.find(n => n.name.trim().toLowerCase() === wantName);
    if (byName) return byName;
  }
  const wantIP = node.node_ip?.trim();
  if (!wantIP) return undefined;
  let fallback: LiveK3sNode | undefined;
  for (const ln of liveNodes) {
    if (ln.internal_ip !== wantIP) continue;
    // When we know the expected k3s node name, do not falsely attach a stale
    // deleted k3s-* node object that happened to hold the same recycled IP.
    if (wantName && ln.name.trim().toLowerCase().startsWith('k3s-') && ln.name.trim().toLowerCase() !== wantName) {
      continue;
    }
    if (ln.ready) return ln;
    if (!fallback) fallback = ln;
  }
  return fallback;
}

export function k3sNodeDisplayState(
  node: Pick<CatalogK3sNode, 'state' | 'vm_state'>,
  liveNode: LiveK3sNode | undefined,
  liveAvailable: boolean
): string {
  if (node.state === 'deleting' || node.vm_state === 'deleting') return 'deleting';
  if (node.state === 'error' || node.vm_state === 'error') return 'error';
  if (node.vm_state === 'stopped') return 'stopped';
  if (node.vm_state === 'queued' || node.vm_state === 'provisioning') return 'provisioning';
  if (liveNode) return liveNode.ready ? 'ready' : 'not_ready';
  if (liveAvailable) return 'joining';
  return node.vm_state || node.state || 'pending';
}

export function orphanedLiveK3sNodes(
  liveNodes: LiveK3sNode[] | undefined,
  catalogNodes: Pick<CatalogK3sNode, 'node_name' | 'node_ip'>[] | undefined
): LiveK3sNode[] {
  if (!liveNodes?.length) return [];
  const matched = new Set<string>();
  for (const node of catalogNodes ?? []) {
    const ln = matchLiveK3sNode(liveNodes, node);
    if (ln) matched.add(ln.name);
  }
  return liveNodes.filter(ln => !matched.has(ln.name));
}
