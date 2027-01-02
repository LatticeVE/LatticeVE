import type { components } from './schema';

export type CatalogK3sNode = components['schemas']['K3sNode'];
export type LiveK3sNode = components['schemas']['K3sLiveNode'];

function sanitizeHostname(name: string): string {
  let out = '';
  let lastHyphen = false;
  for (const ch of name.trim().toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
      out += ch;
      lastHyphen = false;
    } else if (ch === '-' || ch === '_' || ch === ' ' || ch === '.') {
      if (out.length > 0 && !lastHyphen) {
        out += '-';
        lastHyphen = true;
      }
    }
    if (out.length >= 63) break;
  }
  return out.replace(/^-+|-+$/g, '');
}

function nodeNameCandidates(name: string | undefined): string[] {
  const raw = name?.trim().toLowerCase();
  if (!raw) return [];
  const sanitized = sanitizeHostname(raw);
  return sanitized && sanitized !== raw ? [raw, sanitized] : [raw];
}

export function matchLiveK3sNode(
  liveNodes: LiveK3sNode[] | undefined,
  node: Pick<CatalogK3sNode, 'node_name' | 'node_ip'>
): LiveK3sNode | undefined {
  if (!liveNodes?.length) return undefined;
  const wantNames = nodeNameCandidates(node.node_name);
  if (wantNames.length) {
    const byName = liveNodes.find(n => wantNames.includes(n.name.trim().toLowerCase()));
    if (byName) return byName;
  }
  const wantIP = node.node_ip?.trim();
  if (!wantIP) return undefined;
  let fallback: LiveK3sNode | undefined;
  for (const ln of liveNodes) {
    if (ln.internal_ip !== wantIP) continue;
    const liveName = ln.name.trim().toLowerCase();
    // When we know the expected k3s node name, do not falsely attach a stale
    // deleted k3s-* node object that happened to hold the same recycled IP.
    if (wantNames.length && liveName.startsWith('k3s-') && !wantNames.includes(liveName)) {
      continue;
    }
    if (ln.ready) return ln;
    if (!fallback) fallback = ln;
  }
  return fallback;
}

export function k3sNodeDisplayState(
  node: Pick<CatalogK3sNode, 'state' | 'vm_state' | 'health_state'>,
  liveNode: LiveK3sNode | undefined,
  liveAvailable: boolean
): string {
  if (node.state === 'deleting' || node.vm_state === 'deleting') return 'deleting';
  if (node.state === 'error' || node.vm_state === 'error') return 'error';
  if (node.vm_state === 'stopped') return 'stopped';
  if (node.vm_state === 'queued' || node.vm_state === 'provisioning') return 'provisioning';
  if (liveNode) return liveNode.ready ? 'ready' : 'not_ready';
  if (liveAvailable) {
    if (node.health_state === 'not_joined') return 'not_joined';
    return 'joining';
  }
  if (node.health_state) return node.health_state;
  return node.vm_state || node.state || 'pending';
}

export function k3sNodeHealthDetail(
  node: Pick<CatalogK3sNode, 'health_reason'>,
  status: string
): string {
  if (status === 'ready') return '';
  return node.health_reason?.trim() || '';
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
