import { teamAccessKinds, type Scope } from './model';

const scopeKeys = [
  ['projectID', 'projectId', 'project_id', 'project'],
  ['zoneID', 'zoneId', 'zone_id', 'zone'],
  ['networkID', 'networkId', 'network_id', 'network']
] as const;

function isAccessPath(path: string) {
  const end = path.indexOf('/', 1);
  const view = path.slice(1, end === -1 ? undefined : end);
  return teamAccessKinds.some(kind => kind === view);
}

export function scopedHref(path: string, scope: Partial<Scope>, tab?: string): string {
  const params = new URLSearchParams();
  for (const [key] of scopeKeys) {
    const id = scope[key];
    if (id) params.set(key, id);
  }
  if (scope.memberScope === 'account' && isAccessPath(path)) {
    params.set('memberScope', 'account');
    if (scope.accountID) params.set('accountID', scope.accountID);
  }
  if (tab) params.set('tab', tab);
  return `#${path}${params.size ? `?${params}` : ''}`;
}

export function routeContext(url: { hash: string; pathname: string; searchParams: { get(name: string): string | null } }): { scope: Partial<Scope>; tab?: string } {
  const question = url.hash.indexOf('?');
  const hashPath = url.hash.slice(1, question === -1 ? undefined : question);
  const hashParams = new URLSearchParams(question === -1 ? '' : url.hash.slice(question + 1).split('#', 1)[0]);
  const params = [hashParams, url.searchParams];
  const scope: Partial<Scope> = {};
  for (const [key, ...aliases] of scopeKeys) {
    for (const source of params) {
      const id = [key, ...aliases].map(alias => source.get(alias)).find(Boolean);
      if (id) {
        scope[key] = id;
        break;
      }
    }
  }
  if (isAccessPath(hashPath || url.pathname)) {
    const accessParams = hashPath ? hashParams : url.searchParams;
    scope.memberScope = accessParams.get('memberScope') === 'account' ? 'account' : 'project';
    if (scope.memberScope === 'account') scope.accountID = accessParams.get('accountID') ?? '';
  }
  return { scope, tab: hashParams.get('tab') ?? url.searchParams.get('tab') ?? undefined };
}
