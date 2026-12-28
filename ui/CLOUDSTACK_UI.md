# CloudStack-inspired dashboard design

LatticeVE uses Apache CloudStack's **information architecture and visual language** as a reference:
a light navigation rail and white console canvas by default (dark rail and dark surfaces in dark
mode), white bordered cards, a compact top bar, list views with toolbars and status badges, and a
two-column resource detail view. No CloudStack Vue components, branding, or assets are copied.

`api/openapi.yaml` remains the functional source of truth. A screen exists only when the API exposes
the collection and operations behind it.

## Mapping table

Routes are SvelteKit hash routes served by the static SPA (`ui/src/routes/[[view]]/[[id]]/+page.svelte`).
`P` = `/api/v1/projects/{projectID}`, `Z` = `/api/v1/zones/{zoneID}`, `A` = `/api/v1/accounts/{accountID}`.
Other paths are relative to `/api/v1`.

| CloudStack section | LatticeVE screen | API (tag) | Route |
| --- | --- | --- | --- |
| Dashboard | Overview: Infrastructure, Compute, Storage, Network, Alerts and Events panels; launch readiness, quotas and recent jobs | `Health`: `/healthz`, `/readyz`; `Tenancy`: `P/quotas`, `P/jobs`, `P/vms`; `Ops`: `P/events`, `/alerts` | `#/` |
| Compute → Instances | Instances list and instance detail; start, stop, delete, console | `Tenancy`: `P/vms`, `P/vms/{vmID}/actions`, `P/vms/{vmID}/console`, `P/vms/{vmID}/console/ws` | `#/vms`, `#/vms/{id}`, `#/vms/new`, `#/vms/{id}/console` |
| Compute → Kubernetes | Kubernetes clusters, node list, scale/upgrade, kubeconfig | `Tenancy`: `P/k3s-clusters`, `P/k3s-clusters/{clusterID}`, `/scale`, `/kubeconfig` | `#/clusters`, `#/clusters/{id}`, `#/clusters/new` |
| Compute → Instance groups | Instance groups and membership | `Compute`: `P/instance-groups`, `P/instance-groups/{groupID}`, `/{groupID}/vms` | `#/instance-groups`, `#/instance-groups/{id}` |
| Compute → Affinity groups | Affinity groups and membership | `Compute`: `P/affinity-groups`, `P/affinity-groups/{groupID}`, `/{groupID}/vms` | `#/affinity-groups`, `#/affinity-groups/{id}` |
| Compute → AutoScale groups | AutoScale groups and scale/configuration actions | `Compute`: `P/autoscale-groups`, `P/autoscale-groups/{groupID}/scale`, `P/autoscale-groups/{groupID}` | `#/autoscale-groups`, `#/autoscale-groups/{id}` |
| Compute → SSH keys | Project SSH keys | `Tenancy`: `P/ssh-keys`, `P/ssh-keys/{sshKeyID}` | `#/ssh-keys` |
| Storage → Volumes | Volumes list/detail; attach, detach, resize, delete | `Storage`: `P/volumes`, `P/volumes/{volumeID}/attach`, `/detach`, `/resize`, `P/volumes/{volumeID}` | `#/volumes`, `#/volumes/{id}` |
| Storage → Volume snapshots | Volume snapshots; create from a volume and delete | `Storage`: `P/volume-snapshots`, `P/volume-snapshots/{snapshotID}` | `#/volume-snapshots`, `#/volume-snapshots/{id}` |
| Storage → Instance snapshots | VM snapshots; revert and delete | `Storage`: `P/vm-snapshots`, `P/vm-snapshots/{snapshotID}/revert`, `P/vm-snapshots/{snapshotID}` | `#/vm-snapshots`, `#/vm-snapshots/{id}` |
| Network → VPCs | VPCs, routes, subnets, peerings, load balancers | `Tenancy`: `P/vpcs`, `P/vpcs/{vpcID}`, `P/vpcs/{vpcID}/routes`, `P/vpcs/{vpcID}/routes/{routeID}` | `#/vpcs`, `#/vpcs/{id}` |
| Network → VPC peerings | VPC peering list/detail and delete | `Tenancy`: `P/vpc-peerings`, `P/vpc-peerings/{peeringID}` | `#/vpc-peerings`, `#/vpc-peerings/{id}` |
| Network → Networks | Project networks; create and delete | `Tenancy`: `P/networks`, `P/networks/{networkID}` | `#/networks`, `#/networks/{id}` |
| Network → Ports | Network ports, IP allocations, security group attachment | `Tenancy`: `P/networks/{networkID}/ports`, `P/ports/{portID}/allocations`, `P/ports/{portID}/security-groups` | `#/ports`, `#/ports/{id}` |
| Network → Security groups | Security groups, ingress/egress rules, attached ports | `Tenancy`: `P/security-groups`, `P/security-groups/{securityGroupID}`, `/{securityGroupID}/rules` | `#/security-groups`, `#/security-groups/{id}` |
| Network → Floating IPs | Floating IPv4 addresses; allocate, associate, disassociate, release | `Tenancy`: `P/floating-ips`, `P/floating-ips/{floatingIPID}/associate`, `/disassociate`, `P/floating-ips/{floatingIPID}` | `#/floating-ips`, `#/floating-ips/{id}` |
| Network → Load balancers | OVN L4 load balancers and backends | `Tenancy`: `P/load-balancers`, `P/load-balancers/{loadBalancerID}` | `#/load-balancers`, `#/load-balancers/{id}` |
| Network → Port forwarding | Port forwarding rules | `Network`: `P/port-forwarding`, `P/port-forwarding/{ruleID}` | `#/port-forwarding`, `#/port-forwarding/{id}` |
| Network → Site-to-site VPN | VPN tunnels | `Network`: `P/vpn-tunnels`, `P/vpn-tunnels/{tunnelID}` | `#/vpn-tunnels`, `#/vpn-tunnels/{id}` |
| Network → BGP peers | BGP peers | `Network`: `P/bgp-peers`, `P/bgp-peers/{peerID}` | `#/bgp-peers`, `#/bgp-peers/{id}` |
| Images → Templates | Project/global templates; register, import raw image, delete | `Infrastructure`: `/templates`, `/templates/{templateID}/import`; `Tenancy`: `P/templates`, `P/templates/{templateID}/import` | `#/templates`, `#/templates/{id}` |
| Images → ISOs | Project ISOs; register, attach, detach, delete | `Images`: `P/isos`, `P/isos/{isoID}/attach`, `/detach`, `P/isos/{isoID}` | `#/isos`, `#/isos/{id}` |
| Events → Events | Audit event list/detail | `Ops`: `/events`, `P/events` | `#/events`, `#/events/{id}` |
| Events → Alerts | Alert list/detail; create, acknowledge, resolve | `Ops`: `/alerts`, `/alerts/{alertID}/acknowledge`, `/alerts/{alertID}/resolve` | `#/alerts`, `#/alerts/{id}` |
| Events → Jobs | Project jobs list/detail; lookup by ID | `Tenancy`: `P/jobs`, `P/jobs/{jobID}` | `#/jobs`, `#/jobs/{id}` |
| Events → Usage | Project usage records and snapshot capture | `Ops`: `P/usage`, `P/usage/snapshot` | `#/usage`, `#/usage/{id}` |
| Projects | Projects list/detail, members, invites, quotas | `Tenancy`: `/projects`, `A/projects`, `P/members`, `P/invites`, `P/quotas` | `#/projects`, `#/projects/{id}` |
| Accounts | Accounts list/detail, projects, members, invites | `Tenancy`: `/accounts`, `A/projects`, `A/members`, `A/invites` | `#/accounts`, `#/accounts/{id}` |
| Accounts → Members | Role assignments in project or account scope | `Tenancy`: `P/members`, `P/members/{memberID}`, `A/members`, `A/members/{memberID}` | `#/members` |
| Accounts → Invites | One-time invite tokens in project or account scope | `Tenancy`: `P/invites`, `P/invites/{inviteID}`, `A/invites`, `A/invites/{inviteID}`, `/invites/accept` | `#/invites` |
| Accounts → Roles | Read-only role catalog and capability reference derived from API enums | No role CRUD endpoint; roles are fixed by `AccountMemberInput`, `ProjectMemberInput`, and system role bindings | `#/roles` |
| Accounts → API keys | Personal API keys; create and revoke | `Tenancy`: `/api-keys`, `/api-keys/{keyID}` | `#/api-keys` |
| Offerings → Compute offerings | Project/global VM offerings | `Infrastructure`: `/vm-offerings`; `Tenancy`: `P/vm-offerings` | `#/vm-offerings` |
| Offerings → Network offerings | Project/global network offerings | `Infrastructure`: `/network-offerings`; `Tenancy`: `P/network-offerings` | `#/network-offerings` |
| Infrastructure → Zones | Zones; create and select context | `Infrastructure`: `/zones` | `#/zones`, `#/zones/{id}` |
| Infrastructure → Hosts | Zone hosts; join and issue enrollment tokens | `Infrastructure`: `Z/hosts`, `Z/hosts/join`, `Z/hosts/{hostID}/enrollment` | `#/hosts`, `#/hosts/{id}` |
| Infrastructure → Storage pools | Zone storage pools | `Infrastructure`: `Z/storage-pools` | `#/storage-pools`, `#/storage-pools/{id}` |
| Infrastructure → Provider networks | Zone provider-network mappings; enable/disable | `Infrastructure`: `Z/provider-networks`, `Z/provider-networks/{providerNetworkID}/state` | `#/provider-networks`, `#/provider-networks/{id}` |
| Infrastructure → Agent CAs | Host-agent CA lifecycle | `Infrastructure`: `/cluster/agent-ca`, `/stage`, `/promote`, `/retire` | `#/agent-ca`, `#/agent-ca/{id}` |
| Configuration → SSO / OIDC | OIDC providers; create, test, edit | `Cluster`: `/cluster/oidc-providers`, `/cluster/oidc-providers/test`, `/cluster/oidc-providers/{providerID}` | `#/oidc-providers` |
| Global authentication | Local setup, local code sign-in, OIDC, bearer sign-in, session | `Authentication`: `/auth/setup`, `/auth/local-login`, `/auth/providers`, `/auth/login`, `/auth/callback`, `/auth/me`, `/auth/session`, `/auth/logout` | Sign-in shell (no resource route) |

### CloudStack elements intentionally omitted

These CloudStack entities or interactions have no matching LatticeVE API and are not rendered:
domains, pods, clusters (physical), host clusters, system VMs, backup/restore offerings, VM live
migration, reboot/reset, VNC/console for Firecracker VMs, template/ISO upload through the browser
beyond the documented import flow, tags, multi-tab workspace, server-side global search, YAML
resource export, notification streaming, custom role CRUD, and role-permission editing. The Roles
page is a read-only catalog of the fixed role enums exposed by the API. Jobs and alerts are polled
from their documented collection endpoints; no WebSocket/SSE notification endpoint is invented.

## Design tokens

Tokens live in `ui/src/app.css`. Light is the default; dark mode is selected with
`document.documentElement.dataset.theme = 'dark'`. The `--cs-*` names are aliases for the CloudStack
semantic layer; existing `--bg`, `--panel`, `--side`, `--primary` names remain for compatibility.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--cs-primary` | `#1890ff` | `#1890ff` | Primary accent and indicators |
| `--cs-primary-solid` | `#096dd9` | `#096dd9` | Primary button fill with white text |
| `--cs-primary-hover` | `#0050b3` | `#0050b3` | Primary button hover |
| `--cs-primary-active` | `#003a8c` | `#003a8c` | Pressed primary buttons |
| `--cs-success` | `#52c41a` | `#52c41a` | Running/ready/active states |
| `--cs-warning` | `#faad14` | `#faad14` | Pending, warning, degraded |
| `--cs-error` | `#f5222d` | `#ff4d4f` | Error, failed, destructive |
| `--cs-bg-layout` | `#f0f2f5` | `#0f1419` | Page canvas |
| `--cs-bg-container` | `#ffffff` | `#141923` | Cards, panels, tables |
| `--cs-bg-elevated` | `#ffffff` | `#141923` | Popovers, dialogs, drawer |
| `--cs-bg-spotlight` | `#fafafa` | `#1c222e` | Inputs, secondary controls, table headers |
| `--cs-border` | `#d9d9d9` | `#364154` | Control borders |
| `--cs-border-secondary` | `#e8e8e8` | `#272f3f` | Panel dividers, table rules |
| `--cs-text` | `rgba(0,0,0,.85)` | `rgba(255,255,255,.88)` | Primary text |
| `--cs-text-secondary` | `rgba(0,0,0,.65)` | `rgba(255,255,255,.68)` | Labels, secondary values |
| `--cs-text-tertiary` | `rgba(0,0,0,.45)` | `rgba(255,255,255,.46)` | Metadata, placeholders |
| `--cs-sidebar-bg` | `#ffffff` | `#001529` | Navigation rail |
| `--cs-sidebar-header-bg` | `#ffffff` | `#002140` | Brand header |
| `--cs-sidebar-sub-bg` | `#fafafa` | `#000c17` | Expanded submenu |
| `--cs-sidebar-text` | `rgba(0,0,0,.65)` | `rgba(255,255,255,.72)` | Nav labels |
| `--cs-sidebar-text-active` | `#1890ff` | `#ffffff` | Active nav label |
| `--cs-sidebar-item-active-bg` | `#e6f7ff` | `#1890ff` | Active nav item |
| `--cs-sidebar-item-hover-bg` | `#f5f7fa` | `rgba(255,255,255,.08)` | Nav hover |
| `--cs-sidebar-border` | `#e8e8e8` | `rgba(255,255,255,.08)` | Rail divider |
| `--cs-sidebar-active-border` | `#1890ff` | `transparent` | Active item right accent |
| `--cs-sidebar-brand-fg` | `#1f3a5f` | `#ffffff` | Brand text |
| `--cs-header-height` | `60px` | `60px` | Top bar and brand header |
| `--cs-sidebar-width` | `256px` | `256px` | Expanded rail |
| `--cs-sidebar-collapsed-width` | `64px` | `64px` | Collapsed rail |
| `--cs-radius-control` | `4px` | `4px` | Buttons, inputs, badges |
| `--cs-radius-panel` | `6px` | `6px` | Cards, dialogs, drawer |
| `--cs-shadow-panel` | `0 1px 2px rgba(0,0,0,.04)` | `0 1px 2px rgba(0,0,0,.25)` | Cards |
| `--cs-shadow-header` | `0 1px 4px rgba(0,21,41,.08)` | `0 1px 4px rgba(0,0,0,.45)` | Sticky top bar |
| `--cs-shadow-overlay` | `0 6px 24px rgba(0,0,0,.14)` | same | Popovers, dialogs |
| `--cs-shadow-drawer` | `-8px 0 30px rgba(0,0,0,.18)` | same | Right activity drawer |
| `--cs-font-sans` | Inter Variable | same | UI text |
| `--cs-font-mono` | JetBrains Mono Variable | same | IDs, addresses, timestamps |
| `--cs-space-unit` | `4px` | `4px` | Spacing scale base |

### Component conventions

- **Shell:** 256px light rail (64px collapsed) by default, 60px white header, gray `#f0f2f5` canvas,
  white cards. Dark mode switches the rail to `#001529` and surfaces to dark tokens.
- **Header:** collapse/mobile toggle, combined project/zone scope selector, global search, Activity
  drawer trigger (active jobs + open alerts), theme toggle, profile menu.
- **Sidebar:** Dashboard first; sections mirror the CloudStack grouping; unsupported sections are
  absent; groups start collapsed and expand on demand; active item is pale blue `#e6f7ff` with
  `#1890ff` text and a right accent bar in light mode, solid `#1890ff` in dark mode. **Accounts**
  groups tenant inventory, Team & access, and personal API keys.
- **Accounts and access:** Members and Invites use a segmented Project/Account scope switch and
  preserve that scope when links are shared or reloaded. Role badges, filters, and assignment
  forms use the same role labels. The role catalog is read-only; system roles are bootstrap-only.
- **List view:** page heading with home-icon breadcrumb (`Dashboard > Section > View`), title,
  context, and Refresh/Create actions; toolbar with scope filters, search, state/role/zone filters,
  column picker and row count; sortable sticky-header table; inline status badges; row action icons;
  pagination; responsive horizontal scroll.
- **Detail view:** back link + resource name + status badge + right-aligned action toolbar; left
  metadata card (≈29% width) and right tabbed content; sticky info card on tall viewports; tabs
  include CloudStack-like resource relationships (Networking, Storage, Snapshots, Events/Jobs,
  Console, Raw JSON).
- **Dashboard:** CloudStack-style 3-column, 2-row panel grid (Infrastructure, Compute, Storage,
  Network, Alerts, Events) with centered icon/title headers, blue infrastructure counters, green
  capacity tracks, and alert/event timelines. Before the first instance, unmet launch prerequisites
  move Launch readiness above the metrics. Otherwise the readiness checks stay below the grid
  alongside project quotas and recent jobs.
- **Forms:** API-driven Operation modal/wizard with validation, review, idempotent submission and
  job receipt; no CloudStack-only fields are added.
- **Status badges:** semantic color comes from the resource state via `tone()`; the label is
  human-readable; monospace/tabular numerals are used for IDs, addresses, capacities and times.
- **Footer:** centered beneath the canvas with the Apache License 2.0 note, LatticeVE version,
  GitHub icon and issue link; it stays anchored to the bottom of the viewport on short pages.
