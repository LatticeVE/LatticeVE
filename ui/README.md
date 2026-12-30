# LatticeVE dashboard

Run `npm ci` in `ui/`, then `npm run dev`. The development and preview servers proxy controller requests to `http://127.0.0.1:8080`.

`npm run check` checks the Svelte components and TypeScript. `npm run build` writes a static SPA to `build/`. Both commands regenerate API types and form rules from `../api/openapi.yaml`. Serve the **entire** build directory at the origin root, including `_app/` (use Go's `all:` embed pattern to include underscore-prefixed entries). Reserve `/api/`, `/auth/`, `/healthz` and `/readyz` for the controller. No Node runtime or deep-link rewrites are required. Use HTTPS for live deployments.

On a fresh installation with no system administrator yet, the dashboard opens **Set up LatticeVE** and guides you to run `latticeve create-admin --username admin` on the controller shell (with collapsible options for a one-time `latticeve setup-token` code or an OAuth2 access token). Once an admin exists, sign in with a local username/password account, an OIDC provider, a bearer token, or a break-glass code from `latticeve login-token`. See [Authentication](../docs/AUTHENTICATION.md).

## Screen map

The dashboard follows Apache CloudStack's information architecture: a light navigation rail by
default (dark in dark mode), a compact header with project/zone context, list views with
breadcrumbed page headings, filter/column toolbars, and a two-column resource detail view. See
[CLOUDSTACK_UI.md](CLOUDSTACK_UI.md) for the complete CloudStack-to-LatticeVE mapping table, design
tokens, and intentional omissions.

Dashboard screens share the SvelteKit `[[view]]` hash route. The standalone console uses
`#/vms/[id]/console`. `P`, `Z` and `A` below mean `/api/v1/projects/{projectID}`,
`/api/v1/zones/{zoneID}` and `/api/v1/accounts/{accountID}`. Other catalog paths are relative to
`/api/v1`.

| Route | Tag and API | Operator workflow |
| --- | --- | --- |
| `#/` | Health: `/healthz`, `/readyz`; `Tenancy`: `P/quotas`, `P/jobs`, `P/vms`; `Ops`: `P/events`, `/alerts` | Infrastructure, Compute, Storage, Network, Alerts and Events panels; launch readiness, quotas and recent jobs |
| `#/vms` | Tenancy: `P/vms`, `P/vms/{vmID}/actions`, `P/vms/{vmID}/console`, `P/vms/{vmID}/console/ws` | Launch, inspect networking/storage/snapshots/events/jobs, start, stop, delete, open console; bulk start/stop sends one request per VM |
| `#/clusters` | Tenancy: `P/k3s-clusters`, `/{clusterID}`, `/scale`, `/kubeconfig` | Create, inspect nodes, scale, upgrade, download, delete |
| `#/hosts` | Infrastructure: `Z/hosts`, `/join`, `/{hostID}/enrollment` | Register inventory, issue one-time credentials |
| `#/templates`, `#/isos` | Infrastructure / Images: `/templates`, `/templates/{templateID}/import`, `P/templates`, `P/isos`, `/{isoID}/attach`, `/detach` | Register project-private or global templates, import raw images, attach/detach ISOs |
| `#/vm-offerings`, `#/network-offerings` | Infrastructure / Tenancy: `/vm-offerings`, `/network-offerings`, `P/vm-offerings`, `P/network-offerings` | Define project or global compute/network sizes |
| `#/vpcs`, `#/vpc-peerings`, `#/load-balancers` | Tenancy: `P/vpcs`, `P/vpcs/{vpcID}`, `/{vpcID}/routes`, `P/vpc-peerings`, `P/load-balancers` | Create multi-subnet VPCs with SNAT, custom routes, peering, and OVN L4 load balancers |
| `#/networks`, `#/ports` | Tenancy: `P/networks`, `P/networks/{networkID}/ports`, `P/ports/{portID}/allocations`, `/{portID}/security-groups` | Create L2, routed, or VPC subnet networks and ports; allocate IPs; attach security groups |
| `#/security-groups`, `#/floating-ips` | Tenancy: `P/security-groups`, `/{securityGroupID}/rules`, `P/floating-ips`, `/{floatingIPID}/associate`, `/disassociate` | Manage OVN firewall rules, attach ports, allocate and associate floating IPs |
| `#/port-forwarding` | Network: `P/port-forwarding` | Manage published ports on floating IPs (VPN tunnels and BGP peers are currently feature-gated) |
| `#/volumes`, `#/volume-snapshots`, `#/vm-snapshots` | Storage: `P/volumes`, `P/volumes/{volumeID}/attach`, `/detach`, `/resize`, `P/volume-snapshots`, `P/vm-snapshots`, `/{snapshotID}/revert` | Attach, detach, resize, snapshot, clone, and revert volumes/VMs (online hotplug/resize supported on KVM) |
| `#/instance-groups`, `#/affinity-groups`, `#/autoscale-groups`, `#/ssh-keys` | Compute / Tenancy: `P/instance-groups`, `P/affinity-groups`, `P/autoscale-groups`, `P/ssh-keys` | Manage placement groups, AutoScale groups, and project SSH keys |
| `#/provider-networks`, `#/storage-pools` | Infrastructure: `Z/provider-networks`, `/{providerNetworkID}/state`, `Z/storage-pools` | Register, enable or disable mappings; inspect pool capacity |
| `#/projects`, `#/accounts`, `#/members`, `#/invites`, `#/roles`, `#/api-keys` | Tenancy: `/projects`, `/accounts`, `A/projects`, `P/members`, `P/invites`, `A/members`, `A/invites`, `/invites/accept`, `/api-keys` | Create accounts/projects and quotas; assign, change or revoke roles; manage invites and personal API keys; Roles is a read-only catalog of fixed API role enums |
| `#/events`, `#/alerts`, `#/jobs`, `#/usage` | Ops / Tenancy: `/events`, `P/events`, `/alerts`, `/{alertID}/acknowledge`, `/resolve`, `P/jobs`, `P/jobs/{jobID}`, `P/usage`, `P/usage/snapshot` | Inspect audit events, acknowledge/resolve alerts, monitor jobs, capture usage snapshots |
| `#/zones`, `#/agent-ca`, `#/oidc-providers`, `#/local-users` | Infrastructure / Cluster: `/zones`, `/cluster/agent-ca`, `/stage`, `/promote`, `/retire`, `/cluster/oidc-providers`, `/test`, `/{providerID}`, `/local-users` | Define zones, rotate host-agent CAs, configure SSO/OIDC, and manage local password accounts |
| Shared navigation | Authentication: `/auth/setup`, `/auth/password-login`, `/auth/change-password`, `/auth/local-login`, `/auth/providers`, `/auth/login`, `/auth/callback`, `/auth/me`, `/auth/session`, `/auth/logout` | Local setup, local password sign-in & change, break-glass code sign-in, OIDC, bearer sign-in, and session management; callback handled by controller |

Select a project and a zone independently. Switching zones changes infrastructure inventory, not the project VM list. Cmd/Ctrl+K searches loaded resources by name or ID, including ports on the selected network. Open a row for details, related data, raw JSON and supported actions. Returning to inventory restores its search, filter, sort and table position for the current scope. Use **Columns** to choose which fields to show; the browser remembers those choices per inventory type. One-time tokens are not stored in inventory.

## VM console

The Console tab and row shortcut use noVNC. The controller issues a 30-second single-use ticket from `POST /api/v1/projects/{projectID}/vms/{vmID}/console` and relays binary RFB frames on `GET /api/v1/projects/{projectID}/vms/{vmID}/console/ws?token=…` through the host agent's outbound mTLS channel (`GET /api/agent/v1/console/ws`). The VM must be running on a libvirt host; Firecracker VMs have no graphical console. The agent dials the libvirt VNC display over loopback only, so VNC is never reachable from the network.

- Tickets are bound to principal, project, VM and host, expire after 30 seconds and are redeemed once. The ticket store is in memory, so the console must reach the controller process that issued the ticket.
- Domains defined before the VNC graphics change must be redefined (or the VM recreated) before their console opens.
- Close codes: `1000` normal end, `1001` controller shutdown, `1008` revoked access or invalid protocol, `1011` display or proxy failure. Reconnect requests a new ticket.

**Open in new window** uses `?projectID={projectID}#/vms/{vmID}/console`. The window authenticates independently and checks project inventory; bearer credentials and tickets are never passed in the page URL.

## Contract gaps

- **Host utilization & capacity.** Hosts report live CPU percent, memory used, and 1-minute load alongside total cores/RAM; storage compares available bytes with capacity on enabled pools. Historical time-series charts are served via Prometheus/Grafana (`/metrics`).
- **Job history is limited.** The project jobs collection shows recent operations; there is no paginated history or server-side audit query.
- **Lists are unpaginated.** Add cursor, search, sort, zone and status parameters. Until then, filters, zone filtering, and sorting run locally. Add account and IP allocation lists so operators can retrieve account IDs and assigned addresses later.
- **Permissions are not exposed.** The controller enforces roles and the UI displays authorization failures instead of hiding unavailable actions. Session cookies and the `X-CSRF-Token` header are documented in the OpenAPI contract.
- **CloudStack features without contracts stay hidden.** Domains, physical pods/clusters, system VMs, live migration, reboot/reset, YAML export, tags, multi-tab workspace, and notification streaming have no matching LatticeVE API. Jobs and alerts are polled from their documented collection endpoints.
- **Console availability is runtime-specific.** libvirt VMs can open noVNC; Firecracker VMs have no graphical console. Host-agent mTLS calls and internal node callbacks are not browser actions.
