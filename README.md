<div align="center">
  <img src="ui/static/mark.svg" alt="LatticeVE Logo" width="64" height="64" />
  <h1>LatticeVE</h1>
  <p><strong>Multi-tenant private cloud control plane &amp; Kubernetes orchestration platform</strong></p>
  <p>Go 1.27 · PostgreSQL · OVN SDN · KVM / libvirt · Firecracker · SvelteKit 5</p>
</div>

---

## Overview

**LatticeVE** is a self-hosted IaaS and Kubernetes control plane designed to deliver a clean, multi-tenant private cloud experience in a single controller binary (with an embedded web console) and a pull-based mTLS Linux host agent.

It combines **KVM/libvirt virtual machines**, **Firecracker microVMs**, **OVN software-defined networking**, **shared NFSv4/local storage**, **managed k3s Kubernetes clusters**, and **dynamic OIDC/RBAC governance** behind a unified OpenAPI contract and web dashboard.

Infrastructure can also be managed declaratively with the companion [Terraform provider](https://github.com/LatticeVE/terraform-provider-latticeve) ([documentation](https://latticeve.com/docs/references/terraform/)).

---

## Architecture

```mermaid
flowchart LR
  User["Web Console / OpenAPI / CLI"] -->|HTTPS TLS 1.3 + OIDC / API Key| Ctrl["latticeve Controller"]
  subgraph ControlPlane["Control Plane"]
    Ctrl --> DB["PostgreSQL (Catalog · Leader Election · Jobs)"]
    Ctrl --> OVN["OVN Northbound Reconciler"]
    Ctrl --> Loops["K3s & AutoScale Reconcilers"]
  end
  Agent["latticeve-agent (Linux Host)"] -->|mTLS Pull Tasks, Heartbeats & VM Metrics| Ctrl
  subgraph ComputeHost["Compute Host"]
    Agent --> KVM["KVM / libvirt + noVNC"]
    Agent --> FC["Firecracker + Jailer"]
    Agent --> OVS["OVS / OVN br-int"]
    Agent --> Pool["NFSv4 / Local Storage Pools"]
  end
```

---

## Key Features

### Compute & Virtualization
- **Dual Runtimes & Multi-Arch (`amd64` + `arm64`):** Run full virtual machines on **KVM / libvirt** (`qcow2` + VirtIO) and lightweight microVMs on **Firecracker** (`ext4` + optional Jailer chroot/UID/GID isolation, with automatic per-template Firecracker kernel caching over mTLS). Templates carry an `architecture` (`amd64` or `arm64`) that the scheduler, migration, and HA failover enforce automatically in mixed-architecture zones.
- **Flexible Provisioning, Custom Root Disks & ISO Installs:** Boot from verified **Templates** (AMI-style) or install any OS (Windows, OPNsense, Linux, BSD) directly from a bootable **ISO** via **noVNC** onto a blank `qcow2` disk, customize `root_disk_bytes` independently of the instance type, eject the boot ISO when finished, and export any stopped VM into a reusable **Template** (`POST /api/v1/projects/{projectID}/vms/{vmID}/create-template`). Includes Cloud-init (`NoCloud` ISO) and Firecracker MMDS metadata injection, plus project **SSH keypairs**.
- **Grouping & Placement:** **Instance groups**, **host affinity / anti-affinity groups** enforced by the scheduler, and **AutoScaling Groups** driven by live per-VM CPU utilization, min/max bounds, and cooldowns.

### Managed Kubernetes (`k3s`)
- **HA Control Planes & Workers:** Provision 1, 3, or 5 control-plane nodes and 0–100 worker nodes on either **Firecracker** or **KVM/libvirt**.
- **Cilium & Flannel CNI:** Defaults to **Cilium** (with kube-proxy replacement) or **Flannel**, with automated kubeconfig callback registration and TLS SAN configuration.
- **Official K3s Images:** The controller fetches the multi-arch `LatticeVE-k3s-images` catalog (`amd64` + `arm64`, Linux `6.18.71` Firecracker `v1.19.0` kernels) for on-demand browsing and import via **Images → Templates → Official K3s catalog** (`GET /api/v1/cluster/k3s-images/catalog`, `POST /api/v1/cluster/k3s-images/import`), or optional background auto-import (`LATTICEVE_K3S_IMAGE_AUTO_IMPORT=matching-arch|all`). Cluster creation and upgrades resolve the matching imported image by `(k3s_version, format, architecture)`; custom templates remain supported as explicit overrides.
- **Native Worker Autoscaling:** Optional per-cluster `min_workers` / `max_workers` policies that watch unschedulable `Pending` pods and worker CPU utilization to scale worker nodes automatically.
- **Live Cluster Inspection:** Read-only, controller-proxied `GET .../live-nodes` and `GET .../pods` endpoints (project `View` RBAC) with `metrics-server` CPU/memory usage, graceful degradation when `metrics-server` is absent, and expandable per-node pod views in the console.

### Software-Defined Networking (OVN)
- **Tenant VPCs & Subnets:** Isolated OVN logical routers per VPC (all routed networks are created as VPC subnets), dual-stack IPv4/IPv6 tenant networks, **SNAT** gateways on VPCs, **Floating IPs** (1:1 NAT), and **VPC peering**.
- **Edge & Security Services:** OVN **L4 Load Balancers**, **Port Forwarding**, and default-deny **Security Group** ACLs (automatic project `default` group with reserved egress priorities `2–3` and user rules `4–32767`). Site-to-Site VPN and BGP peer dataplanes are currently feature-gated (`501 Not Implemented`).
- **Provider Networks:** Explicit VLAN / flat `localnet` physical bridge mappings with single-project L2 isolation, unified provider IPAM reservations, and transactional `public_ipv4` quota enforcement.

### Storage & Images
- **Primary vs Secondary Storage:** CloudStack-style separation between **Primary Storage** pools on compute hosts (NFSv4 shared, local directory, LVM, Ceph for live VM disks, volumes, and snapshots) and **Secondary Storage** on the controller (`LATTICEVE_TEMPLATE_STORE_DIR` for templates, Firecracker kernels, and ISOs, with an optional read-only NFS fast path on compute hosts via `LATTICEVE_AGENT_SECONDARY_STORAGE_DIR` and automatic mTLS SHA-256 caching fallback).
- **Volumes & Snapshots:** Standalone data volumes (`raw` and `qcow2`, attached as `vdb`+ on KVM and `raw` drives on Firecracker) with online KVM hotplug attach/detach/resize, asynchronous host-side volume snapshots and cloning, and full VM snapshots (root + attached volumes) with revert and delete. Firecracker online detach/resize and snapshot memory capture are rejected explicitly.
- **Verified Templates & ISOs:** Streaming raw & `firecracker_ext4` template uploads (`POST /api/v1/templates/{templateID}/import`), ISO uploads (`POST /api/v1/projects/{projectID}/isos/{isoID}/import`), stopped-VM template export (`POST .../vms/{vmID}/create-template`), and asynchronous HTTPS URL/object-store imports with SSRF protections, redirect/DNS public-address checks, SHA-256 verification, size limits, and project quota enforcement.

### Multi-Tenancy, Security & Operations
- **Tenancy & RBAC:** Accounts, Projects, transactional resource quotas (`instances`, `vcpus`, `memory_bytes`, `storage_bytes`, `public_ipv4`), project/account invites, and scoped role bindings.
- **SSO & Authentication:** Dynamic **OIDC / SSO** providers (Authorization Code + PKCE `S256` with PostgreSQL sessions and CSRF protection, live-reloaded via UI/API), **local username/password accounts** (Argon2id with unique salts, 5-attempt lockout, server-side `must_change_password` enforcement, and automatic session/API-key revocation), local JWT/JWKS validation, RFC 7662 introspection, and principal-scoped `lve_ak_` **API keys**.
- **CA Rotation & Observability:** Zero-downtime in-place host-agent CA rotation (`stage` / `promote` / `retire`), OpenTelemetry OTLP traces & metrics (controller + host agent via standard `OTEL_EXPORTER_OTLP_*` env vars, structured `slog` logging, plus Prometheus `/metrics` on controller and optional `LATTICEVE_AGENT_METRICS_ADDR` on host agents), automatic audit **Events**, **Alerts**, **Usage metering** snapshots, and an embedded **SvelteKit 5** web console.

---

## Prerequisites

### Controller & Development
- **Go** 1.27+ (when building from source)
- **PostgreSQL** 19 (16+ supported; dedicated database where the configured user can create the `latticeve` schema)
- **OVN Central** (`ovn-northd`, `ovn-nbctl`) — required when `LATTICEVE_OVN_NB_DB` is configured for SDN reconciliation
- **Node.js** 26 LTS+ — only required when modifying or rebuilding the frontend in `ui/`

### Linux Compute Hosts (`latticeve-agent`)
- **Linux (`amd64` / `arm64`) with KVM** (`/dev/kvm` enabled)
- **QEMU / KVM & libvirt:** `qemu-kvm`, `qemu-img`, `libvirtd` (`qemu:///system`), and `virsh`
- **Cloud-init ISO tool:** `xorriso`, `genisoimage`, or `mkisofs` (used to build NoCloud `cidata.iso` disks)
- **Networking:** Open vSwitch (`ovs-vsctl`, `br-int`), `ovn-controller`, and `iproute2` (`ip`)
- **systemd:** `systemd-run` and `systemctl` (for Firecracker units and cgroup v2 VM metrics)
- **Firecracker (optional):** `firecracker`, a compatible Linux `vmlinux` kernel (see `LatticeVE-k3s-images`), and optional `jailer` for chroot/UID isolation
- **Shared Storage (optional, for HA):** NFSv4 client (`nfs-utils` / `nfs-common`) mounted at identical pool paths across hosts

---

## Quick Start (Local Development)

### 1. Initialize, Migrate, and Start the Controller

For a single-command bootstrap (database migration, optional host-agent CA initialization, optional starter `.env` file, and a one-time setup token):

```sh
export LATTICEVE_DATABASE_URL="postgres://latticeve:password@127.0.0.1:5432/latticeve?sslmode=disable"
export LATTICEVE_LISTEN="127.0.0.1:8080"

go run ./cmd/latticeve init --agent-ca-dir /etc/latticeve/pki --env-file ./controller.env
go run ./cmd/latticeve serve
```

Or run `go run ./cmd/latticeve migrate` and `go run ./cmd/latticeve serve` separately. `migrate` initializes the `latticeve` schema and seeds default global instance types (`small`, `medium`, `large`) and network profiles (`default-routed`, `default-l2`).

### 2. First-Time Local Administrator & Guided Setup

Create the initial local system administrator on the controller shell (prompts for a 12–128 character password, or accepts `--password-stdin` / `--password-file` and `--must-change-password`):

```sh
go run ./cmd/latticeve create-admin --username admin
```

Open `http://127.0.0.1:8080/`, sign in with your new local administrator account (or use an OAuth2 access token if an external provider is already configured), and then open `http://127.0.0.1:8080/#/setup` (or click **Open Setup Wizard** on the Overview) to walk through workspace creation, host enrollment, storage pools, networking, and your first boot image.

To use a one-time browser setup code instead of `create-admin`, run `latticeve setup-token` and complete setup from **Set up LatticeVE → Use a one-time setup code**. Installations bootstrapped through that setup flow can use `latticeve login-token` for break-glass CLI sign-ins on loopback (or when `LATTICEVE_LOCAL_ADMIN=true`):

```sh
go run ./cmd/latticeve login-token
```

> **Note:** Loopback listeners enable local administrator sign-in by default. Remote listeners require TLS 1.3 (`LATTICEVE_TLS_CERT_FILE` / `LATTICEVE_TLS_KEY_FILE`) and either OAuth2/OIDC or `LATTICEVE_LOCAL_ADMIN=true`. See [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md).

---

## Infrastructure as Code (Terraform)

Use the companion [terraform-provider-latticeve](https://github.com/LatticeVE/terraform-provider-latticeve) with Terraform or OpenTofu to manage accounts, projects, zones, hosts, storage pools, templates, offerings, VMs, networking, volumes, and k3s clusters through the `/api/v1` control plane. See the [Terraform provider documentation](https://latticeve.com/docs/references/terraform/) for provider configuration, examples, resource coverage, and current API limitations.

```hcl
provider "latticeve" {
  endpoint = "http://127.0.0.1:8080"
  api_key  = var.latticeve_api_key
}
```

The provider reads `LATTICEVE_ENDPOINT`, `LATTICEVE_API_KEY`, and `LATTICEVE_INSECURE` from the environment when arguments are omitted.

For production packaging, TLS/mTLS, PostgreSQL, shared storage, and active/passive controller HA, see [docs/PRODUCTION_INSTALL.md](docs/PRODUCTION_INSTALL.md).

---

## Multi-Host Deployment

### 1. Initialize the Host-Agent CA

Generate the dedicated mTLS Certificate Authority once on the controller and distribute only `host-agent-ca.crt` (never the private key) to compute hosts:

```sh
go run ./cmd/latticeve agent-ca init /etc/latticeve/pki
```

Zero-downtime CA rotation is supported in-place via `latticeve agent-ca stage|promote|retire` (or `/api/v1/cluster/agent-ca/*`); enrolled agents automatically fetch `/api/agent/v1/ca-bundle` and renew onto the promoted CA. Stage the new CA first and wait for agents to refresh their trust bundle, then deploy the matching new `host-agent-ca.crt`/`host-agent-ca.key` files to the controller hosts (key mode `0600`) right before calling `promote`; wait for agents to renew onto the promoted CA before calling `retire`. Running controllers reload the CA files when the active fingerprint changes, and refuse to sign if the files do not match the active CA.

For homelab or private-LAN deployments that host OIDC providers, alert webhooks, or K3s image mirrors on RFC1918/CGNAT/internal addresses, set `LATTICEVE_ALLOW_PRIVATE_URLS=true` (or per-feature `LATTICEVE_ALLOW_PRIVATE_OIDC`, `LATTICEVE_ALLOW_PRIVATE_WEBHOOKS`, `LATTICEVE_ALLOW_PRIVATE_K3S_MANIFEST`). Loopback and cloud metadata addresses remain blocked.

### 2. Enroll and Run `latticeve-agent`

Register a host in a zone (via the UI or API) to obtain a short-lived enrollment token and controller certificate fingerprint, then run preflight checks and pull-based bootstrap on the Linux compute host (as root):

```sh
latticeve-agent doctor
latticeve-agent bootstrap \
  --controller https://controller.example.com:8443 \
  --token <one-time-token> \
  --controller-ca-fingerprint <controller-cert-sha256> \
  --storage-pool <pool-uuid>=/var/lib/latticeve/pools/shared-nfs \
  --ovn-bridge-mapping physnet1:br-ex
```

Bootstrap verifies the controller fingerprint, fetches the enrollment/agent CA material from the public enrollment CA endpoint, enrolls or reuses the host certificate, writes `/etc/latticeve/agent.env` (mode `0600`, no token retained), prepares storage directories, and enables `latticeve-agent.service`. Optional Firecracker runtime settings can be added to the environment file or via bootstrap flags:

```sh
export LATTICEVE_AGENT_VERSION="0.1.0"
# Optional Firecracker support:
# export LATTICEVE_FIRECRACKER_BIN="/usr/local/bin/firecracker"
# export LATTICEVE_FIRECRACKER_KERNEL="/var/lib/latticeve/vmlinux"
# export LATTICEVE_FIRECRACKER_JAILER_BIN="/usr/local/bin/jailer"
```

The agent requires `/dev/kvm` and `virsh` to transition from `discovered` to `enabled`, and automatically renews its client certificate when fewer than 30 days remain. The Setup Wizard shows live controller readiness (`GET /api/v1/setup/readiness`) and polls until the host and storage pool are green before enabling deployment.

---

## Configuration Reference

### Controller (`latticeve`)

| Variable | Required | Description |
| --- | --- | --- |
| `LATTICEVE_DATABASE_URL` | Yes | PostgreSQL connection string for a dedicated LatticeVE database. |
| `LATTICEVE_LISTEN` | No | Listen address (`host:port`), defaults to loopback. |
| `LATTICEVE_TLS_CERT_FILE` / `LATTICEVE_TLS_KEY_FILE` | Remote | TLS 1.3 certificate and key pair (required for non-loopback listeners). |
| `LATTICEVE_PUBLIC_URL` | No | External base URL advertised to k3s nodes for kubeconfig callbacks. |
| `LATTICEVE_LOCAL_ADMIN` | No | Set `true` to allow break-glass CLI login-token sign-in on non-loopback listeners. |
| `LATTICEVE_AGENT_CA_CERT_FILE` / `LATTICEVE_AGENT_CA_KEY_FILE` | Agents | Dedicated CA certificate and key used to issue/verify host-agent mTLS certs. |
| `LATTICEVE_TEMPLATE_STORE_DIR` | Images | Secondary Storage directory for verified raw/`ext4` templates, content-addressed Firecracker kernels (`kernels/<sha256>.vmlinux`), and installer ISOs (`isos/<isoID>.iso`). |
| `LATTICEVE_K3S_IMAGE_MANIFEST_URL` | No | Official multi-arch K3s image catalog index (`index.json`); defaults to `https://github.com/LatticeVE/LatticeVE-k3s-images/releases/latest/download/index.json`. Set to `off` to disable or an HTTPS mirror URL. |
| `LATTICEVE_K3S_IMAGE_SYNC_INTERVAL` | No | How often to refresh the official K3s image catalog cache (default `5m`). |
| `LATTICEVE_K3S_IMAGE_AUTO_IMPORT` | No | Auto-import mode for official K3s catalog entries: `off` (default — browse & import on demand), `matching-arch` (auto-import architectures with enabled hosts), or `all`. |
| `LATTICEVE_OVN_NB_DB` | SDN | OVN Northbound DB connection string (enables `ovn-nbctl` reconciler). |
| `LATTICEVE_CONTROLLER_ID` | No | Explicit holder ID for PostgreSQL-backed controller leader election. |
| `LATTICEVE_HOST_UNREACHABLE_AFTER` | No | Duration (`30s`–`1h`, default `3m`) before silent hosts become `unreachable`. |
| `LATTICEVE_AUTH_PROVIDERS_FILE` | No | JSON file defining static multi-issuer JWT/JWKS/OIDC auth providers. |
| `LATTICEVE_OAUTH2_*` | No | Legacy single-issuer introspection (`INTROSPECTION_URL`, `CLIENT_ID`, `CLIENT_SECRET`, `ISSUER`, `AUDIENCE`). |
| `LATTICEVE_SECRET_KEY` | Secrets | Required to encrypt stored VM cloud-init user data, K3s bootstrap data, OIDC client secrets, SMTP passwords, and Ceph storage-pool secrets at rest. Generate with `openssl rand -hex 32` or `latticeve init`. |

### Host Agent (`latticeve-agent`)

| Variable | Required | Description |
| --- | --- | --- |
| `LATTICEVE_CONTROLLER_URL` | Yes | Controller HTTPS URL (`https://host:port`). |
| `LATTICEVE_CONTROLLER_CA_FILE` | Yes | CA bundle used to verify the controller TLS certificate. |
| `LATTICEVE_AGENT_CA_CERT_FILE` | Yes | Cluster host-agent CA bundle path (updated automatically on CA rotation). |
| `LATTICEVE_AGENT_CERT_FILE` / `LATTICEVE_AGENT_KEY_FILE` | Yes | Host-bound mTLS client certificate and private key. |
| `LATTICEVE_AGENT_ENROLLMENT_TOKEN` | Enroll | One-time token issued by zone host join (`latticeve-agent enroll`). |
| `LATTICEVE_AGENT_VERSION` | Run | Reported agent version string. |
| `LATTICEVE_AGENT_STORAGE_POOLS` | Compute | Comma-separated `<pool-uuid>=<abs-path>` Primary Storage pool mounts. |
| `LATTICEVE_AGENT_SECONDARY_STORAGE_DIR` | No | Optional read-only mount of the controller's Secondary Storage NFS export (zero-copy ISO attach from `<dir>/isos/<isoID>.iso`). |
| `LATTICEVE_AGENT_ISO_CACHE_DIR` | No | Local SHA-256 cache directory for mTLS-downloaded ISOs when Secondary Storage is not mounted locally (default `/var/lib/latticeve/iso-cache`). |
| `LATTICEVE_AGENT_HEARTBEAT_INTERVAL` | No | Heartbeat interval (`5s`–`1m`, default `30s`). |
| `LATTICEVE_AGENT_LIBVIRT_PROBE_TIMEOUT` | No | Timeout for the `virsh version` heartbeat probe (`1s`–`30s`, default `5s`). Transient failures preserve the last-known version for 2 consecutive heartbeats. |
| `LATTICEVE_FIRECRACKER_KERNEL` | No | Path to default fallback Firecracker kernel (`vmlinux` on `amd64`, `Image` on `arm64`; enables Firecracker runtime on host). Templates with a paired kernel are automatically fetched over mTLS and cached by SHA-256. |
| `LATTICEVE_FIRECRACKER_BIN` | No | Path to `firecracker` binary (defaults to `firecracker` in `PATH`). |
| `LATTICEVE_FIRECRACKER_JAILER_BIN` | No | Path to `jailer` binary (enables per-microVM chroot/UID/GID isolation). |
| `LATTICEVE_FIRECRACKER_CHROOT_BASE` | No | Base directory for Firecracker jailer chroots (default `/srv/jailer`). |

---

## Repository Layout

```text
.
├── api/          OpenAPI 3.1 contract (openapi.yaml)
├── cmd/          Entrypoints: latticeve (controller) and latticeve-agent (host agent)
├── docs/         Authentication, production install/HA, and deployment documentation
├── internal/     authn, authz, autoscale, catalog, controller, database, hostagent, jobs, k3s, networking, ovn, templates
├── scripts/      Test & verification helpers
└── ui/           SvelteKit 5 web console (embedded into controller binary via go:embed)
```

- **`LatticeVE-k3s-images`** — AlmaLinux 10 + Firecracker kernel and rootfs image builders.
- **`terraform-provider-latticeve`** — Terraform/OpenTofu provider for the `/api/v1` control plane ([documentation](https://latticeve.com/docs/references/terraform/)).

---

## API & Testing

- **HTTP Contract:** Full API specification is maintained in [api/openapi.yaml](api/openapi.yaml).
- **Go Unit Tests:**
  ```sh
  go test ./...
  ```
- **PostgreSQL Integration Tests** (uses an ephemeral local Docker PostgreSQL container):
  ```sh
  ./scripts/test-postgres-integration.sh
  ```
- **Live E2E Suite** (opt-in against a running controller + enabled host, gated by `LATTICEVE_E2E_CONFIRM=1`):
  ```sh
  LATTICEVE_E2E_CONFIRM=1 LATTICEVE_E2E_URL=https://192.168.1.190:8443 LATTICEVE_E2E_TOKEN=... ./scripts/test-live-e2e.sh
  ```
  Covers K3s cluster lifecycle, `/live-nodes` & `/pods`, cross-node workload + `metrics-server`, worker scaling, and instance/affinity/autoscale groups.
- **Frontend Typecheck & Production Build:**
  ```sh
  cd ui && npm run check && npm run build
  ```

---

 ## Status
 
 LatticeVE is under active pre-1.0 development and targets **fresh installations** (`migrate` creates and owns the `latticeve` schema). Do not point it at an existing unrelated database.

---

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
