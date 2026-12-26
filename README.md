# LatticeVE

LatticeVE is an early-stage, fresh-install-only private cloud control plane. The
initial target is a single controller, PostgreSQL, OVN networking and QEMU/KVM
hosts. The controller supports pull-based mTLS VM lifecycle execution on Linux
KVM/libvirt hosts, raw template import/distribution, storage capacity
tracking/reservation, OVN northbound reconciliation + public IP allocation
when `LATTICEVE_OVN_NB_DB` is configured, PostgreSQL-backed controller leader
election (`LATTICEVE_CONTROLLER_ID`), zero-downtime in-place host-agent CA
rotation (`agent-ca stage|promote|retire`), and k3s cluster lifecycle
orchestration.

## Controller foundation

Set `LATTICEVE_DATABASE_URL` to a PostgreSQL connection URL for a dedicated
development database and set `LATTICEVE_LISTEN` to a loopback address such as
`127.0.0.1:8080`. For a remotely reachable listener, also configure OAuth2
introspection and `LATTICEVE_TLS_CERT_FILE` / `LATTICEVE_TLS_KEY_FILE`; TLS 1.3
is required. Host enrollment also requires a dedicated CA configured with
`LATTICEVE_AGENT_CA_CERT_FILE` and `LATTICEVE_AGENT_CA_KEY_FILE`.

Generate the host-agent CA once for the installation with
`go run ./cmd/latticeve agent-ca init /etc/latticeve/pki`. Back up the private
key securely and reuse this CA when adding hosts or controllers; do not generate
a new CA for each node. Copy only `host-agent-ca.crt` to joining hosts.
Then run:

```sh
go run ./cmd/latticeve migrate
go run ./cmd/latticeve serve
```

On a registered Linux host, set `LATTICEVE_CONTROLLER_URL`,
`LATTICEVE_CONTROLLER_CA_FILE`, `LATTICEVE_AGENT_CA_CERT_FILE`,
`LATTICEVE_AGENT_ENROLLMENT_TOKEN`, `LATTICEVE_AGENT_CERT_FILE`, and
`LATTICEVE_AGENT_KEY_FILE` through a protected provisioning mechanism, then
run `go run ./cmd/latticeve-agent enroll`. Enrollment verifies the server and
issued host certificate and never overwrites existing credentials. After
enrollment, run `go run ./cmd/latticeve-agent` with
`LATTICEVE_AGENT_VERSION` set. The agent renews host certificates when fewer
than 30 days remain, using the current mTLS identity and installation CA;
the prior certificate remains valid until expiry. Heartbeats run every 30
seconds by default;
`LATTICEVE_AGENT_HEARTBEAT_INTERVAL` accepts durations from 5 seconds to
1 minute. The controller marks an enabled host unreachable after 3 minutes
without a heartbeat by default; `LATTICEVE_HOST_UNREACHABLE_AFTER` accepts
30 seconds to 1 hour and should be set to more than twice the agent interval.
The agent requires `/dev/kvm` and `virsh` for a host to become compute-enabled.
Configure `LATTICEVE_TEMPLATE_STORE_DIR` on the controller to enable raw
template uploads (`POST /api/v1/templates/{templateID}/import`) and agent
streaming downloads (`GET /api/agent/v1/templates/{templateID}/raw`). Configure
`LATTICEVE_AGENT_STORAGE_POOLS` (`<pool-uuid>=<abs-path>,...`) on the host
agent to report real filesystem capacity in heartbeats and run the mTLS VM task
worker (`create`, `start`, `stop`, `delete` via `qemu-img` and `virsh`).

`migrate` creates the `latticeve` schema and advances its versioned catalog
tables for zones, hosts, one-time enrollment tokens and agent certificate
identities, storage pools, templates, VM offerings, accounts,
projects, quotas, and durable VM operation jobs. System administrators can
create accounts; account administrators can create projects with transactional
quota limits. Jobs support idempotent
submission, bounded retries, worker leases, and fencing tokens; no worker
executes host actions yet. An executor-independent lease-renewing worker
runner exists for tests and adapter development, but is not started by the
controller because there is no trusted Linux host executor. Project-scoped VM creation validates offerings and
templates, reserves quotas, and atomically commits queued VM desired state with
its idempotent create job. Lifecycle jobs created under schema v12 bind to a
specific VM generation; successful completion commits both the job and VM state
under the current worker lease. Exhausted retries put the matching VM in
`error` without advancing its observed generation. Lifecycle operations remain
blocked on that VM until runtime ownership and state can be reconciled.
Older jobs are not automatically bound to a VM
generation. There is no host agent to launch guests yet.
The controller has an internal root-disk intent store for future provisioning.
It records a stable disk ID and placement under the current create-job lease so
retries cannot silently choose a different disk or host. It does not reserve
physical storage capacity, authorize host operations, or create or clean up files.
The host agent also has a read-only disk inspector for that future executor. It
compares a versioned ownership manifest with the disk intent, distinguishes
missing and partial artifacts from ownership conflicts. A bounded, read-only
QCOW2 header check rejects the wrong virtual size, backing-file references, and
unsupported image features. A passing header is not proof of image integrity or
that the disk is unattached.
The separate libvirt observer checks active system QEMU domains for local file
references, including backing chains and mirrors. No observed reference is not
proof that a disk is unattached: inventory can race with changes and does not
cover processes outside system libvirt. No cleanup path is enabled.
The agent has a per-disk advisory lock for cooperating operations on a trusted
local filesystem. Disk initialization uses it to publish ownership metadata
without replacing existing files. A directory left without ownership metadata
is not adopted on retry. No executor uses this initializer yet; the local lock
does not fence other hosts, non-cooperating processes, or already-running guests.
An internal helper can create a blank QCOW2 image in that directory using
`qemu-img`. It requires a read-only consistency check, then syncs the staged
image before publishing it without replacement. A separate internal helper
imports trusted, size- and SHA-256-pinned raw templates into standalone QCOW2
images through the same publication path. New disk intents snapshot the
verified template ID, raw byte size, and digest. Existing intents without a
snapshot are not automatically adopted. There is no template upload workflow
or VM executor using these helpers yet; neither helper adopts leftover images.
Networking catalog tables include network
offerings, explicit provider networks and bindings, tenant networks, durable
ports/IP allocations, and ordered security-group rules attached to ports.
Private dual-stack and public provider-network IP allocations (enforcing
`public_ipv4` project quotas) are transactional; configuring `LATTICEVE_OVN_NB_DB`
runs the `ovn-nbctl` desired-state reconciler for logical switches, zone routers,
localnet provider ports, port security, and port-group ACLs. The controller does not provision hosts or adopt any existing
application schema. The database user must be authorized to create a schema.
`serve` refuses a missing or unexpected schema version and exposes health and
readiness endpoints, authenticated project listing, account/project and
membership management, queued VM create/start/stop/delete intents and project-scoped job
status, zone catalog APIs, host and storage-pool inventory APIs, and VM template
and offering catalogs, plus project-scoped network creation and listing.
System administrators can configure network offerings and register provider
network mappings. Provider mappings remain disabled until their host bridge
mapping and external path are verified. Project operators can create desired
networks that remain pending until a networking reconciler is available.
System administrators can register a host and receive its short-lived,
one-time enrollment token atomically through the zone host join API. Only token
hashes are stored, CSRs are signature-checked, and the installation's dedicated
host-agent CA issues host-bound client certificates. Nodes joining an existing
installation trust that installation's CA; they do not create a separate CA.
The installation UUID and CA certificate fingerprint are persisted; controllers
must present the pinned CA to serve host-agent endpoints. In-place CA rotation
is supported via `latticeve agent-ca stage|promote|retire` and `/api/v1/cluster/agent-ca/*`,
with agents automatically fetching `/api/agent/v1/ca-bundle` and renewing
certificates onto the newly promoted CA. Hosts remain `discovered` until a verified mTLS heartbeat matches the
certificate fingerprint and host URI. Host CPU and memory start at zero and are
populated only by that authenticated heartbeat, not by admin-provided estimates.
Hosts without usable KVM/libvirt remain discovered; disabled and maintenance
hosts cannot be re-enabled by heartbeat.
The project list is filtered in PostgreSQL to the authenticated principal's
project/account/system roles. Zone creation and host registration are catalog
operations, not provisioning: a trusted agent heartbeat is required before a
host is enabled; storage pools remain unreachable
with no reported free capacity until verified by an agent. Template registration
leaves images `preparing`; an image import and verification workflow is still
needed before a template can be used. These endpoints require OAuth2
token introspection and system role bindings; without them they fail closed.
Without TLS credentials the listener remains loopback-only.

This is not a production release. There is no controller failover, OVN
reconciler, executable VM lifecycle, or k3s lifecycle. Hosts enroll with
one-time credentials and remain unschedulable until a trusted heartbeat
confirms Linux architecture, usable KVM, and libvirt.
Do not point this early-stage controller at an existing application database
or infrastructure installation.

OpenID Connect browser login (Authorization Code + PKCE `S256` with PostgreSQL-backed
`HttpOnly`/`SameSite=Lax` sessions and `X-CSRF-Token` protection), local JWT/JWKS
validation (`RS*`/`ES*`/`EdDSA`), and multi-issuer authentication via
`LATTICEVE_AUTH_PROVIDERS_FILE` are implemented alongside RFC 7662 introspection.
Schema v19 includes issuer/subject principals, scoped role bindings, one-time
host enrollment tokens, agent certificate identities, immutable membership audit
logs, host storage pool capacity tracking, VM placement/reservation state,
OIDC auth states / browser sessions, OVN reconciliation / public IP state,
controller leader leases, installation CA rotation state, and k3s clusters/nodes. Account and project administrators can manage
members through scope-checked APIs; the zone catalog enforces system roles
using introspected OAuth2 access tokens. See
[docs/AUTHENTICATION.md](docs/AUTHENTICATION.md).

The implemented HTTP contract is in [api/openapi.yaml](api/openapi.yaml). It
describes only existing routes and reflects the current loopback-only,
pre-production security boundary.

## PostgreSQL Integration Test

The migration integration test uses only a disposable database. With a local
Docker-compatible engine running, run:

```sh
./scripts/test-postgres-integration.sh
```

The script uses the selected Docker CLI context, requires its endpoint to be a
local Unix socket, publishes PostgreSQL on an ephemeral loopback port, and
removes its temporary container on exit. It does not depend on Colima or a
persistent database volume.
