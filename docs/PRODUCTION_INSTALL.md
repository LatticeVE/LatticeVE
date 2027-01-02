# Production Install and High Availability Guide

LatticeVE ships as a controller binary/package (`latticeve`), a pull-based host agent package (`latticeve-agent`), a PostgreSQL schema, and a small set of host prerequisites. The supported production deployment is the RPM/DEB packages with systemd (or the hardened Compose reference in `packaging/compose.yaml` for a single-node evaluation). There is no Helm chart requirement and the controller never needs SSH or root access to compute hosts.

## 1. Topology and Ports

- **Controller nodes:** 1 for simple installs; 2+ active/passive controllers for HA, all pointing at the same PostgreSQL database.
- **PostgreSQL:** dedicated database/role on PostgreSQL 16+ (19 recommended), private network only. Use TLS to the database in production.
- **Valkey (optional):** Valkey 8+ / `9.2.2` (or Redis-compatible, via `LATTICEVE_VALKEY_URL`), private network only. Used strictly as an ephemeral cache and Pub/Sub wakeup tier; use `valkeys://` with `LATTICEVE_VALKEY_CA_FILE` in production.
- **Compute hosts:** Linux `amd64`/`arm64` with `/dev/kvm`, QEMU, libvirt (`qemu:///system`), `virsh`, `qemu-img`, cloud-init ISO tooling (`xorriso`, `genisoimage`, or `mkisofs`), Open vSwitch + `ovn-controller`, `iproute2`, and systemd. Firecracker binaries/kernel are optional.
- **Inbound controller HTTPS (8443):** admins/UI/API and host-agent enrollment, heartbeats, and task polling. Host agents require TLS 1.3 and host-agent mTLS.
- **OVN:** northbound DB (`LATTICEVE_OVN_NB_DB`, typically `unix:/run/ovn/ovnnb_db.sock` on the controller or `ssl:...`) and OVN/OVS tunnel traffic (Geneve/UDP 6081) between compute hosts.
- **Firewall:** do not expose PostgreSQL or OVN DB ports publicly. Compute hosts need outbound HTTPS to the controller endpoint; the controller initiates no inbound connections to hosts.

## 2. Controller Install (systemd packages)

1. Install PostgreSQL and create the database/role with a strong password. Install OVN central if you are using LatticeVE SDN.

2. Install the controller package (`nfpm-controller.yaml` / `packaging/latticeve.service`) and either place existing TLS material under `/etc/latticeve/pki/` or let `latticeve init` generate a self-signed controller CA (`ca.crt`/`ca.key`), full-chain `server.crt`/`server.key`, and agent mTLS CA (`agent-ca/host-agent-ca.{crt,key}`):
   - `server.crt` / `server.key`: valid certificate/key for the controller TLS endpoint. The certificate chain is published through the public enrollment CA endpoint; its leaf SHA-256 fingerprint is returned by host join and shown by the Setup Wizard for agent pinning. Use a CA-issued certificate or a self-signed certificate with the controller DNS name/IP in the SAN.
   - Agent mTLS CA: create it once with `latticeve agent-ca init /etc/latticeve/pki/agent-ca` (or let `latticeve init --agent-ca-dir ...` create it). Distribute only `host-agent-ca.crt`; keep `host-agent-ca.key` mode `0600` on controllers.

3. Bootstrap the role/database (optional via `--admin-database-url`), schema, TLS/CA material, secrets, and environment file:

   ```sh
   export LATTICEVE_DATABASE_URL='postgres://latticeve:<url-encoded-password>@db.internal:5432/latticeve?sslmode=require'
   sudo -u latticeve latticeve init \
     --admin-database-url 'postgres://postgres:<admin-password>@db.internal:5432/postgres?sslmode=require' \
     --database-url "$LATTICEVE_DATABASE_URL" \
     --tls-dir /etc/latticeve/pki \
     --tls-san latticeve.example.com,10.0.10.10 \
     --agent-ca-dir /etc/latticeve/pki/agent-ca \
     --ovn-nb-db unix:/run/ovn/ovnnb_db.sock \
     --env-file /etc/latticeve/controller.env \
     --listen 0.0.0.0:8443 \
     --public-url https://latticeve.example.com:8443 \
     --skip-token
   ```

   `latticeve init` optionally creates the PostgreSQL role and database (without overwriting an existing role's password), runs migrations, initializes the controller TLS CA/server cert and agent CA if absent, generates `LATTICEVE_SECRET_KEY`, and writes `/etc/latticeve/controller.env` with mode `0600`. Verify preflight readiness before starting the service:

   ```sh
   sudo -u latticeve latticeve doctor --env-file /etc/latticeve/controller.env
   ```

   Ensure `/var/lib/latticeve/templates`, `/var/lib/latticeve/pools`, and CA files are owned appropriately by the `latticeve` service user (private keys must be mode `0600` and never world-readable). LatticeVE follows a two-tier **Primary vs Secondary Storage** model (similar to Apache CloudStack):

   - **Primary Storage** (`LATTICEVE_AGENT_STORAGE_POOLS` on compute hosts, e.g. NFS `/export/primary` or local SSD): holds live VM root disks, standalone data volumes, and snapshots.
   - **Secondary Storage** (`LATTICEVE_TEMPLATE_STORE_DIR` on the controller, default `/var/lib/latticeve/templates`, e.g. NFS `/export/secondary`): holds verified OS templates, K3s `firecracker_ext4` images, paired Firecracker kernels (`kernels/<sha256>.vmlinux`), and installer ISOs (`isos/<isoID>.iso`).

   For production, mount dedicated RAID, LVM, or NAS/NFS storage at `/var/lib/latticeve/templates` so raw VM images (up to 32 GiB each), installer ISOs, K3s `firecracker_ext4` rootfs images, and paired Firecracker kernels do not exhaust the controller's root disk. Because `latticeve.service` enables `ProtectSystem=strict` with `ReadWritePaths=/var/lib/latticeve /run/latticeve -/run/ovn`, mounting at `/var/lib/latticeve/templates` works out of the box; if you point `LATTICEVE_TEMPLATE_STORE_DIR` at another mount path (for example `/mnt/raid/templates`), add a systemd drop-in (`systemctl edit latticeve`) with `ReadWritePaths=/mnt/raid/templates`. If you do not set TLS files, the controller refuses non-loopback listeners; loopback-only development can omit TLS, but hosts cannot enroll over plain HTTP.

4. Enable the service and create the first local system administrator (sourcing `/etc/latticeve/controller.env` so `LATTICEVE_DATABASE_URL` is set):

   ```sh
   systemctl daemon-reload
   systemctl enable --now latticeve
   set -a && source /etc/latticeve/controller.env && set +a
   latticeve create-admin --username admin
   ```

   For unattended provisioning (e.g., Ansible), supply `--password-stdin` or `--password-file` together with `--must-change-password`. On an upgraded installation that already has a `system_admin` principal (for example, if the sign-in page shows only **OAuth2 access token** with `LATTICEVE_LOCAL_ADMIN=false` and no OIDC providers), pass `--allow-existing`; the username/password sign-in form appears immediately on refresh with no controller restart. Alternatively, run `latticeve setup-token` on a fresh database for a 10-minute browser setup code.

5. Open `https://latticeve.example.com:8443/` (or the loopback URL), sign in with your new local administrator (or an OAuth2 access token / configured OIDC provider), and open **Setup Wizard**. The wizard calls `GET /api/v1/setup/readiness` and blocks launch until required checks pass (database, `LATTICEVE_SECRET_KEY`, HTTPS listener, host-agent CA). OVN and template store are reported as warnings when absent.

6. Authentication: use OIDC (`LATTICEVE_AUTH_PROVIDERS_FILE` or dynamic OIDC providers) or managed local password accounts (**Settings → Local Users**, Argon2id with per-password unique salts, lockout, and server-side mandatory password change) for team access. `LATTICEVE_LOCAL_ADMIN=true` is intended for break-glass CLI login tokens on protected networks. See [AUTHENTICATION.md](AUTHENTICATION.md).

### TLS / Reverse Proxy Notes

The controller requires TLS 1.3 for remote listeners and validates host-agent client certificates itself. If you place a proxy in front of it:

- Use **TCP/L4 passthrough** (or a proxy that forwards client certificates and preserves mTLS) from the admin/UI and agent endpoint to the controller HTTPS port. TLS termination at an HTTP proxy without client-certificate forwarding breaks host-agent heartbeat/task authentication.
- The admin UI may sit behind a separate HTTP reverse proxy to a controller TLS listener only if proxy-to-controller TLS is validated; keep the direct agent endpoint on TLS 1.3.
- The public `/api/agent/v1/enrollment-ca` endpoint is unauthenticated by design and publishes only the controller certificate bundle/fingerprint and the active host-agent CA certificate, never private keys.

## 3. Compute Host Onboarding

1. Install `latticeve-agent` from the package and confirm prerequisites:

   ```sh
   sudo latticeve-agent doctor
   ```

   Resolve any failed checks (KVM access, libvirt, OVS/OVN, qemu-img, cloud-init tooling, storage paths, systemd).

2. In the UI/API, join the host to a zone (`POST /api/v1/zones/{zoneID}/hosts/join`) and create/register its storage pool. Join returns a one-time enrollment token and the controller certificate SHA-256 fingerprint (the Setup Wizard shows the exact bootstrap command).

3. On the host, run the pull-based bootstrap as root:

   ```sh
   sudo latticeve-agent bootstrap \
     --controller https://latticeve.example.com:8443 \
     --token <one-time-token> \
     --controller-ca-fingerprint <64-hex-controller-cert-sha256> \
     --storage-pool <pool-uuid>=/var/lib/latticeve/pools/default \
     --ovn-bridge-mapping physnet1:br-ex
   ```

   `bootstrap` verifies the controller certificate fingerprint, fetches the enrollment CA bundle, enrolls or reuses the host certificate, writes `/etc/latticeve/agent.env` with mode `0600` (no token retained), creates storage directories, and enables/starts `latticeve-agent.service`. Use `--skip-service`/`--skip-systemd` for inspection, or rerun idempotently after fixing a prerequisite.

4. Verify `systemctl status latticeve-agent` and return to the Setup Wizard. The wizard polls until the host reports `enabled` with KVM and a fresh heartbeat and the storage pool reports `enabled` with available capacity.

For NFSv4 shared primary pools, mount the primary export at the same absolute path on every host **before** bootstrap (for example `/export/primary` → `/mnt/latticeve-primary`) and pass `--storage-pool <pool-uuid>=/mnt/latticeve-primary`. Ceph pools require host CephX/libvirt secret configuration.

### Optional Secondary Storage NFS fast path for ISOs

If your Secondary Storage (`/export/secondary`) is on NFS, you can optionally mount it **read-only** on compute hosts (for example at `/mnt/latticeve-secondary`) and set `LATTICEVE_AGENT_SECONDARY_STORAGE_DIR=/mnt/latticeve-secondary` in `/etc/latticeve/agent.env`. When configured, KVM instances booting from an ISO attach `<dir>/isos/<isoID>.iso` directly with zero local disk copy. If omitted, `latticeve-agent` automatically downloads verified ISOs from the controller over mTLS (`GET /api/agent/v1/isos/{isoID}/raw`) and caches them by SHA-256 under `LATTICEVE_AGENT_ISO_CACHE_DIR` (default `/var/lib/latticeve/iso-cache`).

## 4. Storage, Volumes, and Snapshots

- **Volumes:** online volume attach/detach/resize is supported for running KVM instances and runs asynchronously through host storage jobs (`attaching`, `detaching`, `resizing`). Stopped-instance changes apply synchronously and materialize on next start. Firecracker online detach/resize are rejected clearly; stop the microVM first. Running Firecracker attach works without jailer only.
- **Volume snapshots and clones:** snapshots copy the volume artifact under the pool's project snapshot directory. Running VMs are paused for the copy. `POST /api/v1/projects/{projectID}/volumes` with `source_snapshot_id` clones a ready snapshot on the same zone/storage pool (target size may grow).
- **VM snapshots:** snapshots capture the root disk and every attached data volume. Running VMs are paused; `quiesce=true` freezes guest filesystems on KVM. `include_memory=true` is unsupported. Revert requires the same attached volume set; running KVM VMs are stopped and restarted after restore, while Firecracker VMs must be stopped. Snapshot jobs are constrained by the VM active-job fence.
- **HA storage:** shared NFSv4 (or equivalent shared pool path) is required for workloads that must run on another host. Local pools remain tied to their host; snapshot/clone jobs are pinned to a host that maps the pool.

## 5. High Availability (Controller + Compute)

### Controllers (active/passive)

Run two or more controller nodes with identical configuration and the same PostgreSQL database:

1. Install/migrate once (`latticeve init` / `latticeve migrate` on one node), then deploy the same `controller.env`, TLS cert/key, and agent CA cert/key to every controller. All nodes must share the same `LATTICEVE_SECRET_KEY` and agent CA key material.
2. Point `LATTICEVE_TEMPLATE_STORE_DIR` at shared storage (for example NFS) so template uploads/URL imports/artifact downloads are visible to whichever controller is leader and serves host requests. Only the elected leader runs background reconcilers and the template import loop; PostgreSQL leader election (`LATTICEVE_CONTROLLER_ID`) makes this safe.
   - **Shared cache & wakeups (optional):** Set `LATTICEVE_VALKEY_URL` (accepts `valkey://`, `valkeys://`, `redis://`, `rediss://`) to share K3s live-node inspection cache, distributed rate limiting, cross-replica long-poll agent task wakeups, and ephemeral VM telemetry across controller replicas. When unset, each controller automatically falls back to a bounded in-process memory store.
3. Expose the controllers behind a single L4/VIP or TCP health-checked load balancer on 8443, using `/healthz` (liveness) and `/readyz` (database readiness). Host agents are configured with that single `--controller` HTTPS endpoint and retry through failover.
   - **Console WebSocket stickiness (`ConsoleHub`):** VNC/serial console tickets and host-agent console WebSocket channels are held in process-local memory on the controller instance that issued the ticket. Route all traffic to one active controller (active/passive `backup` backend) or enable source-IP stickiness so browser WebSockets and host-agent console WebSockets land on the same controller.

   **HAProxy L4 passthrough example (active/passive with TLS passthrough):**

   ```haproxy
   frontend latticeve_https
     bind *:8443
     mode tcp
     default_backend latticeve_controllers

   backend latticeve_controllers
     mode tcp
     balance source
     option httpchk GET /readyz
     http-check expect status 204
     server ctrl1 10.0.10.11:8443 check check-ssl verify required ca-file /etc/latticeve/pki/ca.crt
     server ctrl2 10.0.10.12:8443 check check-ssl verify required ca-file /etc/latticeve/pki/ca.crt backup
   ```

   **NGINX `stream` L4 passthrough example:**

   ```nginx
   stream {
     upstream latticeve_controllers {
       hash $remote_addr consistent;
       server 10.0.10.11:8443 max_fails=3 fail_timeout=10s;
       server 10.0.10.12:8443 max_fails=3 fail_timeout=10s;
     }
     server {
       listen 8443;
       proxy_pass latticeve_controllers;
     }
   }
   ```

4. **OVN Central HA:** for production SDN HA, run a 3-node OVN Central RAFT cluster (`ovn-nb` and `ovn-sb`) with TLS (`ssl:...`) listeners, and point `LATTICEVE_OVN_NB_DB` at the comma-separated RAFT endpoints (`ssl:10.0.10.11:6641,ssl:10.0.10.12:6641,ssl:10.0.10.13:6641`).
5. **Host-agent CA rotation:** rotate the agent mTLS CA without downtime:
   - `latticeve agent-ca stage <new-ca.crt>`
   - Wait for enrolled agents to refresh their trust bundle (`/api/agent/v1/ca-bundle`).
   - Deploy the matching new `host-agent-ca.crt` and `host-agent-ca.key` files to every controller (same paths as `LATTICEVE_AGENT_CA_*`, key mode `0600`).
   - Immediately promote: `latticeve agent-ca promote <sha256>` (running controllers reload the CA files when the active fingerprint changes).
   - Wait for enrolled agents to renew their client certificates onto the promoted CA, then retire the old CA: `latticeve agent-ca retire <old-sha256>`.
   - For homelab/private-LAN deployments hosting OIDC IdPs, alert webhooks, or K3s image mirrors on RFC1918/ULA/CGNAT/internal addresses, set `LATTICEVE_ALLOW_PRIVATE_URLS=true` (or per-feature `LATTICEVE_ALLOW_PRIVATE_OIDC`, `LATTICEVE_ALLOW_PRIVATE_WEBHOOKS`, `LATTICEVE_ALLOW_PRIVATE_K3S_MANIFEST`). Loopback and cloud metadata addresses remain blocked.
6. **Secret key rotation & backup timeouts:**
   - **Secret key rotation (`LATTICEVE_SECRET_KEYS`):** `LATTICEVE_SECRET_KEY` is the active encryption key used for new writes. To rotate keys without downtime, move the previous key into the comma-separated `LATTICEVE_SECRET_KEYS` list so existing stored secrets remain readable during decryption (decryption fails closed if no configured key matches).
   - **Backup transfer timeout (`LATTICEVE_BACKUP_TRANSFER_TIMEOUT`):** On compute hosts, set `LATTICEVE_BACKUP_TRANSFER_TIMEOUT` (duration, default `2h`, minimum `10s`) to tune host-agent S3/NFS off-cluster backup and restore transfer timeouts.
7. **PostgreSQL HA and Backup/Restore:** PostgreSQL itself must be HA (managed service, synchronous/async replica with automated failover, or Patroni-style cluster). Back up:
   - PostgreSQL database (`pg_dump -Fc latticeve > latticeve.dump`),
   - `LATTICEVE_TEMPLATE_STORE_DIR`,
   - `/etc/latticeve/controller.env` and `/etc/latticeve/pki/` (TLS keys and host-agent CA cert/key).
8. Keep firewall rules tight: only load balancer/admin networks reach controller 8443; only controllers reach PostgreSQL; only compute hosts exchange OVN tunnel traffic.

### Compute hosts and failover behavior

- Use shared storage (NFSv4/Ceph) mounted at identical paths on all hosts if VMs must be recoverable across host loss. Local storage remains host-bound.
- Host failures are detected by missed heartbeats and controller reconciliation (`LATTICEVE_HOST_UNREACHABLE_AFTER`, default `3m`; `LATTICEVE_HA_FAILOVER_DELAY`, default `5m`). Jobs are fenced by host certificate fingerprints and leases; controls never SSH to hosts.
- Host agents auto-derive their self-fencing timeout from the controller's `failover_delay_seconds` (minus a 30s safety margin, default `4m30s`) and only fence shared-storage VMs that have another healthy host in the zone (`fencible_vm_ids`). Leave `LATTICEVE_AGENT_SELF_FENCE_AFTER` unset unless overriding it (set `0` to disable).
- Each heartbeat reports actually running local VM IDs (`running_vm_ids`). After a short grace window, VMs recorded as `running` with no active job or migration that are absent from the enabled host's report transition to `stopped`.
- Provider/CI reproducibility: packages include systemd units and tmpfiles; no Helm deployment is required.

## 6. In-Place Package Upgrades (RPM/DEB & systemd)

Upgrade controllers before host agents, and always run `latticeve migrate` before restarting `latticeve` (`serve` refuses to start against an unmigrated schema):

1. Back up PostgreSQL, `/etc/latticeve/controller.env`, and `/etc/latticeve/pki/`:

   ```sh
   set -a && source /etc/latticeve/controller.env && set +a
   pg_dump -Fc "$LATTICEVE_DATABASE_URL" > /tmp/latticeve-pre-upgrade.dump
   cp -a /etc/latticeve/controller.env /etc/latticeve/pki /tmp/
   ```

2. Upgrade the controller package (`rpm -Uvh latticeve-*.rpm` on RPM hosts or `dpkg -i latticeve_*.deb` on DEB hosts).
3. Source `/etc/latticeve/controller.env` and run migrations:

   ```sh
   set -a && source /etc/latticeve/controller.env && set +a
   latticeve migrate
   ```

4. Restart the controller and confirm readiness returns `204`:

   ```sh
   systemctl restart latticeve
   curl -fsS -o /dev/null -w "%{http_code}\n" https://127.0.0.1:8443/readyz
   ```

5. Upgrade `latticeve-agent` on each compute host (`rpm -Uvh latticeve-agent-*.rpm` or `dpkg -i latticeve-agent_*.deb`), restart if needed, and verify `systemctl is-active latticeve-agent` plus fresh heartbeats reporting `state: enabled` and the updated `agent_version`.

## 7. Hardened Compose Reference (single node)

For a containerized single-node install (not an HA topology), use `packaging/compose.yaml`:

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export VALKEY_PASSWORD="$(openssl rand -hex 24)"
export LATTICEVE_SECRET_KEY="$(openssl rand -hex 32)"
export LATTICEVE_PUBLIC_URL="https://latticeve.example.com:8443"
mkdir -p config pki
install -m 0644 /path/to/server.crt config/server.crt
install -m 0600 /path/to/server.key config/server.key
chown 10001:10001 config/server.key
docker compose -f packaging/compose.yaml run --rm controller init \
  --agent-ca-dir /var/lib/latticeve/pki/agent-ca
docker compose -f packaging/compose.yaml up -d
```

The reference runs `postgres:19` and `valkey/valkey:9.2.2` (ephemeral cache with `--save "" --appendonly no`) alongside the controller container, requires non-empty PostgreSQL and Valkey passwords, does not publish PostgreSQL or Valkey ports, binds the controller HTTPS port to loopback by default (`LATTICEVE_BIND_ADDRESS`/`LATTICEVE_HTTPS_PORT`), runs the controller and Valkey read-only with all capabilities dropped and `no-new-privileges`, and persists `/var/lib/latticeve` plus the generated agent CA volume. Run migrations/init before normal startup, and use `latticeve setup-token` inside the controller container for the initial administrator code. For production HA, prefer the package/systemd deployment with external PostgreSQL and shared template storage.

## 8. Verification Checklist

- `latticeve doctor --env-file /etc/latticeve/controller.env` reports zero `fail` checks on every controller.
- `GET /readyz` returns 204 on every controller; `/healthz` returns 204.
- `GET /api/v1/setup/readiness` (system admin) reports required checks green; OVN/template-store warnings acknowledged or resolved.
- Each host shows `enabled`, KVM available, fresh heartbeat; each storage pool shows `enabled` with nonzero available bytes.
- `GET /api/agent/v1/enrollment-ca` is reachable over HTTPS and returns matching `controller_ca_sha256` for the served certificate chain.
- Template URL imports reach `ready` (or show a bounded `import_error` without exposing presigned query strings).
- Existing tests: `go test ./...`, `go vet ./...`, `go test -race ./...`, UI `npm run check && npm run build`.
