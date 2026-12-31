# LatticeVE Observability (Prometheus & Grafana)

## 1. Enable Prometheus Scraping on the Controller

Set a dedicated bearer token on the LatticeVE controller (or scrape using a `system_admin` API key):

```bash
export LATTICEVE_METRICS_TOKEN="$(openssl rand -hex 24)"
```

`GET /metrics` exposes Prometheus text exposition metrics covering:

- **Controller & Jobs**: `latticeve_up`, `latticeve_build_info`, `latticeve_jobs_total{status}`, `latticeve_alerts_open{severity}`
- **Host Agents & Storage Pools**: `latticeve_hosts_total{state}`, `latticeve_host_cpus_total`, `latticeve_host_memory_bytes_total`, `latticeve_host_cpu_percent`, `latticeve_host_memory_used_bytes`, `latticeve_host_load1`, `latticeve_host_heartbeat_age_seconds`, `latticeve_storage_pool_capacity_bytes`, `latticeve_storage_pool_reserved_bytes`
- **OVN SDN**: `latticeve_ovn_networks_total{state}`, `latticeve_ovn_load_balancers_total{state}`, `latticeve_ovn_security_groups_total{state}`, `latticeve_ovn_ports_total{state}`
- **VMs & K3s**: `latticeve_vms_total{runtime,state}`, `latticeve_vm_cpu_percent`, `latticeve_vm_memory_used_bytes`, `latticeve_k3s_clusters_total{state}`

## 2. Prometheus & Grafana Files

- `prometheus.yml`: Scrape config targeting `/metrics` with bearer auth.
- `alerts.yml`: Prometheus alert rules for controller down, unreachable hosts, stale heartbeats, degraded K3s clusters, and OVN errors.
- `grafana/provisioning/`: Datasource & dashboard provisioning configs.
- `grafana/dashboards/latticeve-overview.json`: Prebuilt Grafana overview dashboard.

## 3. Built-in Alert Evaluator & Webhooks

The controller leader automatically evaluates:
- **Unreachable hosts** (`category=host`, `severity=critical`)
- **Project quota pressure** (`category=quota`, `warning` at >=85%, `critical` at >=95%)
- **Degraded K3s clusters** (`category=k3s`, `severity=critical`)

Configure signed JSON webhooks under **Cluster → SMTP & Alerts** in the Console (or via `/api/v1/cluster/alert-webhooks`).
