package observability

import (
	"fmt"
	"sort"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

func escapeLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// RenderPrometheus renders a point-in-time MetricsSnapshot in Prometheus text exposition format.
func RenderPrometheus(snap catalog.MetricsSnapshot, version, commit string) string {
	var b strings.Builder

	b.WriteString("# HELP latticeve_up Whether the LatticeVE controller metrics collector is healthy.\n")
	b.WriteString("# TYPE latticeve_up gauge\n")
	b.WriteString("latticeve_up 1\n")

	b.WriteString("# HELP latticeve_build_info Build metadata for the LatticeVE controller.\n")
	b.WriteString("# TYPE latticeve_build_info gauge\n")
	fmt.Fprintf(&b, "latticeve_build_info{version=\"%s\",commit=\"%s\"} 1\n", escapeLabel(version), escapeLabel(commit))

	b.WriteString("# HELP latticeve_jobs_total Controller jobs by status.\n")
	b.WriteString("# TYPE latticeve_jobs_total gauge\n")
	for _, k := range sortedKeys(snap.JobsByStatus) {
		fmt.Fprintf(&b, "latticeve_jobs_total{status=\"%s\"} %d\n", escapeLabel(k), snap.JobsByStatus[k])
	}

	b.WriteString("# HELP latticeve_alerts_open Open alerts by severity.\n")
	b.WriteString("# TYPE latticeve_alerts_open gauge\n")
	for _, k := range sortedKeys(snap.AlertsOpenBySev) {
		fmt.Fprintf(&b, "latticeve_alerts_open{severity=\"%s\"} %d\n", escapeLabel(k), snap.AlertsOpenBySev[k])
	}

	b.WriteString("# HELP latticeve_hosts_total Compute hosts by state.\n")
	b.WriteString("# TYPE latticeve_hosts_total gauge\n")
	for _, k := range sortedKeys(snap.HostsByState) {
		fmt.Fprintf(&b, "latticeve_hosts_total{state=\"%s\"} %d\n", escapeLabel(k), snap.HostsByState[k])
	}

	if len(snap.HostSamples) > 0 {
		b.WriteString("# HELP latticeve_host_cpus_total Reported CPU count per compute host.\n")
		b.WriteString("# TYPE latticeve_host_cpus_total gauge\n")
		for _, h := range snap.HostSamples {
			fmt.Fprintf(&b, "latticeve_host_cpus_total{host=\"%s\",zone=\"%s\",state=\"%s\"} %d\n",
				escapeLabel(h.Name), escapeLabel(h.ZoneID), escapeLabel(h.State), h.CPUs)
		}
		b.WriteString("# HELP latticeve_host_memory_bytes_total Reported memory bytes per compute host.\n")
		b.WriteString("# TYPE latticeve_host_memory_bytes_total gauge\n")
		for _, h := range snap.HostSamples {
			fmt.Fprintf(&b, "latticeve_host_memory_bytes_total{host=\"%s\",zone=\"%s\",state=\"%s\"} %d\n",
				escapeLabel(h.Name), escapeLabel(h.ZoneID), escapeLabel(h.State), h.MemoryBytes)
		}
		b.WriteString("# HELP latticeve_host_cpu_percent Reported host CPU utilization percentage.\n")
		b.WriteString("# TYPE latticeve_host_cpu_percent gauge\n")
		for _, h := range snap.HostSamples {
			fmt.Fprintf(&b, "latticeve_host_cpu_percent{host=\"%s\",zone=\"%s\",state=\"%s\"} %.2f\n",
				escapeLabel(h.Name), escapeLabel(h.ZoneID), escapeLabel(h.State), h.CPUPercent)
		}
		b.WriteString("# HELP latticeve_host_memory_used_bytes Reported host memory used in bytes.\n")
		b.WriteString("# TYPE latticeve_host_memory_used_bytes gauge\n")
		for _, h := range snap.HostSamples {
			fmt.Fprintf(&b, "latticeve_host_memory_used_bytes{host=\"%s\",zone=\"%s\",state=\"%s\"} %d\n",
				escapeLabel(h.Name), escapeLabel(h.ZoneID), escapeLabel(h.State), h.MemoryUsedBytes)
		}
		b.WriteString("# HELP latticeve_host_load1 Reported 1-minute load average per compute host.\n")
		b.WriteString("# TYPE latticeve_host_load1 gauge\n")
		for _, h := range snap.HostSamples {
			fmt.Fprintf(&b, "latticeve_host_load1{host=\"%s\",zone=\"%s\",state=\"%s\"} %.2f\n",
				escapeLabel(h.Name), escapeLabel(h.ZoneID), escapeLabel(h.State), h.Load1m)
		}
		b.WriteString("# HELP latticeve_host_heartbeat_age_seconds Seconds since last host heartbeat (-1 if never).\n")
		b.WriteString("# TYPE latticeve_host_heartbeat_age_seconds gauge\n")
		for _, h := range snap.HostSamples {
			fmt.Fprintf(&b, "latticeve_host_heartbeat_age_seconds{host=\"%s\",zone=\"%s\",state=\"%s\"} %.3f\n",
				escapeLabel(h.Name), escapeLabel(h.ZoneID), escapeLabel(h.State), h.HeartbeatAgeSeconds)
		}
	}

	if len(snap.StoragePools) > 0 {
		b.WriteString("# HELP latticeve_storage_pool_capacity_bytes Storage pool capacity in bytes.\n")
		b.WriteString("# TYPE latticeve_storage_pool_capacity_bytes gauge\n")
		for _, p := range snap.StoragePools {
			fmt.Fprintf(&b, "latticeve_storage_pool_capacity_bytes{pool=\"%s\",zone=\"%s\",state=\"%s\"} %d\n",
				escapeLabel(p.Name), escapeLabel(p.ZoneID), escapeLabel(p.State), p.CapacityBytes)
		}
		b.WriteString("# HELP latticeve_storage_pool_reserved_bytes Storage pool reserved bytes.\n")
		b.WriteString("# TYPE latticeve_storage_pool_reserved_bytes gauge\n")
		for _, p := range snap.StoragePools {
			fmt.Fprintf(&b, "latticeve_storage_pool_reserved_bytes{pool=\"%s\",zone=\"%s\",state=\"%s\"} %d\n",
				escapeLabel(p.Name), escapeLabel(p.ZoneID), escapeLabel(p.State), p.ReservedBytes)
		}
	}

	b.WriteString("# HELP latticeve_ovn_networks_total OVN logical networks by state.\n")
	b.WriteString("# TYPE latticeve_ovn_networks_total gauge\n")
	for _, k := range sortedKeys(snap.OVNNetworksByState) {
		fmt.Fprintf(&b, "latticeve_ovn_networks_total{state=\"%s\"} %d\n", escapeLabel(k), snap.OVNNetworksByState[k])
	}

	b.WriteString("# HELP latticeve_ovn_load_balancers_total OVN load balancers by state.\n")
	b.WriteString("# TYPE latticeve_ovn_load_balancers_total gauge\n")
	for _, k := range sortedKeys(snap.OVNLBsByState) {
		fmt.Fprintf(&b, "latticeve_ovn_load_balancers_total{state=\"%s\"} %d\n", escapeLabel(k), snap.OVNLBsByState[k])
	}

	b.WriteString("# HELP latticeve_ovn_security_groups_total OVN security groups by state.\n")
	b.WriteString("# TYPE latticeve_ovn_security_groups_total gauge\n")
	for _, k := range sortedKeys(snap.OVNSGsByState) {
		fmt.Fprintf(&b, "latticeve_ovn_security_groups_total{state=\"%s\"} %d\n", escapeLabel(k), snap.OVNSGsByState[k])
	}

	b.WriteString("# HELP latticeve_ovn_ports_total OVN logical switch ports by state.\n")
	b.WriteString("# TYPE latticeve_ovn_ports_total gauge\n")
	for _, k := range sortedKeys(snap.OVNPortsByState) {
		fmt.Fprintf(&b, "latticeve_ovn_ports_total{state=\"%s\"} %d\n", escapeLabel(k), snap.OVNPortsByState[k])
	}

	b.WriteString("# HELP latticeve_vms_total Virtual machines by runtime and state.\n")
	b.WriteString("# TYPE latticeve_vms_total gauge\n")
	for _, k := range sortedKeys(snap.VMsByRuntimeState) {
		parts := strings.SplitN(k, "\x00", 2)
		rt, st := parts[0], ""
		if len(parts) == 2 {
			st = parts[1]
		}
		fmt.Fprintf(&b, "latticeve_vms_total{runtime=\"%s\",state=\"%s\"} %d\n",
			escapeLabel(rt), escapeLabel(st), snap.VMsByRuntimeState[k])
	}

	if len(snap.VMSamples) > 0 {
		b.WriteString("# HELP latticeve_vm_cpu_percent Latest reported CPU utilization percent per running VM.\n")
		b.WriteString("# TYPE latticeve_vm_cpu_percent gauge\n")
		for _, v := range snap.VMSamples {
			fmt.Fprintf(&b, "latticeve_vm_cpu_percent{vm_id=\"%s\",vm_name=\"%s\",project_id=\"%s\"} %.2f\n",
				escapeLabel(v.ID), escapeLabel(v.Name), escapeLabel(v.ProjectID), v.CPUPercent)
		}
		b.WriteString("# HELP latticeve_vm_memory_used_bytes Latest reported memory usage in bytes per running VM.\n")
		b.WriteString("# TYPE latticeve_vm_memory_used_bytes gauge\n")
		for _, v := range snap.VMSamples {
			fmt.Fprintf(&b, "latticeve_vm_memory_used_bytes{vm_id=\"%s\",vm_name=\"%s\",project_id=\"%s\"} %d\n",
				escapeLabel(v.ID), escapeLabel(v.Name), escapeLabel(v.ProjectID), v.MemoryUsedBytes)
		}
	}

	b.WriteString("# HELP latticeve_k3s_clusters_total K3s clusters by state.\n")
	b.WriteString("# TYPE latticeve_k3s_clusters_total gauge\n")
	for _, k := range sortedKeys(snap.K3sByState) {
		fmt.Fprintf(&b, "latticeve_k3s_clusters_total{state=\"%s\"} %d\n", escapeLabel(k), snap.K3sByState[k])
	}

	return b.String()
}
