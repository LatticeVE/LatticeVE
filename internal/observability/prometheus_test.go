package observability

import (
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestRenderPrometheus(t *testing.T) {
	snap := catalog.MetricsSnapshot{
		JobsByStatus:       map[string]int{"queued": 2, "succeeded": 10},
		AlertsOpenBySev:    map[string]int{"critical": 1},
		HostsByState:       map[string]int{"enabled": 2},
		HostSamples:        []catalog.HostMetricSample{{Name: "host-1", ZoneID: "z1", State: "enabled", CPUs: 16, MemoryBytes: 64 << 30, CPUPercent: 23.5, MemoryUsedBytes: 16 << 30, Load1m: 1.75, HeartbeatAgeSeconds: 4.5}},
		StoragePools:       []catalog.StoragePoolMetricSample{{Name: "shared", ZoneID: "z1", State: "enabled", CapacityBytes: 100 << 30, ReservedBytes: 20 << 30}},
		OVNNetworksByState: map[string]int{"ready": 3},
		OVNLBsByState:      map[string]int{"ready": 1},
		OVNSGsByState:      map[string]int{"ready": 2},
		OVNPortsByState:    map[string]int{"ready": 5},
		VMsByRuntimeState:  map[string]int{"firecracker\x00running": 4},
		VMSamples:          []catalog.VMMetricSample{{ID: "vm1", Name: "web\"1", ProjectID: "p1", CPUPercent: 12.34, MemoryUsedBytes: 512 << 20}},
		K3sByState:         map[string]int{"ready": 1},
	}

	out := RenderPrometheus(snap, "0.1.9", "deadbeef")
	for _, want := range []string{
		`latticeve_up 1`,
		`latticeve_build_info{version="0.1.9",commit="deadbeef"} 1`,
		`latticeve_jobs_total{status="queued"} 2`,
		`latticeve_alerts_open{severity="critical"} 1`,
		`latticeve_host_cpus_total{host="host-1",zone="z1",state="enabled"} 16`,
		`latticeve_host_cpu_percent{host="host-1",zone="z1",state="enabled"} 23.50`,
		`latticeve_host_memory_used_bytes{host="host-1",zone="z1",state="enabled"} 17179869184`,
		`latticeve_host_load1{host="host-1",zone="z1",state="enabled"} 1.75`,
		`latticeve_storage_pool_reserved_bytes{pool="shared",zone="z1",state="enabled"} 21474836480`,
		`latticeve_ovn_networks_total{state="ready"} 3`,
		`latticeve_vms_total{runtime="firecracker",state="running"} 4`,
		`latticeve_vm_cpu_percent{vm_id="vm1",vm_name="web\"1",project_id="p1"} 12.34`,
		`latticeve_k3s_clusters_total{state="ready"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in prometheus output:\n%s", want, out)
		}
	}
}
