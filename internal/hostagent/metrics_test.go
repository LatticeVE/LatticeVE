package hostagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeDomstatsRunner struct {
	out []byte
}

func (f fakeDomstatsRunner) Run(context.Context, ...string) ([]byte, error) {
	return f.out, nil
}

func TestVMMetricsCollectorLibvirtAndCgroup(t *testing.T) {
	vm1 := "00000000-0000-4000-8000-000000000101"
	vm2 := "00000000-0000-4000-8000-000000000102"

	cgroupRoot := t.TempDir()
	fcDir := filepath.Join(cgroupRoot, "latticeve-fc-"+vm2+".service")
	if err := os.MkdirAll(fcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fcDir, "cpu.stat"), []byte("usage_usec 1000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fcDir, "memory.current"), []byte("268435456\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1000, 0)
	domOut := []byte("Domain: 'latticeve-" + vm1 + "'\n  cpu.time=2000000000\n  vcpu.current=2\n  balloon.rss=131072\n  balloon.current=524288\n")
	collector := &VMMetricsCollector{
		LibvirtRunner: fakeDomstatsRunner{out: domOut},
		CgroupRoot:    cgroupRoot,
		Now:           func() time.Time { return now },
	}

	first := collector.Collect(context.Background())
	if len(first) != 2 {
		t.Fatalf("first samples = %d, want 2", len(first))
	}

	// Advance 10s; vm1 uses 10s CPU across 2 vCPUs = 50% CPU; vm2 uses 5s CPU across 1 vCPU = 50% CPU.
	now = now.Add(10 * time.Second)
	collector.LibvirtRunner = fakeDomstatsRunner{
		out: []byte("Domain: 'latticeve-" + vm1 + "'\n  cpu.time=12000000000\n  vcpu.current=2\n  balloon.rss=131072\n  balloon.current=524288\n"),
	}
	if err := os.WriteFile(filepath.Join(fcDir, "cpu.stat"), []byte("usage_usec 6000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	second := collector.Collect(context.Background())
	byID := make(map[string]float64, len(second))
	memByID := make(map[string]int64, len(second))
	for _, r := range second {
		byID[r.VMID] = r.CPUPercent
		memByID[r.VMID] = r.MemoryUsedBytes
	}
	if byID[vm1] < 49.9 || byID[vm1] > 50.1 || memByID[vm1] != 131072*1024 {
		t.Fatalf("vm1 metrics = cpu %.2f mem %d", byID[vm1], memByID[vm1])
	}
	if byID[vm2] < 49.9 || byID[vm2] > 50.1 || memByID[vm2] != 268435456 {
		t.Fatalf("vm2 metrics = cpu %.2f mem %d", byID[vm2], memByID[vm2])
	}
}
