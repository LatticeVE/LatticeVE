//go:build linux || darwin

package hostagent

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestParseAndProbeStoragePools(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	id1 := "00000000-0000-4000-8000-000000000010"
	id2 := "00000000-0000-4000-8000-000000000011"

	pools, err := ParseStoragePools(id1 + "=" + dir + "," + id2 + "=" + missing)
	if err != nil || len(pools) != 2 {
		t.Fatalf("ParseStoragePools: %#v err=%v", pools, err)
	}
	reports := ProbeStoragePools(pools)
	if len(reports) != 2 {
		t.Fatalf("reports len = %d", len(reports))
	}
	if !reports[0].Reachable || reports[0].CapacityBytes <= 0 || reports[0].AvailableBytes > reports[0].CapacityBytes {
		t.Fatalf("reachable pool report invalid: %#v", reports[0])
	}
	if reports[1].Reachable || reports[1].AvailableBytes != 0 {
		t.Fatalf("missing pool report should be unreachable: %#v", reports[1])
	}

	for _, bad := range []string{
		"not-a-uuid=" + dir,
		id1 + "=relative/path",
		id1 + "=" + dir + "," + id1 + "=" + dir,
		id1,
	} {
		if _, err := ParseStoragePools(bad); err == nil {
			t.Errorf("accepted invalid storage pool spec %q", bad)
		}
	}
}

func TestStoragePoolProberTimeoutAndNoGoroutineLeak(t *testing.T) {
	id := "00000000-0000-4000-8000-000000000010"
	pools := []ConfiguredStoragePool{{PoolID: id, LocalPath: t.TempDir()}}

	block := make(chan struct{})
	var calls atomic.Int32
	prober := NewStoragePoolProber()
	prober.probeFn = func(p ConfiguredStoragePool) catalog.HostStoragePoolReport {
		calls.Add(1)
		<-block
		return catalog.HostStoragePoolReport{
			PoolID:         p.PoolID,
			LocalPath:      p.LocalPath,
			CapacityBytes:  1024,
			AvailableBytes: 512,
			Reachable:      true,
		}
	}

	probeWithTimeout := func(timeout time.Duration) []catalog.HostStoragePoolReport {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return prober.Probe(ctx, pools)
	}

	// Attempts 1 and 2 time out below threshold: omit report, do not leak goroutines.
	if reports := probeWithTimeout(20 * time.Millisecond); len(reports) != 0 {
		t.Fatalf("attempt 1 expected omitted report, got %#v", reports)
	}
	if reports := probeWithTimeout(20 * time.Millisecond); len(reports) != 0 {
		t.Fatalf("attempt 2 expected omitted report, got %#v", reports)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("probeFn calls after 2 timeouts = %d, want 1", got)
	}

	// Attempt 3 hits failure threshold: emit unreachable report, still only 1 goroutine.
	reports := probeWithTimeout(20 * time.Millisecond)
	if len(reports) != 1 || reports[0].Reachable || reports[0].PoolID != id {
		t.Fatalf("attempt 3 expected unreachable report, got %#v", reports)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("probeFn calls after 3 timeouts = %d, want 1", got)
	}

	// Unblock the in-flight probe: next call receives the completed report and resets timeouts.
	close(block)
	reports = probeWithTimeout(time.Second)
	if len(reports) != 1 || !reports[0].Reachable || reports[0].CapacityBytes != 1024 {
		t.Fatalf("recovery expected reachable report, got %#v", reports)
	}
	prober.mu.Lock()
	remainingInFlight := len(prober.inFlight)
	timeoutCount := prober.timeouts[id]
	prober.mu.Unlock()
	if remainingInFlight != 0 || timeoutCount != 0 {
		t.Fatalf("expected clean state after recovery, inFlight=%d timeouts=%d", remainingInFlight, timeoutCount)
	}
}
