package database

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeValkeyBackendStore struct {
	*cache.MemoryStore
	mgetErr error
}

func (f *fakeValkeyBackendStore) Backend() string { return "valkey" }

func (f *fakeValkeyBackendStore) MGet(ctx context.Context, keys ...string) (map[string][]byte, error) {
	if f.mgetErr != nil {
		return nil, f.mgetErr
	}
	return f.MemoryStore.MGet(ctx, keys...)
}

func TestVMMetricsCacheOverlayAndFlushThrottle(t *testing.T) {
	store := &fakeValkeyBackendStore{MemoryStore: cache.NewMemoryStore()}
	c := NewCatalog(nil)
	c.SetCache(store)

	now := time.Now()
	reports := []catalog.HostVMMetricReport{
		{VMID: "vm-1", CPUPercent: 42.5, MemoryUsedBytes: 512 << 20, MemoryTotalBytes: 1 << 30},
		{VMID: "vm-2", CPUPercent: 11.0, MemoryUsedBytes: 256 << 20, MemoryTotalBytes: 1 << 30},
	}
	if err := c.writeVMMetricsToCache(context.Background(), reports, now); err != nil {
		t.Fatalf("writeVMMetricsToCache: %v", err)
	}

	items := []catalog.VM{{ID: "vm-1"}, {ID: "vm-2"}}
	if allHit := c.overlayCachedVMMetrics(context.Background(), items); !allHit {
		t.Fatal("expected allHit=true for fresh entries")
	}
	if items[0].CPUPercent == nil || *items[0].CPUPercent != 42.5 || items[0].MemoryUsedBytes == nil || *items[0].MemoryUsedBytes != 512<<20 {
		t.Fatalf("vm-1 overlay mismatch: %#v", items[0])
	}
	if items[1].CPUPercent == nil || *items[1].CPUPercent != 11.0 {
		t.Fatalf("vm-2 overlay mismatch: %#v", items[1])
	}

	// Stale observed_unix entry is ignored and returns allHit=false.
	stalePayload, _ := json.Marshal(cachedVMMetric{
		CPUPercent:       99.0,
		MemoryUsedBytes:  1024,
		MemoryTotalBytes: 2048,
		ObservedUnix:     now.Add(-(vmMetricsCacheTTL + time.Minute)).Unix(),
	})
	_ = store.Set(context.Background(), vmMetricsCacheKey("vm-2"), stalePayload, time.Minute)
	partialItems := []catalog.VM{{ID: "vm-1"}, {ID: "vm-2"}}
	if allHit := c.overlayCachedVMMetrics(context.Background(), partialItems); allHit {
		t.Fatal("expected allHit=false when one entry is stale")
	}
	if partialItems[0].CPUPercent == nil || *partialItems[0].CPUPercent != 42.5 {
		t.Fatalf("expected vm-1 hit to remain populated: %#v", partialItems[0])
	}
	if partialItems[1].CPUPercent != nil {
		t.Fatalf("expected stale vm-2 entry to be ignored: %#v", partialItems[1])
	}

	// Fail open on cache error.
	store.mgetErr = errors.New("valkey unavailable")
	errItems := []catalog.VM{{ID: "vm-1"}}
	if allHit := c.overlayCachedVMMetrics(context.Background(), errItems); allHit {
		t.Fatal("expected allHit=false on cache error")
	}
	if errItems[0].CPUPercent != nil {
		t.Fatalf("expected nil metric on cache error: %#v", errItems[0])
	}

	// 60s flush throttling per host.
	hostID := "host-1"
	if !c.shouldFlushVMMetricsToDB(hostID, now) {
		t.Fatal("expected first flush to be allowed")
	}
	c.markVMMetricsFlushed(hostID, now)
	if c.shouldFlushVMMetricsToDB(hostID, now.Add(30*time.Second)) {
		t.Fatal("expected flush within 60s to be throttled")
	}
	if !c.shouldFlushVMMetricsToDB(hostID, now.Add(vmMetricsDBFlushInterval)) {
		t.Fatal("expected flush after 60s to be allowed")
	}
	if !c.shouldFlushVMMetricsToDB("host-2", now.Add(10*time.Second)) {
		t.Fatal("expected other host flush to be independent")
	}
}
