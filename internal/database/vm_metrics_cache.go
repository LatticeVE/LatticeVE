package database

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	vmMetricsCacheTTL        = 5 * time.Minute
	vmMetricsDBFlushInterval = 60 * time.Second
	vmMetricsCacheKeyPrefix  = "vm_metrics:"
	vmMetricsWriteTimeout    = 2 * time.Second
	vmMetricsReadTimeout     = time.Second
)

type cachedVMMetric struct {
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryUsedBytes  int64   `json:"memory_used_bytes"`
	MemoryTotalBytes int64   `json:"memory_total_bytes"`
	ObservedUnix     int64   `json:"observed_unix"`
}

func (c *Catalog) SetCache(store cache.Store) {
	c.cache = store
}

func (c *Catalog) SetOnTaskQueued(fn func(hostID string)) {
	c.onTaskQueued = fn
}

func (c *Catalog) notifyTaskQueued(hostID string) {
	if c == nil || c.onTaskQueued == nil {
		return
	}
	c.onTaskQueued(hostID)
}

func vmMetricsCacheKey(vmID string) string {
	return vmMetricsCacheKeyPrefix + strings.ToLower(strings.TrimSpace(vmID))
}

func (c *Catalog) writeVMMetricsToCache(ctx context.Context, reports []catalog.HostVMMetricReport, now time.Time) error {
	if c == nil || c.cache == nil || len(reports) == 0 {
		return nil
	}
	entries := make(map[string][]byte, len(reports))
	ts := now.Unix()
	for _, m := range reports {
		payload, err := json.Marshal(cachedVMMetric{
			CPUPercent:       m.CPUPercent,
			MemoryUsedBytes:  m.MemoryUsedBytes,
			MemoryTotalBytes: m.MemoryTotalBytes,
			ObservedUnix:     ts,
		})
		if err != nil {
			continue
		}
		entries[vmMetricsCacheKey(m.VMID)] = payload
	}
	if len(entries) == 0 {
		return nil
	}
	cacheCtx, cancel := context.WithTimeout(ctx, vmMetricsWriteTimeout)
	defer cancel()
	return c.cache.SetMulti(cacheCtx, entries, vmMetricsCacheTTL)
}

func (c *Catalog) shouldFlushVMMetricsToDB(hostID string, now time.Time) bool {
	if c == nil {
		return true
	}
	key := strings.ToLower(strings.TrimSpace(hostID))
	c.vmMetricsFlushMu.Lock()
	defer c.vmMetricsFlushMu.Unlock()
	last, ok := c.vmMetricsLastFlush[key]
	if !ok {
		return true
	}
	return now.Sub(last) >= vmMetricsDBFlushInterval
}

func (c *Catalog) markVMMetricsFlushed(hostID string, now time.Time) {
	if c == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(hostID))
	c.vmMetricsFlushMu.Lock()
	if c.vmMetricsLastFlush == nil {
		c.vmMetricsLastFlush = make(map[string]time.Time)
	}
	c.vmMetricsLastFlush[key] = now
	c.vmMetricsFlushMu.Unlock()
}

// overlayCachedVMMetrics populates CPUPercent/MemoryUsedBytes from Valkey for
// each VM in items. Returns true only when every VM received a fresh valid hit.
// On cache errors it fails open and returns false.
func (c *Catalog) overlayCachedVMMetrics(ctx context.Context, items []catalog.VM) bool {
	if c == nil || c.cache == nil || c.cache.Backend() != "valkey" || len(items) == 0 {
		return false
	}
	keys := make([]string, len(items))
	for i := range items {
		keys[i] = vmMetricsCacheKey(items[i].ID)
	}
	cacheCtx, cancel := context.WithTimeout(ctx, vmMetricsReadTimeout)
	defer cancel()
	got, err := c.cache.MGet(cacheCtx, keys...)
	if err != nil {
		return false
	}
	now := time.Now()
	hits := 0
	for i := range items {
		raw, ok := got[keys[i]]
		if !ok {
			continue
		}
		var m cachedVMMetric
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		if now.Sub(time.Unix(m.ObservedUnix, 0)) > vmMetricsCacheTTL {
			continue
		}
		cpu := m.CPUPercent
		mem := m.MemoryUsedBytes
		items[i].CPUPercent = &cpu
		items[i].MemoryUsedBytes = &mem
		hits++
	}
	return hits == len(items)
}
