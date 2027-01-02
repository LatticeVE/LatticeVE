//go:build linux || darwin

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/latticeve/latticeve/internal/catalog"
)

type ConfiguredStoragePool struct {
	PoolID    string
	LocalPath string
}

// ParseStoragePools parses comma-separated "<pool-uuid>=<abs-path>" entries.
func ParseStoragePools(raw string) ([]ConfiguredStoragePool, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 64 {
		return nil, errors.New("at most 64 storage pools can be configured per host")
	}
	seen := make(map[string]struct{}, len(parts))
	pools := make([]ConfiguredStoragePool, 0, len(parts))
	for _, item := range parts {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, errors.New("empty storage pool entry")
		}
		poolID, path, ok := strings.Cut(item, "=")
		poolID = strings.TrimSpace(poolID)
		path = strings.TrimSpace(path)
		if !ok || !catalog.ValidUUID(poolID) || !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') || len(path) > 1024 {
			return nil, fmt.Errorf("invalid storage pool mapping %q", item)
		}
		key := strings.ToLower(poolID)
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("duplicate storage pool ID %s", poolID)
		}
		seen[key] = struct{}{}
		pools = append(pools, ConfiguredStoragePool{PoolID: key, LocalPath: filepath.Clean(path)})
	}
	return pools, nil
}

const storagePoolProbeFailureThreshold = 3

func probeSingleStoragePool(pool ConfiguredStoragePool) catalog.HostStoragePoolReport {
	report := catalog.HostStoragePoolReport{
		PoolID:    pool.PoolID,
		LocalPath: pool.LocalPath,
	}
	info, err := os.Stat(pool.LocalPath)
	if err == nil && info.IsDir() {
		var stat syscall.Statfs_t
		if syscall.Statfs(pool.LocalPath, &stat) == nil && stat.Bsize > 0 && stat.Blocks > 0 {
			bsize := uint64(stat.Bsize)
			capBytes := stat.Blocks * bsize
			availBytes := stat.Bavail * bsize
			if capBytes <= uint64(1<<63-1) && availBytes <= capBytes && capBytes > 0 {
				report.CapacityBytes = int64(capBytes)
				report.AvailableBytes = int64(availBytes)
				report.Reachable = true
			}
		}
	}
	if !report.Reachable {
		// Ensure positive CapacityBytes for schema constraint when unreachable.
		report.CapacityBytes = 1
		report.AvailableBytes = 0
	}
	return report
}

func ProbeStoragePools(pools []ConfiguredStoragePool) []catalog.HostStoragePoolReport {
	reports := make([]catalog.HostStoragePoolReport, 0, len(pools))
	for _, pool := range pools {
		reports = append(reports, probeSingleStoragePool(pool))
	}
	return reports
}

// StoragePoolProber bounds storage pool statfs probes against a context deadline
// while tracking at most one in-flight probe goroutine per pool so a stalled
// NFS mount neither blocks agent heartbeats nor leaks goroutines.
type StoragePoolProber struct {
	Logf             func(string, ...any)
	failureThreshold int
	probeFn          func(ConfiguredStoragePool) catalog.HostStoragePoolReport

	mu       sync.Mutex
	inFlight map[string]chan catalog.HostStoragePoolReport
	timeouts map[string]int
}

func NewStoragePoolProber() *StoragePoolProber {
	return &StoragePoolProber{
		failureThreshold: storagePoolProbeFailureThreshold,
		probeFn:          probeSingleStoragePool,
		inFlight:         make(map[string]chan catalog.HostStoragePoolReport),
		timeouts:         make(map[string]int),
	}
}

func (p *StoragePoolProber) Probe(ctx context.Context, pools []ConfiguredStoragePool) []catalog.HostStoragePoolReport {
	if p == nil || len(pools) == 0 {
		return nil
	}
	probeFn := p.probeFn
	if probeFn == nil {
		probeFn = probeSingleStoragePool
	}
	threshold := p.failureThreshold
	if threshold <= 0 {
		threshold = storagePoolProbeFailureThreshold
	}

	channels := make([]chan catalog.HostStoragePoolReport, len(pools))
	p.mu.Lock()
	if p.inFlight == nil {
		p.inFlight = make(map[string]chan catalog.HostStoragePoolReport)
	}
	if p.timeouts == nil {
		p.timeouts = make(map[string]int)
	}
	for i, pool := range pools {
		ch, ok := p.inFlight[pool.PoolID]
		if !ok {
			ch = make(chan catalog.HostStoragePoolReport, 1)
			p.inFlight[pool.PoolID] = ch
			go func(target ConfiguredStoragePool, out chan catalog.HostStoragePoolReport) {
				out <- probeFn(target)
			}(pool, ch)
		}
		channels[i] = ch
	}
	p.mu.Unlock()

	type poolOutcome struct {
		report catalog.HostStoragePoolReport
		ok     bool
	}
	outcomes := make([]poolOutcome, len(pools))
	var wg sync.WaitGroup
	for i, pool := range pools {
		wg.Add(1)
		go func(idx int, target ConfiguredStoragePool, ch chan catalog.HostStoragePoolReport) {
			defer wg.Done()
			select {
			case report := <-ch:
				p.mu.Lock()
				delete(p.inFlight, target.PoolID)
				p.timeouts[target.PoolID] = 0
				p.mu.Unlock()
				outcomes[idx] = poolOutcome{report: report, ok: true}
			case <-ctx.Done():
				p.mu.Lock()
				p.timeouts[target.PoolID]++
				consecutive := p.timeouts[target.PoolID]
				p.mu.Unlock()
				if p.Logf != nil {
					p.Logf("storage pool %s (%s) probe timed out (%d consecutive)", target.PoolID, target.LocalPath, consecutive)
				}
				if consecutive >= threshold {
					outcomes[idx] = poolOutcome{
						report: catalog.HostStoragePoolReport{
							PoolID:         target.PoolID,
							LocalPath:      target.LocalPath,
							CapacityBytes:  1,
							AvailableBytes: 0,
							Reachable:      false,
						},
						ok: true,
					}
				}
			}
		}(i, pool, channels[i])
	}
	wg.Wait()

	reports := make([]catalog.HostStoragePoolReport, 0, len(pools))
	for _, outcome := range outcomes {
		if outcome.ok {
			reports = append(reports, outcome.report)
		}
	}
	return reports
}
