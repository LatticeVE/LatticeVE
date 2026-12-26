//go:build linux || darwin

package hostagent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func ProbeStoragePools(pools []ConfiguredStoragePool) []catalog.HostStoragePoolReport {
	reports := make([]catalog.HostStoragePoolReport, 0, len(pools))
	for _, pool := range pools {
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
		reports = append(reports, report)
	}
	return reports
}
