package hostagent

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type rawVMSample struct {
	vmID             string
	cpuTimeNS        uint64
	vcpus            int
	memoryUsedBytes  int64
	memoryTotalBytes int64
}

type prevCPUSample struct {
	cpuTimeNS uint64
	at        time.Time
}

type VMMetricsCollector struct {
	LibvirtRunner LibvirtRunner
	CgroupRoot    string
	Now           func() time.Time

	mu   sync.Mutex
	prev map[string]prevCPUSample
}

func NewVMMetricsCollector() *VMMetricsCollector {
	return &VMMetricsCollector{
		LibvirtRunner: SystemLibvirtRunner{},
		CgroupRoot:    "/sys/fs/cgroup/system.slice",
		Now:           time.Now,
		prev:          make(map[string]prevCPUSample),
	}
}

func (c *VMMetricsCollector) Collect(ctx context.Context) []catalog.HostVMMetricReport {
	if c == nil {
		return nil
	}
	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	var samples []rawVMSample
	if c.LibvirtRunner != nil {
		if out, err := c.LibvirtRunner.Run(ctx, "domstats", "--cpu-total", "--balloon", "--vcpu"); err == nil {
			samples = append(samples, ParseLibvirtDomstats(out)...)
		}
	}
	if c.CgroupRoot != "" {
		samples = append(samples, CollectFirecrackerCgroupStats(c.CgroupRoot)...)
	}
	if len(samples) == 0 {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prev == nil {
		c.prev = make(map[string]prevCPUSample)
	}

	reports := make([]catalog.HostVMMetricReport, 0, len(samples))
	seen := make(map[string]struct{}, len(samples))
	for _, s := range samples {
		if !validUUID(s.vmID) {
			continue
		}
		seen[s.vmID] = struct{}{}
		cpuPct := 0.0
		if prev, ok := c.prev[s.vmID]; ok && now.After(prev.at) && s.cpuTimeNS >= prev.cpuTimeNS {
			dtNS := float64(now.Sub(prev.at).Nanoseconds())
			vcpus := s.vcpus
			if vcpus < 1 {
				vcpus = 1
			}
			if dtNS > 0 {
				cpuPct = float64(s.cpuTimeNS-prev.cpuTimeNS) / (dtNS * float64(vcpus)) * 100.0
				if cpuPct < 0 {
					cpuPct = 0
				} else if cpuPct > 100 {
					cpuPct = 100
				}
			}
		}
		c.prev[s.vmID] = prevCPUSample{cpuTimeNS: s.cpuTimeNS, at: now}
		reports = append(reports, catalog.HostVMMetricReport{
			VMID:             s.vmID,
			CPUPercent:       cpuPct,
			MemoryUsedBytes:  s.memoryUsedBytes,
			MemoryTotalBytes: s.memoryTotalBytes,
		})
	}
	for id := range c.prev {
		if _, ok := seen[id]; !ok {
			delete(c.prev, id)
		}
	}
	return reports
}

// ParseLibvirtDomstats parses `virsh domstats --cpu-total --balloon --vcpu` output.
func ParseLibvirtDomstats(out []byte) []rawVMSample {
	var samples []rawVMSample
	var cur *rawVMSample
	flush := func() {
		if cur != nil && validUUID(cur.vmID) {
			samples = append(samples, *cur)
		}
		cur = nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Domain:") {
			flush()
			name := strings.TrimSpace(strings.TrimPrefix(line, "Domain:"))
			name = strings.Trim(name, "'\"")
			if strings.HasPrefix(name, "latticeve-") {
				id := strings.TrimPrefix(name, "latticeve-")
				if validUUID(id) {
					cur = &rawVMSample{vmID: strings.ToLower(id), vcpus: 1}
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "cpu.time":
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {
				cur.cpuTimeNS = n
			}
		case "vcpu.current":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				cur.vcpus = n
			}
		case "balloon.rss":
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= 0 {
				cur.memoryUsedBytes = n * 1024
			}
		case "balloon.current":
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= 0 {
				cur.memoryTotalBytes = n * 1024
			}
		}
	}
	flush()
	return samples
}

// CollectFirecrackerCgroupStats reads cpu.stat and memory.current from systemd cgroup v2 slices.
func CollectFirecrackerCgroupStats(cgroupRoot string) []rawVMSample {
	entries, err := os.ReadDir(cgroupRoot)
	if err != nil {
		return nil
	}
	var samples []rawVMSample
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "latticeve-fc-") || !strings.HasSuffix(name, ".service") {
			continue
		}
		vmID := strings.TrimSuffix(strings.TrimPrefix(name, "latticeve-fc-"), ".service")
		if !validUUID(vmID) {
			continue
		}
		dir := filepath.Join(cgroupRoot, name)
		var cpuNS uint64
		if cpuRaw, err := os.ReadFile(filepath.Join(dir, "cpu.stat")); err == nil {
			for _, line := range strings.Split(string(cpuRaw), "\n") {
				if strings.HasPrefix(line, "usage_usec ") {
					if usec, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "usage_usec ")), 10, 64); err == nil {
						cpuNS = usec * 1000
					}
					break
				}
			}
		}
		var memUsed int64
		if memRaw, err := os.ReadFile(filepath.Join(dir, "memory.current")); err == nil {
			if n, err := strconv.ParseInt(strings.TrimSpace(string(memRaw)), 10, 64); err == nil && n >= 0 {
				memUsed = n
			}
		}
		samples = append(samples, rawVMSample{
			vmID:            strings.ToLower(vmID),
			cpuTimeNS:       cpuNS,
			vcpus:           1,
			memoryUsedBytes: memUsed,
		})
	}
	return samples
}
