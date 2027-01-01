package hostagent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	DefaultLibvirtProbeTimeout   = 5 * time.Second
	MinLibvirtProbeTimeout       = 1 * time.Second
	MaxLibvirtProbeTimeout       = 30 * time.Second
	libvirtProbeFailureThreshold = 3
)

var (
	libvirtProbeTimeoutMu sync.RWMutex
	libvirtProbeTimeout   = DefaultLibvirtProbeTimeout
)

func ParseLibvirtProbeTimeout(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultLibvirtProbeTimeout, nil
	}
	parsed, err := time.ParseDuration(trimmed)
	if err != nil || parsed < MinLibvirtProbeTimeout || parsed > MaxLibvirtProbeTimeout {
		return 0, errors.New("LATTICEVE_AGENT_LIBVIRT_PROBE_TIMEOUT must be between 1s and 30s")
	}
	return parsed, nil
}

func SetLibvirtProbeTimeout(d time.Duration) {
	libvirtProbeTimeoutMu.Lock()
	defer libvirtProbeTimeoutMu.Unlock()
	if d < MinLibvirtProbeTimeout || d > MaxLibvirtProbeTimeout {
		libvirtProbeTimeout = DefaultLibvirtProbeTimeout
		return
	}
	libvirtProbeTimeout = d
}

func getLibvirtProbeTimeout() time.Duration {
	libvirtProbeTimeoutMu.RLock()
	defer libvirtProbeTimeoutMu.RUnlock()
	if libvirtProbeTimeout < MinLibvirtProbeTimeout || libvirtProbeTimeout > MaxLibvirtProbeTimeout {
		return DefaultLibvirtProbeTimeout
	}
	return libvirtProbeTimeout
}

type libvirtVersionCache struct {
	mu       sync.Mutex
	last     string
	failures int
}

func (c *libvirtVersionCache) record(output string, err error) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		if v := libvirtVersion(output); v != "" {
			c.last = v
			c.failures = 0
			return v
		}
	}
	c.failures++
	if c.failures < libvirtProbeFailureThreshold && c.last != "" {
		return c.last
	}
	c.last = ""
	return ""
}

type Capabilities struct {
	Architecture    string
	CPUs            int
	MemoryBytes     int64
	CPUPercent      float64
	MemoryUsedBytes int64
	Load1m          float64
	KVMAvailable    bool
	IOMMUEnabled    bool
	LibvirtVersion  string
	StoragePools    []catalog.HostStoragePoolReport
	VMMetrics       []catalog.HostVMMetricReport
	RunningVMIDs    *[]string
	PCIDevices      *[]catalog.HostPCIDeviceReport
}

func ProbeCapabilities(ctx context.Context) (Capabilities, error) {
	return probeCapabilities(ctx)
}

func libvirtVersion(output string) string {
	version := strings.ToValidUTF8(strings.TrimSpace(output), "")
	runes := []rune(version)
	if len(runes) > 128 {
		version = string(runes[:128])
	}
	return version
}

func parseMeminfoBytes(r io.Reader) (total int64, used int64, err error) {
	scanner := bufio.NewScanner(r)
	var memTotal, memAvail, memFree int64
	var hasAvail, hasFree bool
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || fields[2] != "kB" {
			continue
		}
		kib, parseErr := strconv.ParseInt(fields[1], 10, 64)
		if parseErr != nil || kib < 0 || kib > (1<<63-1)/1024 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			if kib > 0 {
				memTotal = kib * 1024
			}
		case "MemAvailable:":
			memAvail = kib * 1024
			hasAvail = true
		case "MemFree:":
			memFree = kib * 1024
			hasFree = true
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return 0, 0, scanErr
	}
	if memTotal <= 0 {
		return 0, 0, errors.New("MemTotal missing or invalid")
	}
	avail := memTotal
	if hasAvail {
		avail = memAvail
	} else if hasFree {
		avail = memFree
	}
	if avail > memTotal {
		avail = memTotal
	}
	return memTotal, memTotal - avail, nil
}

func parseProcStatCPU(r io.Reader) (total uint64, idle uint64, err error) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, errors.New("invalid /proc/stat cpu line")
		}
		var sum uint64
		var idleVal uint64
		for i := 1; i < len(fields); i++ {
			v, parseErr := strconv.ParseUint(fields[i], 10, 64)
			if parseErr != nil {
				return 0, 0, parseErr
			}
			sum += v
			if i == 4 || i == 5 {
				idleVal += v
			}
		}
		return sum, idleVal, nil
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return 0, 0, scanErr
	}
	return 0, 0, errors.New("cpu line not found in /proc/stat")
}

func computeCPUPercent(prevTotal, prevIdle, curTotal, curIdle uint64) float64 {
	if curTotal <= prevTotal {
		return 0
	}
	dTotal := curTotal - prevTotal
	var dIdle uint64
	if curIdle > prevIdle {
		dIdle = curIdle - prevIdle
	}
	if dIdle >= dTotal {
		return 0
	}
	pct := 100 * (1 - float64(dIdle)/float64(dTotal))
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func parseLoadAvg1m(r io.Reader) (float64, error) {
	data, err := io.ReadAll(io.LimitReader(r, 256))
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0, errors.New("empty /proc/loadavg")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0, errors.New("invalid loadavg")
	}
	return v, nil
}
