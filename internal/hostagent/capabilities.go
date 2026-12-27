package hostagent

import (
	"context"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

type Capabilities struct {
	Architecture   string
	CPUs           int
	MemoryBytes    int64
	KVMAvailable   bool
	LibvirtVersion string
	StoragePools   []catalog.HostStoragePoolReport
	VMMetrics      []catalog.HostVMMetricReport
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
