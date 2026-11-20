package hostagent

import "context"

type Capabilities struct {
	Architecture   string
	CPUs           int
	MemoryBytes    int64
	KVMAvailable   bool
	LibvirtVersion string
}

func ProbeCapabilities(ctx context.Context) (Capabilities, error) {
	return probeCapabilities(ctx)
}
