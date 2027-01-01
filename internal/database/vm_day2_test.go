package database

import (
	"strings"
	"testing"
)

func TestRenderCloudInitMultiNICConfig(t *testing.T) {
	cfg := renderCloudInitMultiNICConfig([]cloudInitNICEntry{
		{
			MAC: "02:aa:bb:cc:dd:01",
			Alloc: portAutoAllocation{
				IPv4:     "10.10.0.10",
				IPv4Bits: 24,
				IPv4GW:   "10.10.0.1",
			},
		},
		{
			MAC: "02:aa:bb:cc:dd:02",
			Alloc: portAutoAllocation{
				IPv4:     "10.20.0.15",
				IPv4Bits: 24,
				IPv4GW:   "10.20.0.1",
			},
		},
	})
	if !strings.Contains(cfg, "eth0:") || !strings.Contains(cfg, "10.10.0.10/24") || !strings.Contains(cfg, "via: 10.10.0.1") {
		t.Fatalf("missing primary NIC config:\n%s", cfg)
	}
	if !strings.Contains(cfg, "eth1:") || !strings.Contains(cfg, "10.20.0.15/24") {
		t.Fatalf("missing secondary NIC config:\n%s", cfg)
	}
	if strings.Contains(cfg, "via: 10.20.0.1") {
		t.Fatalf("secondary NIC must not emit a conflicting default route:\n%s", cfg)
	}
}
