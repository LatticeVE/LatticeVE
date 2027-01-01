package database

import (
	"strings"
	"testing"
)

func TestK3sNodeHostnameKeepsUniqueSuffixWithinRuntimeLimit(t *testing.T) {
	cluster := strings.Repeat("cluster", 12)
	pool := strings.Repeat("pool", 12)
	fc := k3sNodeHostname(cluster, pool, "agent", 12, "abcdef12-3456-7890-abcd-ef1234567890", "firecracker")
	if len(fc) > 63 || !strings.HasSuffix(fc, "-12-abcdef12") {
		t.Fatalf("firecracker hostname %q (len %d) lost unique suffix", fc, len(fc))
	}
	libvirt := k3sNodeHostname(cluster, pool, "agent", 12, "abcdef12-3456-7890-abcd-ef1234567890", "libvirt")
	if len(libvirt) > 128 || !strings.HasSuffix(libvirt, "-12-abcdef12") {
		t.Fatalf("libvirt hostname %q (len %d) lost unique suffix", libvirt, len(libvirt))
	}
	server := k3sNodeHostname("prod", "", "server", 1, "abcdef12-3456-7890-abcd-ef1234567890", "libvirt")
	if server != "k3s-prod-server-1-abcdef12" {
		t.Fatalf("server hostname = %q", server)
	}
}
