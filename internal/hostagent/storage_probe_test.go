//go:build linux || darwin

package hostagent

import (
	"path/filepath"
	"testing"
)

func TestParseAndProbeStoragePools(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	id1 := "00000000-0000-4000-8000-000000000010"
	id2 := "00000000-0000-4000-8000-000000000011"

	pools, err := ParseStoragePools(id1 + "=" + dir + "," + id2 + "=" + missing)
	if err != nil || len(pools) != 2 {
		t.Fatalf("ParseStoragePools: %#v err=%v", pools, err)
	}
	reports := ProbeStoragePools(pools)
	if len(reports) != 2 {
		t.Fatalf("reports len = %d", len(reports))
	}
	if !reports[0].Reachable || reports[0].CapacityBytes <= 0 || reports[0].AvailableBytes > reports[0].CapacityBytes {
		t.Fatalf("reachable pool report invalid: %#v", reports[0])
	}
	if reports[1].Reachable || reports[1].AvailableBytes != 0 {
		t.Fatalf("missing pool report should be unreachable: %#v", reports[1])
	}

	for _, bad := range []string{
		"not-a-uuid=" + dir,
		id1 + "=relative/path",
		id1 + "=" + dir + "," + id1 + "=" + dir,
		id1,
	} {
		if _, err := ParseStoragePools(bad); err == nil {
			t.Errorf("accepted invalid storage pool spec %q", bad)
		}
	}
}
