package hostagent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRestrictCloudInitISORemovesWorldReadability(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cidata.iso")
	if err := os.WriteFile(path, []byte("cloud-init"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := restrictCloudInitISO(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0007 != 0 {
		t.Fatalf("cloud-init ISO mode = %o, want no world permissions", info.Mode().Perm())
	}
	if info.Mode().Perm()&0040 == 0 {
		t.Fatalf("cloud-init ISO mode = %o, want group-readable for QEMU", info.Mode().Perm())
	}
}
