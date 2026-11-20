package hostagent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestQCOW2HeaderWithQEMUImage(t *testing.T) {
	binary, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img unavailable")
	}
	path := filepath.Join(t.TempDir(), "root.qcow2")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, binary, "create", "-f", "qcow2", path, "8M").CombinedOutput(); err != nil {
		t.Fatalf("create temporary QCOW2 image: %v: %s", err, output)
	}
	image, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	stat, err := image.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := checkQCOW2Header(image, stat.Size(), 8<<20); !ok || err != nil {
		t.Fatalf("plain QEMU image rejected: ok=%t err=%v", ok, err)
	}
}
