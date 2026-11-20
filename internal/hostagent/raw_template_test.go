//go:build linux || darwin

package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestRawTemplateRejectsUnverifiedBytes(t *testing.T) {
	template := bytes.Repeat([]byte{1}, 512)
	expected := sha256.Sum256(template)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"truncated", template[:511]},
		{"oversize", bytes.Repeat([]byte{1}, 513)},
		{"wrong-digest", bytes.Repeat([]byte{2}, 512)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, id := blankDiskFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := CreateRootDiskFromRawTemplate(ctx, root, id, bytes.NewReader(tc.data), int64(len(template)), expected); err == nil {
				t.Fatal("accepted invalid template")
			}
			state, err := InspectRootDisk(root, id)
			if err != nil || state != DiskPartial {
				t.Fatalf("invalid template was published: %q, %v", state, err)
			}
			files, err := os.ReadDir(filepath.Join(root.Name(), id.DiskID))
			if err != nil || len(files) != 1 || files[0].Name() != "owner.json" {
				t.Fatalf("unexpected staged artifacts: %v, %v", files, err)
			}
		})
	}
}

func TestRawTemplateCreatesStandaloneDiskWithQEMU(t *testing.T) {
	binary, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img unavailable")
	}
	root, id := blankDiskFixture(t)
	id.SizeBytes = 1 << 20
	template := bytes.Repeat([]byte("LatticeVE"), 512)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := CreateRootDiskFromRawTemplate(ctx, root, id, bytes.NewReader(template), int64(len(template)), sha256.Sum256(template)); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(root.Name(), id.DiskID, "root.qcow2")
	output := filepath.Join(t.TempDir(), "converted.raw")
	if err := exec.CommandContext(ctx, binary, "convert", "-f", "qcow2", "-O", "raw", image, output).Run(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, id.SizeBytes)
	copy(want, template)
	if !bytes.Equal(raw, want) {
		t.Fatal("standalone disk did not preserve the template and zero-filled expansion")
	}
	retry := bytes.NewReader(template)
	err = CreateRootDiskFromRawTemplate(ctx, root, id, retry, int64(len(template)), sha256.Sum256(template))
	if !errors.Is(err, ErrDiskImageExists) || retry.Len() != len(template) {
		t.Fatalf("retry should reject the existing image without reading the source: %v", err)
	}
}
