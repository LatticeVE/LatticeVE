//go:build linux || darwin

package hostagent

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func blankDiskFixture(t *testing.T) (*os.Root, DiskIdentity) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root, DiskIdentity{
		DiskID: "00000000-0000-4000-8000-000000000001", VMID: "00000000-0000-4000-8000-000000000002",
		HostID: "00000000-0000-4000-8000-000000000003", PoolID: "00000000-0000-4000-8000-000000000004",
		VMGeneration: 1, SizeBytes: 8 << 20,
	}
}

func TestCreateBlankRootDiskDoesNotPublishFailedImage(t *testing.T) {
	root, id := blankDiskFixture(t)
	interrupted := errors.New("interrupted writer")
	err := stageRootDisk(context.Background(), root, id, func(_ context.Context, _ *os.Root, path string, _ int64) error {
		if err := os.WriteFile(path, []byte("partial"), 0600); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("expected writer error, got %v", err)
	}
	state, err := InspectRootDisk(root, id)
	if err != nil || state != DiskPartial {
		t.Fatalf("expected owned manifest only, got %q, %v", state, err)
	}
	files, err := os.ReadDir(filepath.Join(root.Name(), id.DiskID))
	if err != nil || len(files) != 1 || files[0].Name() != "owner.json" {
		t.Fatalf("unexpected disk artifacts: %v, %v", files, err)
	}
}

func TestCreateBlankRootDiskWithQEMU(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	root, id := blankDiskFixture(t)
	ctx := context.Background()
	if err := CreateBlankRootDisk(ctx, root, id); err != nil {
		t.Fatal(err)
	}
	state, err := InspectRootDisk(root, id)
	if err != nil || state != DiskPresent {
		t.Fatalf("published image did not pass preflight: %q, %v", state, err)
	}
	path := filepath.Join(id.DiskID, "root.qcow2")
	before, err := root.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateBlankRootDisk(ctx, root, id); !errors.Is(err, ErrDiskImageExists) {
		t.Fatalf("repeat creation: %v", err)
	}
	after, err := root.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("repeat creation replaced image: %v", err)
	}
}

func TestCreateBlankRootDiskRejectsInconsistentMetadata(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	root, id := blankDiskFixture(t)
	err := stageRootDisk(context.Background(), root, id, func(ctx context.Context, _ *os.Root, path string, size int64) error {
		if err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", path, strconv.FormatInt(size, 10)).Run(); err != nil {
			t.Fatal(err)
		}
		image, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer image.Close()
		// Point the refcount table outside the file without changing fields
		// covered by the header preflight.
		var offset [8]byte
		binary.BigEndian.PutUint64(offset[:], uint64(1)<<62)
		_, err = image.WriteAt(offset[:], 48)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "consistency check:") {
		t.Fatalf("expected consistency check rejection, got %v", err)
	}
	if state, err := InspectRootDisk(root, id); err != nil || state != DiskPartial {
		t.Fatalf("inconsistent image appeared at final path: %q, %v", state, err)
	}
}
