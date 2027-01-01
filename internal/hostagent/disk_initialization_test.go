//go:build linux || darwin

package hostagent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestInitializeRootDisk(t *testing.T) {
	id := DiskIdentity{
		DiskID:       "00000000-0000-4000-8000-000000000001",
		VMID:         "00000000-0000-4000-8000-000000000002",
		HostID:       "00000000-0000-4000-8000-000000000003",
		PoolID:       "00000000-0000-4000-8000-000000000004",
		VMGeneration: 1,
		SizeBytes:    8 << 30,
	}
	t.Run("repeat keeps ownership", func(t *testing.T) {
		path := t.TempDir()
		pool, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		initialize := func(root *os.Root) {
			t.Helper()
			if state, err := InitializeRootDisk(root, id); err != nil || state != DiskPartial {
				t.Fatalf("initialize state=%q err=%v", state, err)
			}
		}
		initialize(pool)
		manifest := filepath.Join(id.DiskID, "owner.json")
		before, err := pool.Lstat(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if before.Mode().Perm() != 0600 {
			t.Fatal("ownership manifest is not private")
		}
		reopened, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		initialize(reopened)
		after, err := reopened.Lstat(manifest)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("retry replaced manifest: %v", err)
		}
		if _, err := reopened.Lstat(filepath.Join(id.DiskID, "root.qcow2")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("initialization touched the image: %v", err)
		}
		other := id
		other.VMGeneration++
		if _, err := InitializeRootDisk(reopened, other); !errors.Is(err, ErrDiskOwnershipConflict) {
			t.Fatalf("different generation accepted: %v", err)
		}
	})
	t.Run("interruption before manifest fails closed", func(t *testing.T) {
		pool, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		if err := pool.Mkdir(id.DiskID, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := InitializeRootDisk(pool, id); !errors.Is(err, ErrDiskOwnershipConflict) {
			t.Fatalf("unowned directory accepted: %v", err)
		}
		if _, err := pool.Lstat(filepath.Join(id.DiskID, "owner.json")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("initializer modified an unowned directory: %v", err)
		}
	})
	t.Run("enforces 0711 under restrictive umask", func(t *testing.T) {
		old := syscall.Umask(0o027)
		defer syscall.Umask(old)
		path := t.TempDir()
		pool, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		if _, err := InitializeRootDisk(pool, id); err != nil {
			t.Fatalf("InitializeRootDisk under umask 0027: %v", err)
		}
		info, err := pool.Lstat(id.DiskID)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o711 {
			t.Fatalf("disk dir perm=%04o, want 0711", perm)
		}
		nested := filepath.Join(path, "projects", "p1", "d1")
		if err := ensureDirAllUnderBase(path, filepath.Join("projects", "p1", "d1"), 0o711); err != nil {
			t.Fatalf("ensureDirAllUnderBase: %v", err)
		}
		for _, p := range []string{filepath.Join(path, "projects"), filepath.Join(path, "projects", "p1"), nested} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o711 {
				t.Fatalf("nested dir %s perm=%04o, want 0711", p, perm)
			}
		}
	})
}
