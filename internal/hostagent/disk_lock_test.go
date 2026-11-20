//go:build linux || darwin

package hostagent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWithLocalDiskLockSerializesIndependentHandles(t *testing.T) {
	const diskID = "00000000-0000-4000-8000-00000000000a"
	const otherID = "00000000-0000-4000-8000-00000000000b"
	path := t.TempDir()
	first, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	wantErr := errors.New("callback failed")
	err = WithLocalDiskLock(first, diskID, func() error {
		err := WithLocalDiskLock(second, strings.ToUpper(diskID), func() error {
			t.Error("competing operation entered the critical section")
			return nil
		})
		if !errors.Is(err, ErrDiskBusy) {
			t.Errorf("competing lock error = %v, want ErrDiskBusy", err)
		}
		if err := WithLocalDiskLock(second, otherID, func() error { return nil }); err != nil {
			t.Errorf("unrelated disk was blocked: %v", err)
		}
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("callback error = %v, want %v", err, wantErr)
	}
	name := ".latticeve-disk-" + diskID + ".lock"
	before, err := first.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := WithLocalDiskLock(second, diskID, func() error { return nil }); err != nil {
		t.Fatalf("lock was not released: %v", err)
	}
	after, err := first.Lstat(name)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("lock inode changed: %v", err)
	}
}

func TestWithLocalDiskLockRejectsUnsafePaths(t *testing.T) {
	const diskID = "00000000-0000-4000-8000-000000000001"
	path := t.TempDir()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.WriteFile(filepath.Join(path, "target"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(path, ".latticeve-disk-"+diskID+".lock")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"../escape", diskID} {
		err := WithLocalDiskLock(root, id, func() error {
			t.Error("unsafe lock ran its callback")
			return nil
		})
		if err == nil {
			t.Errorf("unsafe lock accepted: %q", id)
		}
	}
}
