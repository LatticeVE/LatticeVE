package backup

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestNFSRepoPermissionsAndSymlinkConfinement(t *testing.T) {
	t.Run("inherits 0777/0666 under restrictive umask", func(t *testing.T) {
		old := syscall.Umask(0o027)
		defer syscall.Umask(old)
		root := t.TempDir()
		if err := os.Chmod(root, 0o777); err != nil {
			t.Fatal(err)
		}
		repo := &nfsRepo{root: root}
		if _, _, err := repo.PutBytes(context.Background(), "projects/p1/k3s/b1/manifest.json", []byte(`{"ok":true}`), "application/json"); err != nil {
			t.Fatalf("PutBytes: %v", err)
		}
		dirInfo, err := os.Stat(filepath.Join(root, "projects", "p1"))
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o777 {
			t.Fatalf("dir perm=%04o, want 0777", perm)
		}
		fileInfo, err := os.Stat(filepath.Join(root, "projects", "p1", "k3s", "b1", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o666 {
			t.Fatalf("file perm=%04o, want 0666", perm)
		}
	})

	t.Run("keeps 0750/0640 for private root", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Chmod(root, 0o750); err != nil {
			t.Fatal(err)
		}
		repo := &nfsRepo{root: root}
		if _, _, err := repo.PutBytes(context.Background(), "projects/p1/vm/b1/manifest.json", []byte(`{}`), "application/json"); err != nil {
			t.Fatalf("PutBytes: %v", err)
		}
		dirInfo, err := os.Stat(filepath.Join(root, "projects"))
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o750 {
			t.Fatalf("dir perm=%04o, want 0750", perm)
		}
		fileInfo, err := os.Stat(filepath.Join(root, "projects", "p1", "vm", "b1", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o640 {
			t.Fatalf("file perm=%04o, want 0640", perm)
		}
	})

	t.Run("rejects symlink escape outside root", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		secret := filepath.Join(outside, "secret.txt")
		if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
			t.Fatal(err)
		}
		repo := &nfsRepo{root: root}
		if _, err := repo.GetBytes(context.Background(), "escape/secret.txt", 1024); err == nil {
			t.Fatal("expected os.Root to block symlink escape")
		}
	})
}
