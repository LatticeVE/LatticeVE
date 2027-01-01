package backup

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestS3RepoStreamingFileAndSHAVerify(t *testing.T) {
	prev := allowLoopbackForTest
	allowLoopbackForTest = true
	defer func() { allowLoopbackForTest = prev }()

	objects := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = data
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		case http.MethodDelete:
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	repo, err := NewRepository(catalog.BackupTargetCredentials{
		Target: catalog.BackupTarget{
			Kind:             "s3",
			S3Endpoint:       srv.URL,
			S3Region:         "us-east-1",
			S3Bucket:         "bk",
			S3Prefix:         "pfx",
			S3AccessKeyID:    "ak",
			S3ForcePathStyle: true,
		},
		S3SecretAccessKey: "sk",
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "disk.img")
	want := []byte("streaming-disk-payload-0123456789")
	if err := os.WriteFile(src, want, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	size, digest, err := repo.PutFile(ctx, "projects/p1/vm/v1/b1/disk.img", src)
	if err != nil || size != int64(len(want)) || digest == "" {
		t.Fatalf("PutFile: size=%d digest=%q err=%v", size, digest, err)
	}
	dst := filepath.Join(dir, "restored.img")
	if _, _, err := repo.GetToFile(ctx, "projects/p1/vm/v1/b1/disk.img", dst, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	gotSize, gotDigest, err := repo.GetToFile(ctx, "projects/p1/vm/v1/b1/disk.img", dst, digest)
	if err != nil || gotSize != size || gotDigest != digest {
		t.Fatalf("GetToFile: size=%d digest=%q err=%v", gotSize, gotDigest, err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(want) {
		t.Fatalf("restored bytes mismatch: %q", string(got))
	}
	if err := repo.Delete(ctx, "projects/p1/vm/v1/b1/disk.img"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestNFSRepoRoundTripAndTraversalGuard(t *testing.T) {
	root := t.TempDir()
	repo, err := NewRepository(catalog.BackupTargetCredentials{
		Target: catalog.BackupTarget{Kind: "nfs", NFSLocalPath: root},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := repo.PutBytes(ctx, "../escape", []byte("x"), "text/plain"); err == nil {
		t.Fatal("expected path traversal rejection")
	}
	size, digest, err := repo.PutBytes(ctx, "projects/p1/manifest.json", []byte(`{"ok":true}`), "application/json")
	if err != nil || size != 11 || digest == "" {
		t.Fatalf("PutBytes: size=%d digest=%q err=%v", size, digest, err)
	}
	raw, err := repo.GetBytes(ctx, "projects/p1/manifest.json", 1024)
	if err != nil || string(raw) != `{"ok":true}` {
		t.Fatalf("GetBytes: %q err=%v", string(raw), err)
	}
	if err := repo.Delete(ctx, "projects/p1/manifest.json"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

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

func TestValidateNFSLocalPathAllowlist(t *testing.T) {
	t.Run("unset allows any clean absolute path", func(t *testing.T) {
		t.Setenv("LATTICEVE_BACKUP_NFS_ROOT", "")
		got, err := ValidateNFSLocalPath("/mnt/custom/backups")
		if err != nil || got != "/mnt/custom/backups" {
			t.Fatalf("got=%q err=%v", got, err)
		}
	})

	t.Run("single root allows root and child and rejects sibling/outside/symlink", func(t *testing.T) {
		root := t.TempDir()
		sibling := root + "2"
		if err := os.MkdirAll(sibling, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sibling) })
		outside := t.TempDir()
		link := filepath.Join(root, "escape-link")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}

		t.Setenv("LATTICEVE_BACKUP_NFS_ROOT", root)
		if _, err := ValidateNFSLocalPath(root); err != nil {
			t.Fatalf("expected exact root allowed: %v", err)
		}
		if _, err := ValidateNFSLocalPath(filepath.Join(root, "sub", "repo")); err != nil {
			t.Fatalf("expected subdir allowed: %v", err)
		}
		if _, err := ValidateNFSLocalPath(sibling); err == nil {
			t.Fatal("expected sibling prefix directory to be rejected")
		}
		if _, err := ValidateNFSLocalPath(outside); err == nil {
			t.Fatal("expected outside directory to be rejected")
		}
		if _, err := ValidateNFSLocalPath(filepath.Join(link, "repo")); err == nil {
			t.Fatal("expected symlink escape to be rejected")
		}
	})

	t.Run("supports comma-separated multiple roots", func(t *testing.T) {
		rootA := t.TempDir()
		rootB := t.TempDir()
		t.Setenv("LATTICEVE_BACKUP_NFS_ROOT", rootA+" , "+rootB)
		if _, err := ValidateNFSLocalPath(filepath.Join(rootB, "archive")); err != nil {
			t.Fatalf("expected second root allowed: %v", err)
		}
	})

	t.Run("rejects relative root in allowlist", func(t *testing.T) {
		t.Setenv("LATTICEVE_BACKUP_NFS_ROOT", "relative/path")
		if _, err := ValidateNFSLocalPath("/mnt/backups"); err == nil {
			t.Fatal("expected invalid relative root to fail closed")
		}
	})
}
