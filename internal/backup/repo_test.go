package backup

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
