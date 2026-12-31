package templates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestStoreImportOpenAndDelete(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	id := "00000000-0000-4000-8000-000000000001"
	payload := bytes.Repeat([]byte("LatticeVE-raw-image"), 512)
	wantDigest := sha256.Sum256(payload)

	size, digest, created, err := store.ImportRaw(context.Background(), id, bytes.NewReader(payload), int64(len(payload)))
	if err != nil || !created || size != int64(len(payload)) || digest != wantDigest {
		t.Fatalf("ImportRaw = size=%d created=%t err=%v", size, created, err)
	}
	if _, err := os.Stat(filepath.Join(dir, digestFilename(id))); err != nil {
		t.Fatalf("digest sidecar missing: %v", err)
	}

	// Idempotent re-import of identical bytes succeeds with created=false.
	size2, digest2, created2, err := store.ImportRaw(context.Background(), id, bytes.NewReader(payload), int64(len(payload)))
	if err != nil || created2 || size2 != size || digest2 != wantDigest {
		t.Fatalf("idempotent ImportRaw = size=%d created=%t err=%v", size2, created2, err)
	}

	// Conflicting content for the same template ID is rejected by ImportRaw
	// (preserving the existing artifact) and atomically replaced by ReplaceRaw.
	other := bytes.Repeat([]byte("X"), len(payload))
	if _, _, _, err := store.ImportRaw(context.Background(), id, bytes.NewReader(other), int64(len(other))); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("conflicting ImportRaw err = %v, want ErrConflict", err)
	}
	replacedSize, replacedDigest, replacedCreated, err := store.ReplaceRaw(context.Background(), id, bytes.NewReader(other), int64(len(other)))
	if err != nil || !replacedCreated || replacedSize != int64(len(other)) || replacedDigest != sha256.Sum256(other) {
		t.Fatalf("ReplaceRaw = size=%d created=%t err=%v", replacedSize, replacedCreated, err)
	}

	// OpenRaw streams exact replacement bytes.
	f, openSize, err := store.OpenRaw(id)
	if err != nil || openSize != int64(len(other)) {
		t.Fatalf("OpenRaw = size=%d err=%v", openSize, err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || !bytes.Equal(got, other) {
		t.Fatalf("OpenRaw read mismatch: err=%v len=%d", err, len(got))
	}
	if info, err := os.Stat(filepath.Join(dir, digestFilename(id))); err != nil {
		t.Fatalf("digest sidecar missing after replace: %v", err)
	} else if info.Size() == 0 {
		t.Fatal("digest sidecar empty after replace")
	}

	// Reject empty, non-sector-aligned, and oversized payloads.
	otherID := "00000000-0000-4000-8000-000000000002"
	for _, tc := range []struct {
		name string
		data []byte
		max  int64
	}{
		{"empty", nil, 1024},
		{"unaligned", make([]byte, 513), 1024},
		{"oversized", make([]byte, 1024), 512},
	} {
		if _, _, _, err := store.ImportRaw(context.Background(), otherID, bytes.NewReader(tc.data), tc.max); !errors.Is(err, catalog.ErrInvalidSpecification) {
			t.Fatalf("%s: err = %v, want ErrInvalidSpecification", tc.name, err)
		} else if tc.name == "oversized" && !errors.Is(err, catalog.ErrTemplateTooLarge) {
			t.Fatalf("oversized err = %v, want ErrTemplateTooLarge", err)
		}
	}

	if err := store.Delete(id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.OpenRaw(id); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("OpenRaw after delete err = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(dir, digestFilename(id))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("digest sidecar after delete err = %v, want not exist", err)
	}
}

func TestReplaceRawVerifiedPreservesExistingOnMismatch(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	id := "00000000-0000-4000-8000-000000000009"
	good := bytes.Repeat([]byte("G"), 1024)
	bad := bytes.Repeat([]byte("B"), 1024)
	if _, _, _, err := store.ImportRaw(context.Background(), id, bytes.NewReader(good), int64(len(good))); err != nil {
		t.Fatalf("ImportRaw: %v", err)
	}
	wrongHex := "0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, _, err := store.ReplaceRawVerified(context.Background(), id, bytes.NewReader(bad), int64(len(bad)), wrongHex); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("ReplaceRawVerified mismatch err=%v, want ErrChecksumMismatch", err)
	}
	f, _, err := store.OpenRaw(id)
	if err != nil {
		t.Fatalf("OpenRaw after failed replace: %v", err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(got, good) {
		t.Fatal("failed ReplaceRawVerified overwrote existing good template")
	}
}

func TestStoreImportOpenAndDeleteKernel(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Intentionally NOT a multiple of 512 bytes (ELF vmlinux / arm64 Image are not sector-aligned).
	payload := []byte("fake-firecracker-kernel-payload-12345")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	// Mismatched checksum is rejected and not persisted.
	wrongHex := "0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, err := store.ImportKernelVerified(context.Background(), wrongHex, bytes.NewReader(payload), 1024); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("ImportKernelVerified mismatch = %v, want ErrChecksumMismatch", err)
	}
	if store.HasKernel(wrongHex) {
		t.Fatal("mismatched kernel should not exist")
	}

	// Valid import persists and second import is an idempotent cache hit.
	n, created, err := store.ImportKernelVerified(context.Background(), shaHex, bytes.NewReader(payload), 1024)
	if err != nil || !created || n != int64(len(payload)) {
		t.Fatalf("ImportKernelVerified = n=%d created=%v err=%v", n, created, err)
	}
	if !store.HasKernel(shaHex) {
		t.Fatal("HasKernel = false after import")
	}
	n2, created2, err := store.ImportKernelVerified(context.Background(), shaHex, bytes.NewReader(payload), 1024)
	if err != nil || created2 || n2 != int64(len(payload)) {
		t.Fatalf("second ImportKernelVerified = n=%d created=%v err=%v", n2, created2, err)
	}

	f, size, err := store.OpenKernel(shaHex)
	if err != nil || size != int64(len(payload)) {
		t.Fatalf("OpenKernel = size=%d err=%v", size, err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("OpenKernel content mismatch")
	}

	if err := store.DeleteKernel(shaHex); err != nil {
		t.Fatalf("DeleteKernel: %v", err)
	}
	if store.HasKernel(shaHex) {
		t.Fatal("HasKernel = true after delete")
	}
}
