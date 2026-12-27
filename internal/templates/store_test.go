package templates

import (
	"bytes"
	"context"
	"crypto/sha256"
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

	// Conflicting content for the same template ID returns ErrConflict.
	other := bytes.Repeat([]byte("X"), len(payload))
	if _, _, _, err := store.ImportRaw(context.Background(), id, bytes.NewReader(other), int64(len(other))); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("conflicting ImportRaw err = %v, want ErrConflict", err)
	}

	// OpenRaw streams exact bytes.
	f, openSize, err := store.OpenRaw(id)
	if err != nil || openSize != int64(len(payload)) {
		t.Fatalf("OpenRaw = size=%d err=%v", openSize, err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("OpenRaw read mismatch: err=%v len=%d", err, len(got))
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
