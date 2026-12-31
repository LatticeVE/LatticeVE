package templates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestStoreImportOpenDeleteISO(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	isoID := "11111111-1111-4111-8111-111111111111"
	payload := []byte("non-512-byte-aligned-iso-9660-payload")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	// Checksum mismatch rejected without publishing.
	if _, _, _, err := store.ImportISOVerified(context.Background(), isoID, bytes.NewReader(payload), 1<<20, stringsRepeat("0", 64)); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	if _, _, err := store.OpenISO(isoID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after checksum mismatch, got %v", err)
	}

	// Valid import succeeds.
	size, digest, created, err := store.ImportISOVerified(context.Background(), isoID, bytes.NewReader(payload), 1<<20, shaHex)
	if err != nil || !created || size != int64(len(payload)) || digest != sum {
		t.Fatalf("ImportISOVerified = (%d, %x, %v, %v)", size, digest, created, err)
	}

	if _, _, created, err := store.ImportISOVerified(context.Background(), isoID, bytes.NewReader([]byte("replacement-payload-of-same-or-other-size")), 1<<20, ""); !errors.Is(err, catalog.ErrConflict) || created {
		t.Fatalf("duplicate ImportISOVerified = (%v, %v), want ErrConflict and created=false", created, err)
	}

	f, openSize, err := store.OpenISO(isoID)
	if err != nil || openSize != size {
		t.Fatalf("OpenISO = (%d, %v)", openSize, err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("ISO payload mismatch")
	}

	if err := store.DeleteISO(isoID); err != nil {
		t.Fatalf("DeleteISO: %v", err)
	}
	if _, _, err := store.OpenISO(isoID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteISO, got %v", err)
	}
}

func stringsRepeat(s string, n int) string {
	var b bytes.Buffer
	for range n {
		b.WriteString(s)
	}
	return b.String()
}
