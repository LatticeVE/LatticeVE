package templates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestStoreStatsReportsCapacityAndArtifacts(t *testing.T) {
	var nilStore *Store
	if got := nilStore.Stats(); got.Configured || got.State != "unconfigured" {
		t.Fatalf("nil store stats = %+v, want unconfigured", got)
	}

	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	// Import 1 template (1024 bytes), 1 ISO (700 bytes), 1 kernel (300 bytes).
	ctx := context.Background()
	if _, _, _, err := store.ImportRaw(ctx, "11111111-1111-4111-8111-111111111111", bytes.NewReader(make([]byte, 1024)), 4096); err != nil {
		t.Fatalf("ImportRaw: %v", err)
	}
	if _, _, _, err := store.ImportISOVerified(ctx, "22222222-2222-4222-8222-222222222222", bytes.NewReader(make([]byte, 700)), 4096, ""); err != nil {
		t.Fatalf("ImportISOVerified: %v", err)
	}
	kernelData := bytes.Repeat([]byte("k"), 300)
	kernelSum := sha256.Sum256(kernelData)
	if _, _, err := store.ImportKernelVerified(ctx, hex.EncodeToString(kernelSum[:]), bytes.NewReader(kernelData), 4096); err != nil {
		t.Fatalf("ImportKernelVerified: %v", err)
	}

	got := store.Stats()
	if !got.Configured || got.State != "ready" {
		t.Fatalf("expected configured ready stats, got %+v", got)
	}
	if got.Path != dir {
		t.Fatalf("path = %q, want %q", got.Path, dir)
	}
	if got.TotalBytes <= 0 || got.AvailableBytes <= 0 {
		t.Fatalf("expected positive filesystem capacity, got total=%d avail=%d", got.TotalBytes, got.AvailableBytes)
	}
	if got.TemplatesCount != 1 || got.TemplatesBytes != 1024 {
		t.Fatalf("templates = %d (%d bytes), want 1 (1024)", got.TemplatesCount, got.TemplatesBytes)
	}
	if got.ISOsCount != 1 || got.ISOsBytes != 700 {
		t.Fatalf("isos = %d (%d bytes), want 1 (700)", got.ISOsCount, got.ISOsBytes)
	}
	if got.KernelsCount != 1 || got.KernelsBytes != 300 {
		t.Fatalf("kernels = %d (%d bytes), want 1 (300)", got.KernelsCount, got.KernelsBytes)
	}
	if got.ArtifactsBytes != 2024 {
		t.Fatalf("artifacts_bytes = %d, want 2024", got.ArtifactsBytes)
	}
}

func TestDetectProcMountsFSType(t *testing.T) {
	mounts := `/dev/sda1 / ext4 rw,relatime 0 0
10.88.0.10:/export/secondary /var/lib/latticeve/templates nfs4 rw,relatime,vers=4.2 0 0
10.88.0.10:/export/primary /mnt/latticeve-primary nfs4 rw,relatime,vers=4.2 0 0
`
	if got := detectProcMountsFSType("/var/lib/latticeve/templates", mounts); got != "nfs4" || !isRemoteFilesystem(got) {
		t.Fatalf("exact mountpoint = %q (remote=%v), want nfs4 (remote=true)", got, isRemoteFilesystem(got))
	}
	if got := detectProcMountsFSType("/var/lib/latticeve/templates/isos", mounts); got != "nfs4" {
		t.Fatalf("subpath = %q, want nfs4", got)
	}
	if got := detectProcMountsFSType("/var/lib/latticeve/templates2", mounts); got != "ext4" || isRemoteFilesystem(got) {
		t.Fatalf("sibling path = %q (remote=%v), want ext4 (remote=false)", got, isRemoteFilesystem(got))
	}
}
