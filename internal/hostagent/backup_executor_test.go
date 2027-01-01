package hostagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestBackupExecutorVMRestoreWritesOwnershipMetadata(t *testing.T) {
	const (
		projID     = "11111111-1111-4111-8111-111111111111"
		poolA      = "22222222-2222-4222-8222-222222222222"
		poolB      = "33333333-3333-4333-8333-333333333333"
		srcVM      = "44444444-4444-4444-8444-444444444444"
		dstVM      = "55555555-5555-4555-8555-555555555555"
		srcDisk    = "66666666-6666-4666-8666-666666666666"
		dstDisk    = "77777777-7777-4777-8777-777777777777"
		backupID   = "88888888-8888-4888-8888-888888888888"
		hostID     = "99999999-9999-4999-8999-999999999999"
		objectBase = "projects/" + projID + "/vm/" + srcVM + "/" + backupID
	)
	dirA, dirB, repoDir := t.TempDir(), t.TempDir(), t.TempDir()
	srcDiskDir := filepath.Join(dirA, "projects", projID, srcDisk)
	if err := os.MkdirAll(srcDiskDir, 0o750); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 512)
	copy(want, []byte("firecracker-vm-backup-payload"))
	if err := os.WriteFile(filepath.Join(srcDiskDir, "rootfs.ext4"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	rootA, err := os.OpenRoot(dirA)
	if err != nil {
		t.Fatal(err)
	}
	defer rootA.Close()
	rootB, err := os.OpenRoot(dirB)
	if err != nil {
		t.Fatal(err)
	}
	defer rootB.Close()
	execA := &VMExecutor{HostID: hostID, Pools: map[string]*os.Root{poolA: rootA}, PoolPaths: map[string]string{poolA: dirA}}
	execB := &VMExecutor{HostID: hostID, Pools: map[string]*os.Root{poolB: rootB}, PoolPaths: map[string]string{poolB: dirB}}
	targetCfg := &catalog.HostBackupTargetConfig{Kind: "nfs", NFSLocalPath: repoDir}

	_, res, err := execA.ExecuteWithBackupResult(context.Background(), catalog.HostVMTask{
		JobID: "j1",
		Storage: &catalog.HostStorageTask{
			Kind:             "backup_create",
			ProjectID:        projID,
			VMID:             srcVM,
			Runtime:          "firecracker",
			RootDiskID:       srcDisk,
			SizeBytes:        int64(len(want)),
			StoragePoolID:    poolA,
			PoolPath:         dirA,
			BackupID:         backupID,
			BackupSourceType: "vm",
			BackupObjectKey:  objectBase,
			BackupTarget:     targetCfg,
		},
	})
	if err != nil || res == nil || res.SizeBytes != int64(len(want)) {
		t.Fatalf("backup_create vm: res=%+v err=%v", res, err)
	}
	if err := execB.Execute(context.Background(), catalog.HostVMTask{
		JobID: "j2",
		Storage: &catalog.HostStorageTask{
			Kind:             "backup_restore",
			ProjectID:        projID,
			VMID:             dstVM,
			Runtime:          "firecracker",
			RootDiskID:       dstDisk,
			SizeBytes:        int64(len(want)),
			StoragePoolID:    poolB,
			PoolPath:         dirB,
			BackupID:         backupID,
			BackupSourceType: "vm",
			BackupObjectKey:  objectBase,
			BackupSHA256:     res.SHA256,
			BackupTarget:     targetCfg,
		},
	}); err != nil {
		t.Fatalf("backup_restore vm: %v", err)
	}
	restoredDir := filepath.Join(dirB, "projects", projID, dstDisk)
	got, err := os.ReadFile(filepath.Join(restoredDir, "rootfs.ext4"))
	if err != nil || string(got) != string(want) {
		t.Fatalf("restored VM root disk mismatch: err=%v", err)
	}
	owner, err := os.ReadFile(filepath.Join(restoredDir, "owner.json"))
	if err != nil {
		t.Fatalf("restored VM owner.json missing: %v", err)
	}
	for _, needle := range []string{dstDisk, dstVM, hostID, poolB, `"vm_generation":1`, `"size_bytes":512`} {
		if !strings.Contains(string(owner), needle) {
			t.Fatalf("owner.json missing %q: %s", needle, owner)
		}
	}
	projRootB, err := os.OpenRoot(filepath.Join(dirB, "projects", projID))
	if err != nil {
		t.Fatal(err)
	}
	defer projRootB.Close()
	state, err := InspectExt4RootDisk(projRootB, DiskIdentity{
		DiskID: dstDisk, VMID: dstVM, HostID: hostID, PoolID: poolB,
		ProjectID: projID, VMGeneration: 1, SizeBytes: int64(len(want)),
	})
	if err != nil || state != DiskPresent {
		t.Fatalf("restored VM inspection state=%s err=%v", state, err)
	}
}

func TestBackupExecutorCreateCrossHostRestoreAndDelete(t *testing.T) {
	const (
		projID   = "11111111-1111-4111-8111-111111111111"
		poolA    = "22222222-2222-4222-8222-222222222222"
		poolB    = "33333333-3333-4333-8333-333333333333"
		volSrc   = "44444444-4444-4444-8444-444444444444"
		volDst   = "55555555-5555-4555-8555-555555555555"
		backupID = "66666666-6666-4666-8666-666666666666"
	)

	dirA := t.TempDir()
	dirB := t.TempDir()
	repoDir := t.TempDir()

	srcDir := filepath.Join(dirA, "projects", projID, "volumes", volSrc)
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 512)
	copy(want, []byte("volume-backup-cross-host-payload"))
	if err := os.WriteFile(filepath.Join(srcDir, "data.raw"), want, 0o640); err != nil {
		t.Fatal(err)
	}

	rootA, err := os.OpenRoot(dirA)
	if err != nil {
		t.Fatal(err)
	}
	defer rootA.Close()
	rootB, err := os.OpenRoot(dirB)
	if err != nil {
		t.Fatal(err)
	}
	defer rootB.Close()

	execA := &VMExecutor{Pools: map[string]*os.Root{poolA: rootA}, PoolPaths: map[string]string{poolA: dirA}}
	execB := &VMExecutor{Pools: map[string]*os.Root{poolB: rootB}, PoolPaths: map[string]string{poolB: dirB}}
	targetCfg := &catalog.HostBackupTargetConfig{Kind: "nfs", NFSLocalPath: repoDir}
	objKey := "projects/" + projID + "/volume/" + volSrc + "/" + backupID

	_, res, err := execA.ExecuteWithBackupResult(context.Background(), catalog.HostVMTask{
		JobID: "j1",
		Storage: &catalog.HostStorageTask{
			Kind:             "backup_create",
			ProjectID:        projID,
			VolumeID:         volSrc,
			Format:           "raw",
			StoragePoolID:    poolA,
			PoolPath:         dirA,
			BackupID:         backupID,
			BackupSourceType: "volume",
			BackupObjectKey:  objKey,
			BackupTarget:     targetCfg,
		},
	})
	if err != nil || res == nil || res.SizeBytes != int64(len(want)) || res.SHA256 == "" {
		t.Fatalf("backup_create: res=%+v err=%v", res, err)
	}

	if err := execB.Execute(context.Background(), catalog.HostVMTask{
		JobID: "j2",
		Storage: &catalog.HostStorageTask{
			Kind:             "backup_restore",
			ProjectID:        projID,
			VolumeID:         volDst,
			Format:           "raw",
			SizeBytes:        int64(len(want)),
			StoragePoolID:    poolB,
			PoolPath:         dirB,
			BackupID:         backupID,
			BackupSourceType: "volume",
			BackupObjectKey:  objKey,
			BackupSHA256:     res.SHA256,
			BackupTarget:     targetCfg,
		},
	}); err != nil {
		t.Fatalf("backup_restore: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dirB, "projects", projID, "volumes", volDst, "data.raw"))
	if err != nil || string(got) != string(want) {
		t.Fatalf("restored volume mismatch: %q err=%v", string(got), err)
	}

	if err := execA.Execute(context.Background(), catalog.HostVMTask{
		JobID: "j3",
		Storage: &catalog.HostStorageTask{
			Kind:             "backup_delete",
			ProjectID:        projID,
			BackupID:         backupID,
			BackupSourceType: "volume",
			BackupObjectKey:  objKey,
			BackupTarget:     targetCfg,
		},
	}); err != nil {
		t.Fatalf("backup_delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, objKey, "disk.img")); !os.IsNotExist(err) {
		t.Fatalf("expected backup disk removed, err=%v", err)
	}
}

func TestCleanupStaleBackupStaging(t *testing.T) {
	poolDir := t.TempDir()
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	staleDir := filepath.Join(poolDir, ".backup-stage-12345")
	keepDir := filepath.Join(poolDir, "projects", "keep")
	keepDotDir := filepath.Join(poolDir, ".other-dotdir")
	keepDotFile := filepath.Join(poolDir, ".backup-stage-file")
	for _, dir := range []string{staleDir, keepDir, keepDotDir} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(staleDir, "disk.img"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keepDotFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	exec := &VMExecutor{PoolPaths: map[string]string{
		"p1": poolDir,
		"p2": filepath.Clean(poolDir) + string(filepath.Separator),
		"p3": missingDir,
	}}
	if err := exec.CleanupStaleBackupStaging(); err != nil {
		t.Fatalf("CleanupStaleBackupStaging: %v", err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale staging dir removed, err=%v", err)
	}
	for _, path := range []string{keepDir, keepDotDir, keepDotFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected %s to remain, err=%v", path, err)
		}
	}
}

func TestBackupExecutorCleansUpOrphanDiskOnManifestFailure(t *testing.T) {
	const (
		projID   = "11111111-1111-4111-8111-111111111111"
		poolID   = "22222222-2222-4222-8222-222222222222"
		volID    = "44444444-4444-4444-8444-444444444444"
		backupID = "66666666-6666-4666-8666-666666666666"
	)
	poolDir := t.TempDir()
	repoDir := t.TempDir()
	objKey := "projects/" + projID + "/volume/" + volID + "/" + backupID

	srcDir := filepath.Join(poolDir, "projects", projID, "volumes", volID)
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "data.raw"), make([]byte, 512), 0o640); err != nil {
		t.Fatal(err)
	}
	// Pre-create manifest.json as a directory so renaming the manifest file fails.
	if err := os.MkdirAll(filepath.Join(repoDir, objKey, "manifest.json"), 0o750); err != nil {
		t.Fatal(err)
	}
	poolRoot, err := os.OpenRoot(poolDir)
	if err != nil {
		t.Fatal(err)
	}
	defer poolRoot.Close()
	exec := &VMExecutor{Pools: map[string]*os.Root{poolID: poolRoot}, PoolPaths: map[string]string{poolID: poolDir}}
	_, _, err = exec.ExecuteWithBackupResult(context.Background(), catalog.HostVMTask{
		JobID: "j-manifest-fail",
		Storage: &catalog.HostStorageTask{
			Kind:             "backup_create",
			ProjectID:        projID,
			VolumeID:         volID,
			Format:           "raw",
			StoragePoolID:    poolID,
			PoolPath:         poolDir,
			BackupID:         backupID,
			BackupSourceType: "volume",
			BackupObjectKey:  objKey,
			BackupTarget:     &catalog.HostBackupTargetConfig{Kind: "nfs", NFSLocalPath: repoDir},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "upload backup manifest") {
		t.Fatalf("expected manifest upload error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(repoDir, objKey, "disk.img")); !os.IsNotExist(statErr) {
		t.Fatalf("expected orphaned disk.img to be cleaned up, statErr=%v", statErr)
	}
}
