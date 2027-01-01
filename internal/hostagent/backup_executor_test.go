package hostagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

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

	srcDir := filepath.Join(dirA, "projects", projID, "volumes")
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	want := []byte("volume-backup-cross-host-payload")
	if err := os.WriteFile(filepath.Join(srcDir, volSrc+".raw"), want, 0o640); err != nil {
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
	got, err := os.ReadFile(filepath.Join(dirB, "projects", projID, "volumes", volDst+".raw"))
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
