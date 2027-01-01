package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/backup"
	"github.com/latticeve/latticeve/internal/catalog"
)

func (e *VMExecutor) backupSourcePath(poolPath string, task catalog.HostStorageTask) (string, error) {
	projDir := filepath.Join(poolPath, "projects", strings.ToLower(task.ProjectID))
	switch task.BackupSourceType {
	case "vm":
		if !catalog.ValidUUID(task.RootDiskID) {
			return "", errors.New("backup_create vm task requires root_disk_id")
		}
		fileName := "root.qcow2"
		if task.Runtime == "firecracker" {
			fileName = "rootfs.ext4"
		}
		diskID := strings.ToLower(task.RootDiskID)
		p := filepath.Join(projDir, diskID, fileName)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		legacy := filepath.Join(poolPath, diskID, fileName)
		if _, err := os.Stat(legacy); err == nil {
			return legacy, nil
		}
		return "", fmt.Errorf("source VM disk not found for %s", diskID)
	case "volume":
		if !catalog.ValidUUID(task.VolumeID) {
			return "", errors.New("backup_create volume task requires volume_id")
		}
		p, err := volumeArtifactPath(poolPath, task.ProjectID, task.VolumeID, task.Format)
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("source volume disk not found for %s", task.VolumeID)
	default:
		return "", fmt.Errorf("unsupported backup source type %q", task.BackupSourceType)
	}
}

func (e *VMExecutor) backupRestoreDestPath(poolPath string, task catalog.HostStorageTask) (string, error) {
	projDir := filepath.Join(poolPath, "projects", strings.ToLower(task.ProjectID))
	switch task.BackupSourceType {
	case "vm":
		if !catalog.ValidUUID(task.RootDiskID) {
			return "", errors.New("backup_restore vm task requires root_disk_id")
		}
		fileName := "root.qcow2"
		if task.Runtime == "firecracker" {
			fileName = "rootfs.ext4"
		}
		return filepath.Join(projDir, strings.ToLower(task.RootDiskID), fileName), nil
	case "volume":
		if !catalog.ValidUUID(task.VolumeID) {
			return "", errors.New("backup_restore volume task requires volume_id")
		}
		return volumeArtifactPath(poolPath, task.ProjectID, task.VolumeID, task.Format)
	default:
		return "", fmt.Errorf("unsupported backup source type %q", task.BackupSourceType)
	}
}

const (
	defaultBackupTransferTimeout = 2 * time.Hour
	minBackupTransferTimeout     = 10 * time.Second
)

func backupTransferTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("LATTICEVE_BACKUP_TRANSFER_TIMEOUT"))
	if raw == "" {
		return defaultBackupTransferTimeout
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < minBackupTransferTimeout {
		return defaultBackupTransferTimeout
	}
	return d
}

func ensureBackupContextTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, backupTransferTimeout())
}

func (e *VMExecutor) storageBackupCreate(ctx context.Context, task catalog.HostStorageTask) (*catalog.HostBackupResult, error) {
	if !catalog.ValidUUID(task.BackupID) || strings.TrimSpace(task.BackupObjectKey) == "" {
		return nil, errors.New("invalid backup_create task")
	}
	ctx, cancel := ensureBackupContextTimeout(ctx)
	defer cancel()
	_, poolPath, err := e.storagePool(task.StoragePoolID, task.PoolPath)
	if err != nil {
		return nil, err
	}
	repo, err := backup.NewRepositoryFromHostConfig(task.BackupTarget)
	if err != nil {
		return nil, err
	}
	srcPath, err := e.backupSourcePath(poolPath, task)
	if err != nil {
		return nil, err
	}
	// Take a stable point-in-time local snapshot before uploading. Quiesce or
	// pause the source VM only while this local copy is made; the long off-host
	// upload then operates on an immutable staged file.
	stageDir, err := os.MkdirTemp(poolPath, ".backup-stage-*")
	if err != nil {
		return nil, fmt.Errorf("create backup staging directory: %w", err)
	}
	defer os.RemoveAll(stageDir)
	stagePath := filepath.Join(stageDir, "disk.img")
	if err := e.withQuiescedVM(ctx, task, func() error {
		return copyFileAtomic(ctx, srcPath, stagePath)
	}); err != nil {
		return nil, fmt.Errorf("stage backup disk: %w", err)
	}
	size, digest, err := repo.PutFile(ctx, task.BackupObjectKey+"/disk.img", stagePath)
	if err != nil {
		return nil, fmt.Errorf("upload backup disk: %w", err)
	}
	meta, _ := json.Marshal(map[string]any{
		"backup_id":   task.BackupID,
		"source_type": task.BackupSourceType,
		"size_bytes":  size,
		"sha256":      digest,
	})
	if _, _, err := repo.PutBytes(ctx, task.BackupObjectKey+"/manifest.json", meta, "application/json"); err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = repo.Delete(cleanupCtx, task.BackupObjectKey+"/disk.img")
		cleanupCancel()
		return nil, fmt.Errorf("upload backup manifest: %w", err)
	}
	return &catalog.HostBackupResult{SizeBytes: size, SHA256: digest}, nil
}

func (e *VMExecutor) storageBackupRestore(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.BackupID) || strings.TrimSpace(task.BackupObjectKey) == "" {
		return errors.New("invalid backup_restore task")
	}
	ctx, cancel := ensureBackupContextTimeout(ctx)
	defer cancel()
	pool, poolPath, err := e.storagePool(task.StoragePoolID, task.PoolPath)
	if err != nil {
		return err
	}
	repo, err := backup.NewRepositoryFromHostConfig(task.BackupTarget)
	if err != nil {
		return err
	}
	if task.BackupSourceType == "vm" {
		if !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.RootDiskID) || task.SizeBytes <= 0 || task.SizeBytes%512 != 0 {
			return errors.New("invalid VM backup restore task")
		}
		projRoot, projPath, err := openBackupProjectRoot(pool, poolPath, task.ProjectID)
		if err != nil {
			return err
		}
		defer projRoot.Close()
		identity := DiskIdentity{
			DiskID:       task.RootDiskID,
			VMID:         task.VMID,
			HostID:       e.HostID,
			PoolID:       task.StoragePoolID,
			ProjectID:    strings.ToLower(task.ProjectID),
			VMGeneration: 1,
			SizeBytes:    task.SizeBytes,
		}
		return WithLocalDiskLock(projRoot, task.RootDiskID, func() error {
			if _, err := initializeRootDiskLocked(projRoot, identity); err != nil {
				return err
			}
			fileName := "root.qcow2"
			format := "qcow2"
			if task.Runtime == "firecracker" {
				fileName = "rootfs.ext4"
				format = "raw"
			}
			destPath := filepath.Join(projPath, strings.ToLower(task.RootDiskID), fileName)
			if _, _, err := repo.GetToFile(ctx, task.BackupObjectKey+"/disk.img", destPath, task.BackupSHA256); err != nil {
				return fmt.Errorf("download backup disk: %w", err)
			}
			if err := resizeVolumeArtifact(ctx, e.Runner, destPath, format, task.SizeBytes); err != nil {
				return fmt.Errorf("restore root disk size: %w", err)
			}
			var state DiskArtifactState
			var inspectErr error
			if task.Runtime == "firecracker" {
				state, inspectErr = InspectExt4RootDisk(projRoot, identity)
			} else {
				state, inspectErr = InspectRootDisk(projRoot, identity)
			}
			if inspectErr != nil {
				return inspectErr
			}
			if state != DiskPresent {
				return fmt.Errorf("restored root disk %s is not ready (state=%s)", task.RootDiskID, state)
			}
			return nil
		})
	}
	destPath, err := e.backupRestoreDestPath(poolPath, task)
	if err != nil {
		return err
	}
	if task.BackupSourceType == "volume" {
		if rel, relErr := filepath.Rel(poolPath, filepath.Dir(destPath)); relErr == nil && !strings.HasPrefix(rel, "..") {
			if err := ensureDirAllUnderBase(poolPath, rel, 0o711); err != nil {
				return err
			}
		} else if err := ensureDirAllMode(filepath.Dir(destPath), 0o711); err != nil {
			return err
		}
	}
	if _, _, err := repo.GetToFile(ctx, task.BackupObjectKey+"/disk.img", destPath, task.BackupSHA256); err != nil {
		return fmt.Errorf("download backup disk: %w", err)
	}
	if task.BackupSourceType == "volume" {
		if err := resizeVolumeArtifact(ctx, e.Runner, destPath, task.Format, task.SizeBytes); err != nil {
			return fmt.Errorf("restore volume disk size: %w", err)
		}
	}
	return nil
}

func openBackupProjectRoot(pool *os.Root, poolPath, projectID string) (*os.Root, string, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, "", errors.New("invalid backup project ID")
	}
	if err := ensureDirMode(pool, "projects", 0o711); err != nil {
		return nil, "", err
	}
	rel := filepath.Join("projects", strings.ToLower(projectID))
	if err := ensureDirMode(pool, rel, 0o711); err != nil {
		return nil, "", err
	}
	root, err := pool.OpenRoot(rel)
	if err != nil {
		return nil, "", err
	}
	return root, filepath.Join(poolPath, rel), nil
}

func (e *VMExecutor) storageBackupDelete(ctx context.Context, task catalog.HostStorageTask) error {
	if strings.TrimSpace(task.BackupObjectKey) == "" {
		return errors.New("invalid backup_delete task")
	}
	repo, err := backup.NewRepositoryFromHostConfig(task.BackupTarget)
	if err != nil {
		return err
	}
	if err := repo.Delete(ctx, task.BackupObjectKey+"/disk.img"); err != nil {
		return err
	}
	return repo.Delete(ctx, task.BackupObjectKey+"/manifest.json")
}

// CleanupStaleBackupStaging removes leftover .backup-stage-* directories from
// configured storage pools. Call on host-agent startup before accepting tasks.
func (e *VMExecutor) CleanupStaleBackupStaging() error {
	if e == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(e.PoolPaths))
	var errs []error
	for _, raw := range e.PoolPaths {
		poolPath := strings.TrimSpace(raw)
		if poolPath == "" {
			continue
		}
		clean := filepath.Clean(poolPath)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		entries, err := os.ReadDir(clean)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("read storage pool %s: %w", clean, err))
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			isStaleDir := entry.IsDir() && (strings.HasPrefix(name, ".backup-stage-") ||
				strings.HasPrefix(name, ".latticeve-clone-") ||
				strings.HasPrefix(name, ".cidata-work-"))
			isStaleFile := !entry.IsDir() && (strings.HasPrefix(name, ".latticeve-copy-") ||
				(strings.HasPrefix(name, ".iso-download-") && strings.HasSuffix(name, ".tmp")))
			if !isStaleDir && !isStaleFile {
				continue
			}
			if err := os.RemoveAll(filepath.Join(clean, name)); err != nil {
				errs = append(errs, fmt.Errorf("remove stale backup staging entry %s: %w", name, err))
			}
		}
	}
	return errors.Join(errs...)
}
