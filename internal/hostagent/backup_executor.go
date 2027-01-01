package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
		ext := "raw"
		if task.Format == "qcow2" {
			ext = "qcow2"
		}
		volFile := strings.ToLower(task.VolumeID) + "." + ext
		p := filepath.Join(projDir, "volumes", volFile)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		legacy := filepath.Join(poolPath, "volumes", volFile)
		if _, err := os.Stat(legacy); err == nil {
			return legacy, nil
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
		ext := "raw"
		if task.Format == "qcow2" {
			ext = "qcow2"
		}
		return filepath.Join(projDir, "volumes", strings.ToLower(task.VolumeID)+"."+ext), nil
	default:
		return "", fmt.Errorf("unsupported backup source type %q", task.BackupSourceType)
	}
}

func (e *VMExecutor) storageBackupCreate(ctx context.Context, task catalog.HostStorageTask) (*catalog.HostBackupResult, error) {
	if !catalog.ValidUUID(task.BackupID) || strings.TrimSpace(task.BackupObjectKey) == "" {
		return nil, errors.New("invalid backup_create task")
	}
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
	size, digest, err := repo.PutFile(ctx, task.BackupObjectKey+"/disk.img", srcPath)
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
		return nil, fmt.Errorf("upload backup manifest: %w", err)
	}
	return &catalog.HostBackupResult{SizeBytes: size, SHA256: digest}, nil
}

func (e *VMExecutor) storageBackupRestore(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.BackupID) || strings.TrimSpace(task.BackupObjectKey) == "" {
		return errors.New("invalid backup_restore task")
	}
	_, poolPath, err := e.storagePool(task.StoragePoolID, task.PoolPath)
	if err != nil {
		return err
	}
	repo, err := backup.NewRepositoryFromHostConfig(task.BackupTarget)
	if err != nil {
		return err
	}
	destPath, err := e.backupRestoreDestPath(poolPath, task)
	if err != nil {
		return err
	}
	if _, _, err := repo.GetToFile(ctx, task.BackupObjectKey+"/disk.img", destPath, task.BackupSHA256); err != nil {
		return fmt.Errorf("download backup disk: %w", err)
	}
	return nil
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
