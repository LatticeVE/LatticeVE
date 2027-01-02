package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

func (e *VMExecutor) executeStorage(ctx context.Context, task catalog.HostStorageTask) error {
	_, err := e.executeStorageWithResult(ctx, task)
	return err
}

func (e *VMExecutor) executeStorageWithResult(ctx context.Context, task catalog.HostStorageTask) (string, error) {
	return e.executeStorageWithJobResult(ctx, "", 0, task)
}

func (e *VMExecutor) executeStorageWithJobResult(ctx context.Context, jobID string, fence int64, task catalog.HostStorageTask) (string, error) {
	if e == nil || !catalog.ValidUUID(task.ProjectID) || strings.TrimSpace(task.Kind) == "" {
		return "", errors.New("invalid storage task")
	}
	switch task.Kind {
	case "volume_attach":
		return "", e.storageVolumeAttach(ctx, task)
	case "volume_detach":
		return "", e.storageVolumeDetach(ctx, task)
	case "volume_resize":
		return "", e.storageVolumeResize(ctx, task)
	case "volume_delete":
		return "", e.storageVolumeDelete(ctx, task)
	case "volume_snapshot_create":
		return "", e.storageVolumeSnapshotCreate(ctx, task)
	case "volume_snapshot_delete":
		return "", e.storageSnapshotDelete(ctx, task.ProjectID, task.StoragePoolID, task.PoolPath, "snapshots", task.SnapshotID)
	case "volume_clone":
		return "", e.storageVolumeClone(ctx, task)
	case "vm_snapshot_create":
		return "", e.storageVMSnapshotCreate(ctx, task)
	case "vm_snapshot_revert":
		return e.storageVMSnapshotRevert(ctx, task)
	case "vm_snapshot_delete":
		return "", e.storageVMSnapshotDelete(ctx, task)
	case "vm_snapshot_clone":
		return "", e.storageVMSnapshotClone(ctx, task)
	case "vm_clone":
		return "", e.storageVMClone(ctx, task)
	case "vm_export_template":
		return "", e.storageVMExportTemplate(ctx, jobID, fence, task)
	case "backup_create":
		_, err := e.storageBackupCreate(ctx, task)
		return "", err
	case "backup_restore":
		return "", e.storageBackupRestore(ctx, task)
	case "backup_delete":
		return "", e.storageBackupDelete(ctx, task)
	default:
		return "", fmt.Errorf("unsupported storage action %q", task.Kind)
	}
}

func (e *VMExecutor) storageVMExportTemplate(ctx context.Context, jobID string, fence int64, task catalog.HostStorageTask) error {
	fromSnapshot := catalog.ValidUUID(task.SourceSnapshotID)
	if !catalog.ValidUUID(task.TemplateID) || (!fromSnapshot && (!catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.RootDiskID))) {
		return errors.New("invalid vm_export_template task")
	}
	uploader, ok := e.Templates.(TemplateUploader)
	if !ok || uploader == nil {
		return errors.New("template uploader is not configured")
	}
	_, poolPath, err := e.storagePool(task.StoragePoolID, task.PoolPath)
	if err != nil {
		return err
	}
	var srcPath string
	if fromSnapshot {
		rootDisk := catalog.HostStorageDisk{Kind: "root", DiskID: task.RootDiskID}
		if len(task.Disks) > 0 {
			rootDisk = task.Disks[0]
		}
		key, keyErr := storageDiskKey(rootDisk)
		if keyErr != nil {
			return keyErr
		}
		srcPath, err = vmSnapshotArtifactPath(poolPath, task.ProjectID, task.SourceSnapshotID, key)
		if err != nil {
			return err
		}
		info, statErr := os.Stat(srcPath)
		if statErr != nil {
			return fmt.Errorf("source snapshot root disk not found: %w", statErr)
		}
		if !info.Mode().IsRegular() {
			return errors.New("source snapshot root disk is not a regular file")
		}
	} else {
		if task.Runtime != "firecracker" {
			if e.Libvirt == nil {
				return errors.New("libvirt manager is not configured")
			}
			domState, err := e.Libvirt.DomainState(ctx, task.VMID)
			if err != nil {
				return err
			}
			if domState != "shut off" && domState != "missing" {
				return fmt.Errorf("VM %s must be stopped before creating a template (state=%s)", task.VMID, domState)
			}
		} else {
			if e.Firecracker == nil {
				return errors.New("firecracker manager is not configured")
			}
			if e.Firecracker.HasRunningUnit(ctx, task.VMID) {
				return fmt.Errorf("VM %s must be stopped before creating a template", task.VMID)
			}
		}

		fileName := "root.qcow2"
		if task.Runtime == "firecracker" {
			fileName = "rootfs.ext4"
		}
		diskID := strings.ToLower(task.RootDiskID)
		projPath := filepath.Join(poolPath, "projects", strings.ToLower(task.ProjectID), diskID, fileName)
		legacyPath := filepath.Join(poolPath, diskID, fileName)
		srcPath = projPath
		if _, statErr := os.Stat(srcPath); errors.Is(statErr, fs.ErrNotExist) {
			srcPath = legacyPath
		}
		if _, statErr := os.Stat(srcPath); statErr != nil {
			return fmt.Errorf("source VM root disk not found: %w", statErr)
		}
	}

	uploadPath := srcPath
	if task.Runtime != "firecracker" {
		tmpDir := filepath.Join(poolPath, ".export-tmp")
		if err := os.MkdirAll(tmpDir, 0o700); err != nil {
			return fmt.Errorf("create export temp dir: %w", err)
		}
		tmpRaw := filepath.Join(tmpDir, strings.ToLower(task.TemplateID)+".raw")
		defer os.Remove(tmpRaw)
		runner := e.Runner
		if runner == nil {
			runner = SystemCmdRunner{}
		}
		if out, runErr := runner.Run(ctx, "qemu-img", "convert", "-f", "qcow2", "-O", "raw", srcPath, tmpRaw); runErr != nil {
			return fmt.Errorf("convert VM root disk to raw: %w (%s)", runErr, strings.TrimSpace(string(out)))
		}
		uploadPath = tmpRaw
	}

	f, err := os.Open(uploadPath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() <= 0 || info.Size()%512 != 0 {
		return fmt.Errorf("exported root disk size %d is not positive and 512-byte aligned", info.Size())
	}
	uploadCtx, cancel := context.WithTimeout(ctx, 60*time.Minute)
	defer cancel()
	return uploader.UploadExportTemplate(uploadCtx, jobID, fence, task.TemplateID, f, info.Size())
}

func (e *VMExecutor) storageVolumeDelete(ctx context.Context, task catalog.HostStorageTask) error {
	_, poolPath, err := e.storagePool(task.StoragePoolID, task.PoolPath)
	if err != nil {
		return err
	}
	path, err := volumeArtifactPath(poolPath, task.ProjectID, task.VolumeID, task.Format)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if err := syncDirPath(dir); err != nil {
		return err
	}
	_ = os.Remove(dir)
	return nil
}

func (e *VMExecutor) storagePool(poolID, poolPath string) (*os.Root, string, error) {
	if !catalog.ValidUUID(poolID) || poolPath == "" {
		return nil, "", errors.New("invalid storage pool reference")
	}
	key := strings.ToLower(poolID)
	root := e.Pools[key]
	configured := e.PoolPaths[key]
	if root == nil || configured == "" || filepath.Clean(configured) != filepath.Clean(poolPath) {
		return nil, "", fmt.Errorf("storage pool %s is not mounted on this host", poolID)
	}
	return root, configured, nil
}

func volumeArtifactPath(poolPath, projectID, volumeID, format string) (string, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(volumeID) {
		return "", errors.New("invalid volume artifact reference")
	}
	fileName := "data.raw"
	if format == "qcow2" {
		fileName = "data.qcow2"
	} else if format != "" && format != "raw" {
		return "", fmt.Errorf("unsupported volume format %q", format)
	}
	return filepath.Join(poolPath, "projects", strings.ToLower(projectID), "volumes", strings.ToLower(volumeID), fileName), nil
}

func volumeSnapshotArtifactPath(poolPath, projectID, snapshotID string) (string, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
		return "", errors.New("invalid volume snapshot reference")
	}
	return filepath.Join(poolPath, "projects", strings.ToLower(projectID), "snapshots", strings.ToLower(snapshotID), "data.img"), nil
}

func vmSnapshotArtifactPath(poolPath, projectID, snapshotID, key string) (string, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) || key == "" || strings.ContainsAny(key, `/\`) {
		return "", errors.New("invalid VM snapshot reference")
	}
	return filepath.Join(poolPath, "projects", strings.ToLower(projectID), "vm-snapshots", strings.ToLower(snapshotID), key+".img"), nil
}

func storageDiskKey(disk catalog.HostStorageDisk) (string, error) {
	switch disk.Kind {
	case "root":
		if !catalog.ValidUUID(disk.DiskID) {
			return "", errors.New("invalid root disk reference")
		}
		return "root", nil
	case "data":
		if !catalog.ValidUUID(disk.VolumeID) {
			return "", errors.New("invalid data volume reference")
		}
		return "volume-" + strings.ToLower(disk.VolumeID), nil
	default:
		return "", fmt.Errorf("unsupported snapshot disk kind %q", disk.Kind)
	}
}

func (e *VMExecutor) resolveRootArtifactPath(pool *os.Root, poolPath, projectID, diskID, runtime string) (string, error) {
	if !catalog.ValidUUID(diskID) || !catalog.ValidUUID(projectID) {
		return "", errors.New("invalid root disk reference")
	}
	fileName := "root.qcow2"
	if runtime == "firecracker" {
		fileName = "rootfs.ext4"
	}
	name := strings.ToLower(diskID)
	if _, err := pool.Lstat(name); err == nil {
		return filepath.Join(poolPath, name, fileName), nil
	}
	return filepath.Join(poolPath, "projects", strings.ToLower(projectID), name, fileName), nil
}

func (e *VMExecutor) storageVolumeAttach(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.VolumeID) || !validDataDeviceName(task.DeviceName) {
		return errors.New("invalid volume attach request")
	}
	if task.Runtime != "firecracker" && task.Runtime != "" && e.Libvirt == nil {
		return errors.New("libvirt runtime is not configured on this host")
	}
	if task.Runtime == "firecracker" {
		if e.Firecracker == nil {
			return errors.New("firecracker runtime is not configured on this host")
		}
		if task.Format != "" && task.Format != "raw" {
			return fmt.Errorf("firecracker data volume %s must use raw format", task.VolumeID)
		}
	}
	if _, _, err := e.storagePool(task.StoragePoolID, task.PoolPath); err != nil {
		return err
	}
	volPath, err := e.ensureDataVolume(ctx, task.ProjectID, catalog.HostVMVolume{
		VolumeID:      task.VolumeID,
		DeviceName:    task.DeviceName,
		Format:        task.Format,
		SizeBytes:     task.SizeBytes,
		StoragePoolID: task.StoragePoolID,
	})
	if err != nil {
		return err
	}
	if task.Runtime == "firecracker" {
		return e.Firecracker.AddDrive(ctx, task.VMID, task.DeviceName, volPath)
	}
	return e.Libvirt.AttachDisk(ctx, task.VMID, volPath, task.DeviceName, task.Format)
}

func (e *VMExecutor) storageVolumeDetach(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.VMID) || !validDataDeviceName(task.DeviceName) {
		return errors.New("invalid volume detach request")
	}
	if task.Runtime == "firecracker" {
		return errors.New("firecracker online volume detach is not supported; stop the microVM and detach it while stopped")
	}
	if e.Libvirt == nil {
		return errors.New("libvirt runtime is not configured on this host")
	}
	state, err := e.Libvirt.DomainState(ctx, task.VMID)
	if err != nil {
		return err
	}
	if state == "missing" || state == "shut off" {
		return nil
	}
	return e.Libvirt.DetachDisk(ctx, task.VMID, task.DeviceName)
}

func (e *VMExecutor) storageVolumeResize(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.VolumeID) || task.SizeBytes <= 0 || task.SizeBytes%512 != 0 {
		return errors.New("invalid volume resize request")
	}
	if task.Runtime == "firecracker" {
		return errors.New("firecracker online volume resize is not supported; stop the microVM and resize it while stopped")
	}
	if _, _, err := e.storagePool(task.StoragePoolID, task.PoolPath); err != nil {
		return err
	}
	if _, err := e.ensureDataVolume(ctx, task.ProjectID, catalog.HostVMVolume{
		VolumeID:      task.VolumeID,
		DeviceName:    task.DeviceName,
		Format:        task.Format,
		SizeBytes:     task.SizeBytes,
		StoragePoolID: task.StoragePoolID,
	}); err != nil {
		return err
	}
	if e.Libvirt == nil {
		return errors.New("libvirt runtime is not configured on this host")
	}
	state, err := e.Libvirt.DomainState(ctx, task.VMID)
	if err != nil {
		return err
	}
	if state == "running" || state == "paused" {
		return e.Libvirt.BlockResize(ctx, task.VMID, task.DeviceName, task.SizeBytes)
	}
	if state == "shut off" || state == "missing" {
		return nil
	}
	return fmt.Errorf("cannot resize volume while VM is in state %q", state)
}

func (e *VMExecutor) storageVolumeSnapshotCreate(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.VolumeID) || !catalog.ValidUUID(task.SnapshotID) {
		return errors.New("invalid volume snapshot request")
	}
	_, poolPath, err := e.storagePool(task.StoragePoolID, task.PoolPath)
	if err != nil {
		return err
	}
	src, err := volumeArtifactPath(poolPath, task.ProjectID, task.VolumeID, task.Format)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && task.SizeBytes > 0 && task.SizeBytes%512 == 0 {
			if src, err = e.ensureDataVolume(ctx, task.ProjectID, catalog.HostVMVolume{
				VolumeID:      task.VolumeID,
				Format:        task.Format,
				SizeBytes:     task.SizeBytes,
				StoragePoolID: task.StoragePoolID,
			}); err != nil {
				return err
			}
			info, err = os.Stat(src)
		}
		if err != nil {
			return fmt.Errorf("volume artifact is not available: %w", err)
		}
	}
	if !info.Mode().IsRegular() {
		return errors.New("volume artifact is not a regular file")
	}
	dst, err := volumeSnapshotArtifactPath(poolPath, task.ProjectID, task.SnapshotID)
	if err != nil {
		return err
	}
	return e.withQuiescedVM(ctx, task, func() error {
		return copyFileAtomic(ctx, src, dst)
	})
}

func (e *VMExecutor) storageSnapshotDelete(ctx context.Context, projectID, poolID, poolPath, category, snapshotID string) error {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
		return errors.New("invalid snapshot delete request")
	}
	_, cleanPath, err := e.storagePool(poolID, poolPath)
	if err != nil {
		return err
	}
	dir := filepath.Join(cleanPath, "projects", strings.ToLower(projectID), category, strings.ToLower(snapshotID))
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return syncDirPath(filepath.Join(cleanPath, "projects", strings.ToLower(projectID), category))
}

func (e *VMExecutor) storageVolumeClone(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.VolumeID) || !catalog.ValidUUID(task.SourceSnapshotID) || task.SizeBytes <= 0 || task.SizeBytes%512 != 0 {
		return errors.New("invalid volume clone request")
	}
	_, poolPath, err := e.storagePool(task.StoragePoolID, task.PoolPath)
	if err != nil {
		return err
	}
	format := task.Format
	if format == "" {
		format = "raw"
	}
	if format != "raw" && format != "qcow2" {
		return fmt.Errorf("unsupported volume format %q", format)
	}
	srcFormat := task.SnapshotFormat
	if srcFormat == "" {
		srcFormat = format
	}
	if srcFormat != "raw" && srcFormat != "qcow2" {
		return fmt.Errorf("unsupported snapshot format %q", srcFormat)
	}
	src, err := volumeSnapshotArtifactPath(poolPath, task.ProjectID, task.SourceSnapshotID)
	if err != nil {
		return err
	}
	if info, err := os.Stat(src); err != nil {
		return fmt.Errorf("source snapshot artifact is not available: %w", err)
	} else if !info.Mode().IsRegular() {
		return errors.New("source snapshot artifact is not a regular file")
	}
	dst, err := volumeArtifactPath(poolPath, task.ProjectID, task.VolumeID, format)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		return resizeVolumeArtifact(ctx, e.Runner, dst, format, task.SizeBytes)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if rel, relErr := filepath.Rel(poolPath, filepath.Dir(dst)); relErr == nil && !strings.HasPrefix(rel, "..") {
		if err := ensureDirAllUnderBase(poolPath, rel, 0o711); err != nil {
			return err
		}
	} else if err := ensureDirAllMode(filepath.Dir(dst), 0o711); err != nil {
		return err
	}
	runner := e.Runner
	if runner == nil {
		runner = SystemCmdRunner{}
	}
	workDir, err := os.MkdirTemp(filepath.Dir(dst), ".latticeve-clone-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workDir)
	tmpName := filepath.Join(workDir, "clone."+format)
	if srcFormat == format {
		if err := copyFileAtomic(ctx, src, tmpName); err != nil {
			return err
		}
	} else {
		if out, err := runner.Run(ctx, "qemu-img", "convert", "-f", srcFormat, "-O", format, src, tmpName); err != nil {
			return fmt.Errorf("convert volume clone: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(tmpName, 0o600); err != nil {
			return err
		}
	}
	if err := resizeVolumeArtifact(ctx, runner, tmpName, format, task.SizeBytes); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDirPath(filepath.Dir(dst))
}

func (e *VMExecutor) storageVMSnapshotCreate(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.SnapshotID) || len(task.Disks) == 0 {
		return errors.New("invalid VM snapshot request")
	}
	type copyPair struct{ src, dst string }
	pairs := make([]copyPair, 0, len(task.Disks))
	for _, disk := range task.Disks {
		root, poolPath, err := e.storagePool(disk.StoragePoolID, disk.PoolPath)
		if err != nil {
			return err
		}
		key, err := storageDiskKey(disk)
		if err != nil {
			return err
		}
		var src string
		switch disk.Kind {
		case "root":
			src, err = e.resolveRootArtifactPath(root, poolPath, task.ProjectID, disk.DiskID, task.Runtime)
		case "data":
			src, err = volumeArtifactPath(poolPath, task.ProjectID, disk.VolumeID, disk.Format)
		}
		if err != nil {
			return err
		}
		if info, err := os.Stat(src); err != nil {
			return fmt.Errorf("snapshot source disk is not available: %w", err)
		} else if !info.Mode().IsRegular() {
			return errors.New("snapshot source disk is not a regular file")
		}
		dst, err := vmSnapshotArtifactPath(poolPath, task.ProjectID, task.SnapshotID, key)
		if err != nil {
			return err
		}
		pairs = append(pairs, copyPair{src: src, dst: dst})
	}
	return e.withQuiescedVM(ctx, task, func() error {
		for _, pair := range pairs {
			if err := copyFileAtomic(ctx, pair.src, pair.dst); err != nil {
				return err
			}
		}
		return nil
	})
}

func (e *VMExecutor) storageVMSnapshotRevert(ctx context.Context, task catalog.HostStorageTask) (string, error) {
	if !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.SnapshotID) || len(task.Disks) == 0 {
		return "", errors.New("invalid VM snapshot revert request")
	}
	pairs := make([]fileCopyPair, 0, len(task.Disks))
	seenDst := make(map[string]bool, len(task.Disks))
	for _, disk := range task.Disks {
		root, poolPath, err := e.storagePool(disk.StoragePoolID, disk.PoolPath)
		if err != nil {
			return "", err
		}
		key, err := storageDiskKey(disk)
		if err != nil {
			return "", err
		}
		src, err := vmSnapshotArtifactPath(poolPath, task.ProjectID, task.SnapshotID, key)
		if err != nil {
			return "", err
		}
		if info, err := os.Stat(src); err != nil {
			return "", fmt.Errorf("snapshot artifact is not available: %w", err)
		} else if !info.Mode().IsRegular() {
			return "", errors.New("snapshot artifact is not a regular file")
		}
		var dst string
		switch disk.Kind {
		case "root":
			dst, err = e.resolveRootArtifactPath(root, poolPath, task.ProjectID, disk.DiskID, task.Runtime)
		case "data":
			dst, err = volumeArtifactPath(poolPath, task.ProjectID, disk.VolumeID, disk.Format)
		}
		if err != nil {
			return "", err
		}
		cleanDst := filepath.Clean(dst)
		if seenDst[cleanDst] {
			return "", fmt.Errorf("duplicate snapshot revert destination %s", cleanDst)
		}
		seenDst[cleanDst] = true
		pairs = append(pairs, fileCopyPair{src: src, dst: cleanDst})
	}
	staged, cleanupTemps, err := stageFileReplacements(ctx, pairs)
	if err != nil {
		return "", err
	}

	restartLibvirt := false
	if task.Runtime == "firecracker" {
		if e.Firecracker == nil {
			cleanupTemps()
			return "", errors.New("firecracker runtime is not configured on this host")
		}
		inactive, err := e.Firecracker.unitInactive(ctx, FirecrackerUnitName(task.VMID))
		if err != nil {
			cleanupTemps()
			return "", fmt.Errorf("check firecracker VM state before snapshot revert: %w", err)
		}
		if !inactive {
			cleanupTemps()
			return "", errors.New("firecracker VM must be stopped before reverting a snapshot")
		}
	} else {
		if e.Libvirt == nil {
			cleanupTemps()
			return "", errors.New("libvirt runtime is not configured on this host")
		}
		state, err := e.Libvirt.DomainState(ctx, task.VMID)
		if err != nil {
			cleanupTemps()
			return "", err
		}
		if state != "shut off" && state != "missing" {
			if err := e.Libvirt.StopDomain(ctx, task.VMID, 10*time.Second); err != nil {
				cleanupTemps()
				return "", err
			}
			restartLibvirt = state == "running" || state == "paused" || state == "blocked" || state == "idle" || state == "in shutdown" || state == "pmsuspended"
		}
	}
	if err := finalizeStagedFileReplacements(staged, cleanupTemps); err != nil {
		return "", err
	}
	if restartLibvirt {
		if err := e.Libvirt.StartDomain(ctx, task.VMID); err != nil {
			return "", err
		}
		return "running", nil
	}
	return "stopped", nil
}

func (e *VMExecutor) storageVMSnapshotDelete(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.ProjectID) || !catalog.ValidUUID(task.SnapshotID) || len(task.Disks) == 0 {
		return errors.New("invalid VM snapshot delete request")
	}
	seen := make(map[string]bool)
	for _, disk := range task.Disks {
		_, poolPath, err := e.storagePool(disk.StoragePoolID, disk.PoolPath)
		if err != nil {
			return err
		}
		key := strings.ToLower(disk.StoragePoolID) + "\x00" + strings.ToLower(poolPath)
		if seen[key] {
			continue
		}
		seen[key] = true
		dir := filepath.Join(poolPath, "projects", strings.ToLower(task.ProjectID), "vm-snapshots", strings.ToLower(task.SnapshotID))
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		if err := syncDirPath(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	return nil
}

func (e *VMExecutor) storageVMSnapshotClone(ctx context.Context, task catalog.HostStorageTask) (err error) {
	if !catalog.ValidUUID(task.ProjectID) || !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.SourceSnapshotID) ||
		len(task.Disks) == 0 || len(task.Disks) != len(task.TargetDisks) {
		return errors.New("invalid VM snapshot clone request")
	}
	var cleanupPaths []string
	succeeded := false
	defer func() {
		if !succeeded {
			for i := len(cleanupPaths) - 1; i >= 0; i-- {
				_ = os.RemoveAll(cleanupPaths[i])
			}
		}
	}()
	for i, srcDisk := range task.Disks {
		dstDisk := task.TargetDisks[i]
		_, poolPath, err := e.storagePool(dstDisk.StoragePoolID, dstDisk.PoolPath)
		if err != nil {
			return err
		}
		key, err := storageDiskKey(srcDisk)
		if err != nil {
			return err
		}
		srcPath, err := vmSnapshotArtifactPath(poolPath, task.ProjectID, task.SourceSnapshotID, key)
		if err != nil {
			return err
		}
		switch dstDisk.Kind {
		case "root":
			if !catalog.ValidUUID(dstDisk.DiskID) {
				return errors.New("invalid target root disk ID")
			}
			diskDir := filepath.Join(poolPath, "projects", strings.ToLower(task.ProjectID), strings.ToLower(dstDisk.DiskID))
			_, statErr := os.Stat(diskDir)
			createdDir := os.IsNotExist(statErr)
			if err := ensureDirAllUnderBase(poolPath, filepath.Join("projects", strings.ToLower(task.ProjectID), strings.ToLower(dstDisk.DiskID)), 0o711); err != nil {
				return err
			}
			if createdDir {
				cleanupPaths = append(cleanupPaths, diskDir)
			}
			fileName := "root.qcow2"
			if task.Runtime == "firecracker" {
				fileName = "rootfs.ext4"
			}
			dstPath := filepath.Join(diskDir, fileName)
			if !createdDir {
				cleanupPaths = append(cleanupPaths, dstPath)
			}
			if err := copyFileAtomic(ctx, srcPath, dstPath); err != nil {
				return err
			}
			if task.Runtime == "firecracker" && dstDisk.SizeBytes > 0 {
				if fi, statErr := os.Stat(dstPath); statErr == nil && fi.Size() < dstDisk.SizeBytes {
					if err := os.Truncate(dstPath, dstDisk.SizeBytes); err != nil {
						return err
					}
				}
			}
			manifest := diskManifest{
				DiskIdentity: DiskIdentity{
					DiskID:       dstDisk.DiskID,
					VMID:         task.VMID,
					HostID:       e.HostID,
					PoolID:       dstDisk.StoragePoolID,
					ProjectID:    strings.ToLower(task.ProjectID),
					VMGeneration: 1,
					SizeBytes:    dstDisk.SizeBytes,
				},
				Version: 1,
			}
			manifestBytes, err := json.Marshal(manifest)
			if err != nil {
				return err
			}
			ownerPath := filepath.Join(diskDir, "owner.json")
			if !createdDir {
				cleanupPaths = append(cleanupPaths, ownerPath)
			}
			if err := writeFileAtomic(ownerPath, manifestBytes, 0o600); err != nil {
				return err
			}
		case "data":
			dstPath, err := volumeArtifactPath(poolPath, task.ProjectID, dstDisk.VolumeID, dstDisk.Format)
			if err != nil {
				return err
			}
			volDir := filepath.Dir(dstPath)
			_, statErr := os.Stat(volDir)
			if os.IsNotExist(statErr) {
				cleanupPaths = append(cleanupPaths, volDir)
			} else {
				cleanupPaths = append(cleanupPaths, dstPath)
			}
			if err := copyFileAtomic(ctx, srcPath, dstPath); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported clone disk kind %q", dstDisk.Kind)
		}
	}
	succeeded = true
	return nil
}

func (e *VMExecutor) storageVMClone(ctx context.Context, task catalog.HostStorageTask) (err error) {
	if !catalog.ValidUUID(task.ProjectID) || !catalog.ValidUUID(task.SourceVMID) || !catalog.ValidUUID(task.VMID) ||
		len(task.Disks) == 0 || len(task.Disks) != len(task.TargetDisks) {
		return errors.New("invalid VM clone request")
	}
	if task.Runtime == "firecracker" {
		if e.Firecracker == nil {
			return errors.New("firecracker manager is not configured")
		}
		if e.Firecracker.HasRunningUnit(ctx, task.SourceVMID) {
			return fmt.Errorf("source Firecracker VM %s must be stopped before cloning", task.SourceVMID)
		}
	}
	var cleanupPaths []string
	succeeded := false
	defer func() {
		if !succeeded {
			for i := len(cleanupPaths) - 1; i >= 0; i-- {
				_ = os.RemoveAll(cleanupPaths[i])
			}
		}
	}()
	type clonePair struct {
		src        string
		dst        string
		dstDisk    catalog.HostStorageDisk
		diskDir    string
		createdDir bool
	}
	pairs := make([]clonePair, 0, len(task.Disks))
	for i, srcDisk := range task.Disks {
		dstDisk := task.TargetDisks[i]
		srcRoot, srcPoolPath, err := e.storagePool(srcDisk.StoragePoolID, srcDisk.PoolPath)
		if err != nil {
			return err
		}
		_, dstPoolPath, err := e.storagePool(dstDisk.StoragePoolID, dstDisk.PoolPath)
		if err != nil {
			return err
		}
		var srcPath, dstPath, diskDir string
		var createdDir bool
		switch dstDisk.Kind {
		case "root":
			if !catalog.ValidUUID(srcDisk.DiskID) || !catalog.ValidUUID(dstDisk.DiskID) {
				return errors.New("invalid root disk ID for VM clone")
			}
			srcPath, err = e.resolveRootArtifactPath(srcRoot, srcPoolPath, task.ProjectID, srcDisk.DiskID, task.Runtime)
			if err != nil {
				return err
			}
			diskDir = filepath.Join(dstPoolPath, "projects", strings.ToLower(task.ProjectID), strings.ToLower(dstDisk.DiskID))
			_, statErr := os.Stat(diskDir)
			createdDir = os.IsNotExist(statErr)
			if err := ensureDirAllUnderBase(dstPoolPath, filepath.Join("projects", strings.ToLower(task.ProjectID), strings.ToLower(dstDisk.DiskID)), 0o711); err != nil {
				return err
			}
			if createdDir {
				cleanupPaths = append(cleanupPaths, diskDir)
			}
			fileName := "root.qcow2"
			if task.Runtime == "firecracker" {
				fileName = "rootfs.ext4"
			}
			dstPath = filepath.Join(diskDir, fileName)
			if !createdDir {
				cleanupPaths = append(cleanupPaths, dstPath)
			}
		case "data":
			srcPath, err = volumeArtifactPath(srcPoolPath, task.ProjectID, srcDisk.VolumeID, srcDisk.Format)
			if err != nil {
				return err
			}
			dstPath, err = volumeArtifactPath(dstPoolPath, task.ProjectID, dstDisk.VolumeID, dstDisk.Format)
			if err != nil {
				return err
			}
			volDir := filepath.Dir(dstPath)
			_, statErr := os.Stat(volDir)
			if os.IsNotExist(statErr) {
				cleanupPaths = append(cleanupPaths, volDir)
			} else {
				cleanupPaths = append(cleanupPaths, dstPath)
			}
		default:
			return fmt.Errorf("unsupported clone disk kind %q", dstDisk.Kind)
		}
		info, err := os.Stat(srcPath)
		if err != nil {
			return fmt.Errorf("clone source disk is not available: %w", err)
		}
		if !info.Mode().IsRegular() {
			return errors.New("clone source disk is not a regular file")
		}
		pairs = append(pairs, clonePair{src: srcPath, dst: dstPath, dstDisk: dstDisk, diskDir: diskDir, createdDir: createdDir})
	}
	// Quiesce/pause the SOURCE VM, never the newly created target VM.
	srcTask := task
	srcTask.VMID = task.SourceVMID
	if err := e.withQuiescedVM(ctx, srcTask, func() error {
		for _, pair := range pairs {
			if err := copyFileAtomic(ctx, pair.src, pair.dst); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, pair := range pairs {
		if pair.dstDisk.Kind != "root" {
			continue
		}
		if task.Runtime == "firecracker" && pair.dstDisk.SizeBytes > 0 {
			if fi, statErr := os.Stat(pair.dst); statErr == nil && fi.Size() < pair.dstDisk.SizeBytes {
				if err := os.Truncate(pair.dst, pair.dstDisk.SizeBytes); err != nil {
					return err
				}
			}
		}
		manifest := diskManifest{
			DiskIdentity: DiskIdentity{
				DiskID:       pair.dstDisk.DiskID,
				VMID:         task.VMID,
				HostID:       e.HostID,
				PoolID:       pair.dstDisk.StoragePoolID,
				ProjectID:    strings.ToLower(task.ProjectID),
				VMGeneration: 1,
				SizeBytes:    pair.dstDisk.SizeBytes,
			},
			Version: 1,
		}
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		ownerPath := filepath.Join(pair.diskDir, "owner.json")
		if !pair.createdDir {
			cleanupPaths = append(cleanupPaths, ownerPath)
		}
		if err := writeFileAtomic(ownerPath, manifestBytes, 0o600); err != nil {
			return err
		}
	}
	succeeded = true
	return nil
}

func (e *VMExecutor) withQuiescedVM(ctx context.Context, task catalog.HostStorageTask, fn func() error) (err error) {
	quiesce := task.Quiesce && task.Runtime != "firecracker" && e.Libvirt != nil && catalog.ValidUUID(task.VMID)
	pause := task.PauseVM && catalog.ValidUUID(task.VMID)
	var frozen, suspended bool
	if quiesce {
		state, stateErr := e.Libvirt.DomainState(ctx, task.VMID)
		if stateErr != nil {
			return stateErr
		}
		if state == "shut off" || state == "missing" {
			quiesce = false
		} else if state != "running" && state != "paused" {
			return fmt.Errorf("cannot quiesce VM %s in state %q", task.VMID, state)
		}
	}
	if quiesce {
		if err := e.Libvirt.FreezeFS(ctx, task.VMID); err != nil {
			return err
		}
		frozen = true
		defer func() {
			if frozen {
				if thawErr := e.Libvirt.ThawFS(ctx, task.VMID); thawErr != nil {
					err = errors.Join(err, thawErr)
				}
			}
		}()
	}
	if pause {
		switch task.Runtime {
		case "firecracker":
			if e.Firecracker == nil {
				return errors.New("firecracker runtime is not configured on this host")
			}
			if pauseErr := e.Firecracker.PauseMicroVM(ctx, task.VMID); pauseErr != nil {
				return pauseErr
			}
			suspended = true
			defer func() {
				if suspended {
					if resumeErr := e.Firecracker.ResumeMicroVM(ctx, task.VMID); resumeErr != nil {
						err = errors.Join(err, resumeErr)
					}
				}
			}()
		default:
			if e.Libvirt == nil {
				return errors.New("libvirt runtime is not configured on this host")
			}
			state, stateErr := e.Libvirt.DomainState(ctx, task.VMID)
			if stateErr != nil {
				return stateErr
			}
			if state == "running" {
				if pauseErr := e.Libvirt.SuspendDomain(ctx, task.VMID); pauseErr != nil {
					return pauseErr
				}
				suspended = true
				defer func() {
					if suspended {
						if resumeErr := e.Libvirt.ResumeDomain(ctx, task.VMID); resumeErr != nil {
							err = errors.Join(err, resumeErr)
						}
					}
				}()
			} else if state != "paused" {
				return fmt.Errorf("cannot snapshot running VM in state %q", state)
			}
		}
	}
	if err := fn(); err != nil {
		return err
	}
	if suspended {
		suspended = false
		var resumeErr error
		if task.Runtime == "firecracker" {
			resumeErr = e.Firecracker.ResumeMicroVM(ctx, task.VMID)
		} else {
			resumeErr = e.Libvirt.ResumeDomain(ctx, task.VMID)
		}
		if resumeErr != nil {
			err = errors.Join(err, resumeErr)
			return err
		}
	}
	if frozen {
		frozen = false
		if thawErr := e.Libvirt.ThawFS(ctx, task.VMID); thawErr != nil {
			return thawErr
		}
	}
	return nil
}

type fileCopyPair struct {
	src, dst string
}

type stagedFileReplacement struct {
	dst    string
	tmp    string
	backup string
}

func stageFileCopy(ctx context.Context, src, dst string) (string, error) {
	info, err := os.Stat(src)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("source artifact is not a regular file")
	}
	if err := ensureDirAllMode(filepath.Dir(dst), 0o711); err != nil {
		return "", err
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".latticeve-copy-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	buf := make([]byte, 256*1024)
	for {
		if err := ctx.Err(); err != nil {
			_ = tmp.Close()
			return "", err
		}
		n, readErr := in.Read(buf)
		if n > 0 {
			if _, err := tmp.Write(buf[:n]); err != nil {
				_ = tmp.Close()
				return "", err
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = tmp.Close()
			return "", readErr
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	keep = true
	return tmpName, nil
}

func copyFileAtomic(ctx context.Context, src, dst string) error {
	tmpName, err := stageFileCopy(ctx, src, dst)
	if err != nil {
		return err
	}
	defer os.Remove(tmpName)
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDirPath(filepath.Dir(dst))
}

func stageFileReplacements(ctx context.Context, pairs []fileCopyPair) ([]stagedFileReplacement, func(), error) {
	staged := make([]stagedFileReplacement, 0, len(pairs))
	seenDst := make(map[string]bool, len(pairs))
	cleanupTemps := func() {
		for _, s := range staged {
			if s.tmp != "" {
				_ = os.Remove(s.tmp)
			}
		}
	}
	for _, pair := range pairs {
		cleanDst := filepath.Clean(pair.dst)
		if seenDst[cleanDst] {
			cleanupTemps()
			return nil, nil, fmt.Errorf("duplicate replacement destination %s", cleanDst)
		}
		seenDst[cleanDst] = true
		tmpName, err := stageFileCopy(ctx, pair.src, cleanDst)
		if err != nil {
			cleanupTemps()
			return nil, nil, err
		}
		staged = append(staged, stagedFileReplacement{dst: cleanDst, tmp: tmpName})
	}
	return staged, cleanupTemps, nil
}

func finalizeStagedFileReplacements(staged []stagedFileReplacement, cleanupTemps func()) error {
	if err := commitStagedFileReplacements(staged); err != nil {
		cleanupTemps()
		return err
	}
	dirs := make(map[string]struct{}, len(staged))
	var cleanupErr error
	for i := range staged {
		dirs[filepath.Dir(staged[i].dst)] = struct{}{}
		if staged[i].backup != "" {
			if err := os.Remove(staged[i].backup); err != nil && !errors.Is(err, fs.ErrNotExist) {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove snapshot revert backup %s: %w", staged[i].backup, err))
			} else {
				staged[i].backup = ""
			}
		}
	}
	for dir := range dirs {
		if err := syncDirPath(dir); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	return cleanupErr
}

func replaceFilesAtomically(ctx context.Context, pairs []fileCopyPair) error {
	staged, cleanupTemps, err := stageFileReplacements(ctx, pairs)
	if err != nil {
		return err
	}
	return finalizeStagedFileReplacements(staged, cleanupTemps)
}

func commitStagedFileReplacements(staged []stagedFileReplacement) error {
	for i := range staged {
		if _, err := os.Lstat(staged[i].dst); err == nil {
			backup := staged[i].tmp + ".bak"
			if err := os.Link(staged[i].dst, backup); err != nil {
				return errors.Join(fmt.Errorf("backup %s before replace: %w", staged[i].dst, err), rollbackStagedFileReplacements(staged))
			}
			staged[i].backup = backup
		} else if !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(fmt.Errorf("inspect %s before replace: %w", staged[i].dst, err), rollbackStagedFileReplacements(staged))
		}
	}
	for i := range staged {
		if err := os.Rename(staged[i].tmp, staged[i].dst); err != nil {
			return errors.Join(fmt.Errorf("replace %s: %w", staged[i].dst, err), rollbackStagedFileReplacements(staged))
		}
		staged[i].tmp = ""
	}
	return nil
}

func rollbackStagedFileReplacements(staged []stagedFileReplacement) error {
	var errs []error
	dirs := make(map[string]struct{}, len(staged))
	for i := len(staged) - 1; i >= 0; i-- {
		s := &staged[i]
		dirs[filepath.Dir(s.dst)] = struct{}{}
		if s.tmp != "" {
			if s.backup != "" {
				if err := os.Remove(s.backup); err != nil && !errors.Is(err, fs.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove backup %s: %w", s.backup, err))
				} else {
					s.backup = ""
				}
			}
			continue
		}
		if s.backup != "" {
			if err := os.Rename(s.backup, s.dst); err != nil {
				errs = append(errs, fmt.Errorf("restore %s from backup %s: %w", s.dst, s.backup, err))
				continue
			}
			s.backup = ""
		} else if err := os.Remove(s.dst); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove new file %s during rollback: %w", s.dst, err))
		}
	}
	for dir := range dirs {
		if err := syncDirPath(dir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func resizeVolumeArtifact(ctx context.Context, runner CmdRunner, path, format string, sizeBytes int64) error {
	if sizeBytes <= 0 || sizeBytes%512 != 0 {
		return errors.New("invalid volume size")
	}
	runner = runnerOrSystem(runner)
	switch format {
	case "raw":
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if info.Size() < sizeBytes {
			return os.Truncate(path, sizeBytes)
		}
		if info.Size() > sizeBytes {
			return fmt.Errorf("raw volume %d is larger than requested size %d", info.Size(), sizeBytes)
		}
		return nil
	case "qcow2":
		out, err := runner.Run(ctx, "qemu-img", "info", "--output=json", path)
		if err != nil {
			return fmt.Errorf("inspect qcow2 artifact: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		var info struct {
			VirtualSize int64 `json:"virtual-size"`
		}
		if err := json.Unmarshal(out, &info); err != nil {
			return fmt.Errorf("parse qcow2 artifact info: %w", err)
		}
		if info.VirtualSize > sizeBytes {
			return fmt.Errorf("qcow2 volume %d is larger than requested size %d", info.VirtualSize, sizeBytes)
		}
		if info.VirtualSize < sizeBytes {
			if out, err := runner.Run(ctx, "qemu-img", "resize", "-f", "qcow2", path, strconv.FormatInt(sizeBytes, 10)); err != nil {
				return fmt.Errorf("resize qcow2 artifact: %w (%s)", err, strings.TrimSpace(string(out)))
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported volume format %q", format)
	}
}

func runnerOrSystem(runner CmdRunner) CmdRunner {
	if runner == nil {
		return SystemCmdRunner{}
	}
	return runner
}

func syncDirPath(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	return f.Sync()
}
