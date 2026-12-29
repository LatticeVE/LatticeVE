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
	if e == nil || !catalog.ValidUUID(task.ProjectID) || strings.TrimSpace(task.Kind) == "" {
		return errors.New("invalid storage task")
	}
	switch task.Kind {
	case "volume_attach":
		return e.storageVolumeAttach(ctx, task)
	case "volume_detach":
		return e.storageVolumeDetach(ctx, task)
	case "volume_resize":
		return e.storageVolumeResize(ctx, task)
	case "volume_snapshot_create":
		return e.storageVolumeSnapshotCreate(ctx, task)
	case "volume_snapshot_delete":
		return e.storageSnapshotDelete(ctx, task.ProjectID, task.StoragePoolID, task.PoolPath, "snapshots", task.SnapshotID)
	case "volume_clone":
		return e.storageVolumeClone(ctx, task)
	case "vm_snapshot_create":
		return e.storageVMSnapshotCreate(ctx, task)
	case "vm_snapshot_revert":
		return e.storageVMSnapshotRevert(ctx, task)
	case "vm_snapshot_delete":
		return e.storageVMSnapshotDelete(ctx, task)
	case "vm_snapshot_clone":
		return e.storageVMSnapshotClone(ctx, task)
	default:
		return fmt.Errorf("unsupported storage action %q", task.Kind)
	}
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
	if info, err := os.Stat(src); err != nil {
		return fmt.Errorf("volume artifact is not available: %w", err)
	} else if !info.Mode().IsRegular() {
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
	if err := os.MkdirAll(filepath.Dir(dst), 0o711); err != nil {
		return err
	}
	runner := e.Runner
	if runner == nil {
		runner = SystemCmdRunner{}
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".latticeve-clone-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Remove(tmpName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	defer os.Remove(tmpName)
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

func (e *VMExecutor) storageVMSnapshotRevert(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.SnapshotID) || len(task.Disks) == 0 {
		return errors.New("invalid VM snapshot revert request")
	}
	if task.Runtime == "firecracker" && task.WasRunning {
		return errors.New("firecracker VM must be stopped before reverting a snapshot")
	}
	if task.Runtime != "firecracker" {
		if e.Libvirt == nil {
			return errors.New("libvirt runtime is not configured on this host")
		}
		state, err := e.Libvirt.DomainState(ctx, task.VMID)
		if err != nil {
			return err
		}
		if state == "running" || state == "paused" || state == "blocked" {
			if err := e.Libvirt.StopDomain(ctx, task.VMID, 10*time.Second); err != nil {
				return err
			}
		}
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
		src, err := vmSnapshotArtifactPath(poolPath, task.ProjectID, task.SnapshotID, key)
		if err != nil {
			return err
		}
		if info, err := os.Stat(src); err != nil {
			return fmt.Errorf("snapshot artifact is not available: %w", err)
		} else if !info.Mode().IsRegular() {
			return errors.New("snapshot artifact is not a regular file")
		}
		var dst string
		switch disk.Kind {
		case "root":
			dst, err = e.resolveRootArtifactPath(root, poolPath, task.ProjectID, disk.DiskID, task.Runtime)
		case "data":
			dst, err = volumeArtifactPath(poolPath, task.ProjectID, disk.VolumeID, disk.Format)
		}
		if err != nil {
			return err
		}
		pairs = append(pairs, copyPair{src: src, dst: dst})
	}
	for _, pair := range pairs {
		if err := copyFileAtomic(ctx, pair.src, pair.dst); err != nil {
			return err
		}
	}
	if task.Runtime != "firecracker" && task.WasRunning {
		return e.Libvirt.StartDomain(ctx, task.VMID)
	}
	return nil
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

func (e *VMExecutor) storageVMSnapshotClone(ctx context.Context, task catalog.HostStorageTask) error {
	if !catalog.ValidUUID(task.ProjectID) || !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.SourceSnapshotID) ||
		len(task.Disks) == 0 || len(task.Disks) != len(task.TargetDisks) {
		return errors.New("invalid VM snapshot clone request")
	}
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
			if err := os.MkdirAll(diskDir, 0o711); err != nil {
				return err
			}
			fileName := "root.qcow2"
			if task.Runtime == "firecracker" {
				fileName = "rootfs.ext4"
			}
			dstPath := filepath.Join(diskDir, fileName)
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
			if err := os.WriteFile(filepath.Join(diskDir, "owner.json"), manifestBytes, 0o600); err != nil {
				return err
			}
		case "data":
			dstPath, err := volumeArtifactPath(poolPath, task.ProjectID, dstDisk.VolumeID, dstDisk.Format)
			if err != nil {
				return err
			}
			if err := copyFileAtomic(ctx, srcPath, dstPath); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported clone disk kind %q", dstDisk.Kind)
		}
	}
	return nil
}

func (e *VMExecutor) withQuiescedVM(ctx context.Context, task catalog.HostStorageTask, fn func() error) (err error) {
	quiesce := task.Quiesce && task.Runtime != "firecracker" && e.Libvirt != nil
	pause := task.PauseVM && catalog.ValidUUID(task.VMID)
	var frozen, suspended bool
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

func copyFileAtomic(ctx context.Context, src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("source artifact is not a regular file")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o711); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".latticeve-copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	buf := make([]byte, 256*1024)
	for {
		if err := ctx.Err(); err != nil {
			_ = tmp.Close()
			return err
		}
		n, readErr := in.Read(buf)
		if n > 0 {
			if _, err := tmp.Write(buf[:n]); err != nil {
				_ = tmp.Close()
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = tmp.Close()
			return readErr
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDirPath(filepath.Dir(dst))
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
