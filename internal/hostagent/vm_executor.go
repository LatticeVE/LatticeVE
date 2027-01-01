package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type TemplateDownloader interface {
	OpenRawTemplate(ctx context.Context, templateID string) (io.ReadCloser, error)
}

type KernelDownloader interface {
	OpenTemplateKernel(ctx context.Context, templateID string) (io.ReadCloser, error)
}

type ISODownloader interface {
	OpenRawISO(ctx context.Context, isoID string) (io.ReadCloser, error)
}

type TemplateUploader interface {
	UploadExportTemplate(ctx context.Context, jobID string, fence int64, templateID string, src io.Reader, sizeBytes int64) error
}

type VMExecutor struct {
	HostID              string
	Pools               map[string]*os.Root
	PoolPaths           map[string]string
	Libvirt             *LibvirtManager
	Firecracker         *FirecrackerManager
	KernelCacheDir      string
	SecondaryStorageDir string
	ISOCacheDir         string
	Templates           TemplateDownloader
	CloudInit           CloudInitBuilder
	Runner              CmdRunner
	ObserveDiskUsers    func(context.Context, string) ([]string, error)
	LookPath            func(string) (string, error)
	GracefulStopWait    time.Duration
}

func (e *VMExecutor) Execute(ctx context.Context, task catalog.HostVMTask) error {
	_, err := e.ExecuteWithResult(ctx, task)
	return err
}

func (e *VMExecutor) ExecuteWithResult(ctx context.Context, task catalog.HostVMTask) (string, error) {
	vmState, _, err := e.ExecuteWithBackupResult(ctx, task)
	return vmState, err
}

func (e *VMExecutor) ExecuteWithBackupResult(ctx context.Context, task catalog.HostVMTask) (string, *catalog.HostBackupResult, error) {
	if task.Storage != nil {
		if e == nil {
			return "", nil, errors.New("invalid VM task or executor configuration")
		}
		if task.Storage.Kind == "backup_create" {
			res, err := e.storageBackupCreate(ctx, *task.Storage)
			return "", res, err
		}
		vmState, err := e.executeStorageWithJobResult(ctx, task.JobID, task.FencingToken, *task.Storage)
		return vmState, nil, err
	}
	return "", nil, e.executeVM(ctx, task)
}

func (e *VMExecutor) executeVM(ctx context.Context, task catalog.HostVMTask) error {
	if e == nil || !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.DiskID) || !catalog.ValidUUID(task.StoragePoolID) {
		return errors.New("invalid VM task or executor configuration")
	}
	if task.Runtime != "firecracker" && e.Libvirt == nil {
		return errors.New("invalid VM task or executor configuration")
	}
	poolKey := strings.ToLower(task.StoragePoolID)
	pool := e.Pools[poolKey]
	poolPath := e.PoolPaths[poolKey]
	if pool == nil || poolPath == "" || filepath.Clean(poolPath) != filepath.Clean(task.PoolPath) {
		return fmt.Errorf("storage pool %s is not mounted on this host", task.StoragePoolID)
	}
	diskGen := task.DiskGeneration
	if diskGen == 0 {
		diskGen = task.VMGeneration
	}
	diskHost := task.DiskHostID
	if diskHost == "" {
		diskHost = e.HostID
	}
	identity := DiskIdentity{
		DiskID:       task.DiskID,
		VMID:         task.VMID,
		HostID:       diskHost,
		PoolID:       task.StoragePoolID,
		VMGeneration: diskGen,
		SizeBytes:    task.RootDiskBytes,
	}
	execRoot := pool
	execPath := poolPath
	if _, err := pool.Lstat(strings.ToLower(task.DiskID)); errors.Is(err, fs.ErrNotExist) && catalog.ValidUUID(task.ProjectID) {
		projID := strings.ToLower(task.ProjectID)
		if err := ensureDirMode(pool, "projects", 0o711); err != nil {
			return err
		}
		projRel := filepath.Join("projects", projID)
		if err := ensureDirMode(pool, projRel, 0o711); err != nil {
			return err
		}
		projRoot, err := pool.OpenRoot(projRel)
		if err != nil {
			return err
		}
		defer projRoot.Close()
		execRoot = projRoot
		execPath = filepath.Join(poolPath, projRel)
		identity.ProjectID = projID
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if task.Runtime == "firecracker" {
		return e.executeFirecracker(ctx, execRoot, execPath, identity, task)
	}
	diskPath := filepath.Join(execPath, strings.ToLower(task.DiskID), "root.qcow2")

	switch task.Action {
	case "create":
		if task.TPMEnabled {
			lookPath := e.LookPath
			if lookPath == nil {
				lookPath = exec.LookPath
			}
			if _, err := lookPath("swtpm"); err != nil {
				return errors.New("vTPM requires swtpm to be installed on the host")
			}
		}
		if err := e.ensureRootDisk(ctx, execRoot, identity, task); err != nil {
			return err
		}
		spec, err := e.buildDomainSpec(ctx, diskPath, execPath, task)
		if err != nil {
			return err
		}
		xmlDoc, err := RenderDomainXML(spec)
		if err != nil {
			return err
		}
		return e.Libvirt.DefineDomain(ctx, xmlDoc)
	case "start":
		if task.TPMEnabled {
			lookPath := e.LookPath
			if lookPath == nil {
				lookPath = exec.LookPath
			}
			if _, err := lookPath("swtpm"); err != nil {
				return errors.New("vTPM requires swtpm to be installed on the host")
			}
		}
		state, err := InspectRootDisk(execRoot, identity)
		if err != nil {
			return err
		}
		if state != DiskPresent {
			return fmt.Errorf("root disk %s is not ready (state=%s)", task.DiskID, state)
		}
		domState, err := e.Libvirt.DomainState(ctx, task.VMID)
		if err != nil {
			return err
		}
		if domState != "running" && domState != "paused" {
			spec, err := e.buildDomainSpec(ctx, diskPath, execPath, task)
			if err != nil {
				return err
			}
			xmlDoc, err := RenderDomainXML(spec)
			if err != nil {
				return err
			}
			if err := e.Libvirt.DefineDomain(ctx, xmlDoc); err != nil {
				return err
			}
		}
		return e.Libvirt.StartDomain(ctx, task.VMID)
	case "stop":
		wait := e.GracefulStopWait
		if wait <= 0 {
			wait = 15 * time.Second
		}
		return e.Libvirt.StopDomain(ctx, task.VMID, wait)
	case "delete":
		if err := e.Libvirt.UndefineDomain(ctx, task.VMID); err != nil {
			return err
		}
		return e.deleteRootDisk(ctx, execRoot, identity, diskPath)
	case "migrate":
		return e.Libvirt.MigrateDomain(ctx, task.VMID, task.MigrationTargetAddress, task.MigrationLive)
	default:
		return fmt.Errorf("unsupported VM action %q", task.Action)
	}
}

func (e *VMExecutor) buildDomainSpec(ctx context.Context, diskPath, poolPath string, task catalog.HostVMTask) (DomainSpec, error) {
	ifaces := make([]DomainInterface, 0, len(task.Interfaces))
	for _, iface := range task.Interfaces {
		ifaces = append(ifaces, DomainInterface{
			Bridge:     iface.Bridge,
			MACAddress: iface.MACAddress,
			OVNPort:    iface.OVNPort,
		})
	}
	var isoPath string
	if task.CloudInit != nil {
		isoPath = filepath.Join(poolPath, strings.ToLower(task.DiskID), "cidata.iso")
		builder := e.CloudInit
		if builder == nil {
			builder = SystemCloudInitBuilder{}
		}
		if err := builder.BuildNoCloudISO(ctx, isoPath, *task.CloudInit); err != nil {
			return DomainSpec{}, err
		}
	}
	dataDisks := make([]DomainDataDisk, 0, len(task.DataVolumes))
	for _, vol := range task.DataVolumes {
		volPath, err := e.ensureDataVolume(ctx, task.ProjectID, vol)
		if err != nil {
			return DomainSpec{}, err
		}
		fmtName := vol.Format
		if fmtName == "" {
			fmtName = "raw"
		}
		dataDisks = append(dataDisks, DomainDataDisk{
			Path:       volPath,
			DeviceName: vol.DeviceName,
			Format:     fmtName,
			Serial:     volumeSerial(vol.VolumeID),
		})
	}
	var bootISOPath string
	if task.BootISOID != "" {
		var err error
		bootISOPath, err = e.ensureBootISO(ctx, poolPath, task)
		if err != nil {
			return DomainSpec{}, err
		}
	}
	pciDevs := make([]DomainPCIDevice, 0, len(task.PCIDevices))
	for _, dev := range task.PCIDevices {
		pciDevs = append(pciDevs, DomainPCIDevice{Address: dev.PCIAddress})
	}
	return DomainSpec{
		VMID:         task.VMID,
		Name:         task.VMName,
		Architecture: task.Architecture,
		Firmware:     task.Firmware,
		TPMEnabled:   task.TPMEnabled,
		CPUs:         task.CPUs,
		MemoryBytes:  task.MemoryBytes,
		DiskPath:     diskPath,
		BootISOPath:  bootISOPath,
		BootFromISO:  task.BootFromISO,
		CloudInitISO: isoPath,
		DataDisks:    dataDisks,
		Interfaces:   ifaces,
		PCIDevices:   pciDevs,
	}, nil
}

// ensureBootISO resolves the local path for a bootable/attached ISO:
//  1. Fast path: if LATTICEVE_AGENT_SECONDARY_STORAGE_DIR is configured and
//     contains isos/<isoID>.iso, libvirt mounts it directly read-only (zero copy).
//  2. Fallback: streams the ISO over mTLS from controller Secondary Storage and
//     caches it locally by SHA-256.
func (e *VMExecutor) ensureBootISO(ctx context.Context, poolPath string, task catalog.HostVMTask) (string, error) {
	if !catalog.ValidUUID(task.BootISOID) {
		return "", errors.New("invalid boot ISO UUID")
	}
	sha := strings.ToLower(strings.TrimSpace(task.BootISOSHA256))
	if len(sha) != 64 {
		return "", errors.New("boot ISO requires verified SHA-256 digest in secondary storage")
	}
	if secDir := strings.TrimSpace(e.SecondaryStorageDir); secDir != "" {
		directPath := filepath.Join(secDir, "isos", strings.ToLower(task.BootISOID)+".iso")
		if info, err := os.Stat(directPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			if task.BootISOSizeBytes <= 0 || info.Size() == task.BootISOSizeBytes {
				if matches, hashErr := fileSHA256Matches(directPath, sha); hashErr == nil && matches {
					return directPath, nil
				}
			}
		}
	}
	cacheDir := strings.TrimSpace(e.ISOCacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(poolPath, ".iso-cache")
	}
	if err := ensureDirAllMode(cacheDir, 0o755); err != nil {
		return "", fmt.Errorf("create ISO cache dir: %w", err)
	}
	cachedPath := filepath.Join(cacheDir, sha+".iso")
	if info, err := os.Stat(cachedPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		if task.BootISOSizeBytes <= 0 || info.Size() == task.BootISOSizeBytes {
			if matches, hashErr := fileSHA256Matches(cachedPath, sha); hashErr == nil && matches {
				return cachedPath, nil
			}
		}
		_ = os.Remove(cachedPath)
	}
	dl, ok := e.Templates.(ISODownloader)
	if !ok || dl == nil {
		return "", errors.New("ISO downloader is not configured")
	}
	dlCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	rc, err := dl.OpenRawISO(dlCtx, task.BootISOID)
	if err != nil {
		return "", err
	}
	defer rc.Close()

	tmpFile, err := os.CreateTemp(cacheDir, ".iso-download-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, hasher), rc); err != nil {
		_ = tmpFile.Close()
		return "", err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", err
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if gotSHA != sha {
		return "", fmt.Errorf("downloaded ISO SHA-256 mismatch: got %s want %s", gotSHA, sha)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, cachedPath); err != nil {
		return "", err
	}
	return cachedPath, nil
}

func fileSHA256Matches(path, expected string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return false, err
	}
	return hex.EncodeToString(hasher.Sum(nil)) == expected, nil
}

func (e *VMExecutor) ensureDataVolume(ctx context.Context, projectID string, vol catalog.HostVMVolume) (string, error) {
	if !catalog.ValidUUID(vol.VolumeID) || !catalog.ValidUUID(vol.StoragePoolID) || vol.SizeBytes <= 0 {
		return "", fmt.Errorf("invalid data volume specification %q", vol.VolumeID)
	}
	poolKey := strings.ToLower(vol.StoragePoolID)
	pool := e.Pools[poolKey]
	poolPath := e.PoolPaths[poolKey]
	if pool == nil || poolPath == "" {
		return "", fmt.Errorf("data volume storage pool %s is not mounted on this host", vol.StoragePoolID)
	}
	relDir := filepath.Join("volumes", strings.ToLower(vol.VolumeID))
	baseDir := pool
	fullBase := poolPath
	if catalog.ValidUUID(projectID) {
		projID := strings.ToLower(projectID)
		if err := ensureDirMode(pool, "projects", 0o711); err != nil {
			return "", err
		}
		projRel := filepath.Join("projects", projID)
		if err := ensureDirMode(pool, projRel, 0o711); err != nil {
			return "", err
		}
		projRoot, err := pool.OpenRoot(projRel)
		if err != nil {
			return "", err
		}
		defer projRoot.Close()
		baseDir = projRoot
		fullBase = filepath.Join(poolPath, projRel)
	}
	if err := ensureDirMode(baseDir, "volumes", 0o711); err != nil {
		return "", err
	}
	if err := ensureDirMode(baseDir, relDir, 0o711); err != nil {
		return "", err
	}
	format := vol.Format
	if format == "" {
		format = "raw"
	}
	fileName := "data.raw"
	if format == "qcow2" {
		fileName = "data.qcow2"
	} else if format != "raw" {
		return "", fmt.Errorf("unsupported volume format %q", format)
	}
	fullPath := filepath.Join(fullBase, relDir, fileName)
	runner := e.Runner
	if runner == nil {
		runner = SystemCmdRunner{}
	}
	info, err := os.Stat(fullPath)
	if errors.Is(err, fs.ErrNotExist) {
		if format == "qcow2" {
			if out, runErr := runner.Run(ctx, "qemu-img", "create", "-f", "qcow2", fullPath, fmt.Sprintf("%d", vol.SizeBytes)); runErr != nil {
				return "", fmt.Errorf("create qcow2 volume %s: %w (%s)", vol.VolumeID, runErr, strings.TrimSpace(string(out)))
			}
		} else {
			f, createErr := os.OpenFile(fullPath, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o600)
			if createErr != nil {
				return "", createErr
			}
			truncErr := f.Truncate(vol.SizeBytes)
			closeErr := f.Close()
			if truncErr != nil {
				return "", truncErr
			}
			if closeErr != nil {
				return "", closeErr
			}
		}
		return fullPath, nil
	}
	if err != nil {
		return "", err
	}
	if format == "qcow2" {
		infoOut, infoErr := runner.Run(ctx, "qemu-img", "info", "--output=json", fullPath)
		if infoErr != nil {
			return "", fmt.Errorf("inspect qcow2 volume %s: %w (%s)", vol.VolumeID, infoErr, strings.TrimSpace(string(infoOut)))
		}
		var qcowInfo struct {
			VirtualSize int64 `json:"virtual-size"`
		}
		if err := json.Unmarshal(infoOut, &qcowInfo); err != nil {
			return "", fmt.Errorf("parse qcow2 volume %s info: %w", vol.VolumeID, err)
		}
		if qcowInfo.VirtualSize < vol.SizeBytes {
			if out, resizeErr := runner.Run(ctx, "qemu-img", "resize", "-f", "qcow2", fullPath, strconv.FormatInt(vol.SizeBytes, 10)); resizeErr != nil {
				return "", fmt.Errorf("resize qcow2 volume %s: %w (%s)", vol.VolumeID, resizeErr, strings.TrimSpace(string(out)))
			}
		}
	} else if info.Size() < vol.SizeBytes && format == "raw" {
		if err := os.Truncate(fullPath, vol.SizeBytes); err != nil {
			return "", err
		}
	}
	return fullPath, nil
}

func (e *VMExecutor) ensureRootDisk(ctx context.Context, pool *os.Root, identity DiskIdentity, task catalog.HostVMTask) error {
	state, err := InspectRootDisk(pool, identity)
	if err != nil {
		return err
	}
	switch state {
	case DiskPresent:
		return nil
	case DiskConflict, DiskInvalidImage:
		return fmt.Errorf("cannot provision root disk %s in state %s", identity.DiskID, state)
	case DiskMissing, DiskPartial:
	default:
		return fmt.Errorf("unexpected root disk state %q", state)
	}

	if task.TemplateID != "" && task.RawSizeBytes > 0 {
		if e.Templates == nil {
			return errors.New("template downloader is not configured")
		}
		digestBytes, err := hex.DecodeString(task.RawSHA256)
		if err != nil || len(digestBytes) != sha256.Size {
			return errors.New("invalid template SHA-256 digest")
		}
		var digest [sha256.Size]byte
		copy(digest[:], digestBytes)
		importCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		rc, err := e.Templates.OpenRawTemplate(importCtx, task.TemplateID)
		if err != nil {
			return err
		}
		defer rc.Close()
		err = CreateRootDiskFromRawTemplate(importCtx, pool, identity, rc, task.RawSizeBytes, digest)
		if errors.Is(err, ErrDiskImageExists) {
			return nil
		}
		return err
	}
	err = CreateBlankRootDisk(ctx, pool, identity)
	if errors.Is(err, ErrDiskImageExists) {
		return nil
	}
	return err
}

func (e *VMExecutor) deleteRootDisk(ctx context.Context, pool *os.Root, identity DiskIdentity, diskPath string) error {
	observe := e.ObserveDiskUsers
	if observe == nil {
		observe = ObserveLibvirtDiskUsers
	}
	return WithLocalDiskLock(pool, identity.DiskID, func() error {
		state, err := InspectRootDisk(pool, identity)
		if err != nil {
			return err
		}
		if state == DiskMissing {
			return nil
		}
		if state == DiskConflict {
			return ErrDiskOwnershipConflict
		}
		name := strings.ToLower(identity.DiskID)
		dir, err := pool.OpenRoot(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := dir.Lstat("root.qcow2"); err == nil {
			users, err := observe(ctx, diskPath)
			if err != nil {
				_ = dir.Close()
				return fmt.Errorf("observe disk references before delete: %w", err)
			}
			if len(users) > 0 {
				_ = dir.Close()
				return fmt.Errorf("refusing to delete disk %s still referenced by domains %v", identity.DiskID, users)
			}
			if err := dir.Remove("root.qcow2"); err != nil && !errors.Is(err, fs.ErrNotExist) {
				_ = dir.Close()
				return err
			}
		}
		if err := dir.Remove("owner.json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			_ = dir.Close()
			return err
		}
		if err := dir.Remove("cidata.iso"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			_ = dir.Close()
			return err
		}
		if f, readErr := dir.Open("."); readErr == nil {
			if entries, err := f.ReadDir(-1); err == nil {
				for _, entry := range entries {
					n := entry.Name()
					if strings.HasPrefix(n, ".root-") || strings.HasPrefix(n, ".owner-") ||
						strings.HasPrefix(n, ".cidata-work-") || strings.HasPrefix(n, ".latticeve-") {
						if rmErr := dir.Remove(n); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) && entry.IsDir() {
							_ = os.RemoveAll(filepath.Join(filepath.Dir(diskPath), n))
						}
					}
				}
			}
			_ = f.Close()
		}
		_ = dir.Close()
		if err := pool.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return syncDiskDirectory(pool)
	})
}

// ensureDirMode creates a directory under root if missing and explicitly chmods
// it to mode so process UMask (e.g. UMask=0027 in systemd) cannot strip o+x
// bits needed by QEMU/libvirt to traverse pool paths.
func ensureDirMode(root *os.Root, name string, mode fs.FileMode) error {
	if err := root.Mkdir(name, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return root.Chmod(name, mode)
}

// ensureDirAllMode creates path (and any missing parents) and explicitly chmods
// the final directory to mode so UMask cannot strip traverse bits.
func ensureDirAllMode(path string, mode fs.FileMode) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// ensureDirAllUnderBase creates rel beneath base, enforcing mode on every
// segment under base so UMask=0027 cannot leave any intermediate directory
// non-traversable by QEMU.
func ensureDirAllUnderBase(base, rel string, mode fs.FileMode) error {
	if err := ensureDirAllMode(base, mode); err != nil {
		return err
	}
	cleanRel := filepath.Clean(rel)
	if cleanRel == "." || cleanRel == "" {
		return nil
	}
	cur := base
	for _, seg := range strings.Split(cleanRel, string(filepath.Separator)) {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := ensureDirAllMode(cur, mode); err != nil {
			return err
		}
	}
	return nil
}
