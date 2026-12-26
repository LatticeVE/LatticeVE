package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type TemplateDownloader interface {
	OpenRawTemplate(ctx context.Context, templateID string) (io.ReadCloser, error)
}

type VMExecutor struct {
	HostID           string
	Pools            map[string]*os.Root
	PoolPaths        map[string]string
	Libvirt          *LibvirtManager
	Templates        TemplateDownloader
	CloudInit        CloudInitBuilder
	ObserveDiskUsers func(context.Context, string) ([]string, error)
	GracefulStopWait time.Duration
}

func (e *VMExecutor) Execute(ctx context.Context, task catalog.HostVMTask) error {
	if e == nil || e.Libvirt == nil || !catalog.ValidUUID(task.VMID) || !catalog.ValidUUID(task.DiskID) || !catalog.ValidUUID(task.StoragePoolID) {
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
	diskPath := filepath.Join(poolPath, strings.ToLower(task.DiskID), "root.qcow2")

	switch task.Action {
	case "create":
		if err := e.ensureRootDisk(ctx, pool, identity, task); err != nil {
			return err
		}
		spec, err := e.buildDomainSpec(ctx, diskPath, poolPath, task)
		if err != nil {
			return err
		}
		xmlDoc, err := RenderDomainXML(spec)
		if err != nil {
			return err
		}
		return e.Libvirt.DefineDomain(ctx, xmlDoc)
	case "start":
		state, err := InspectRootDisk(pool, identity)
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
		if domState == "missing" {
			spec, err := e.buildDomainSpec(ctx, diskPath, poolPath, task)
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
		return e.deleteRootDisk(ctx, pool, identity, diskPath)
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
	return DomainSpec{
		VMID:         task.VMID,
		Name:         task.VMName,
		Architecture: task.Architecture,
		CPUs:         task.CPUs,
		MemoryBytes:  task.MemoryBytes,
		DiskPath:     diskPath,
		CloudInitISO: isoPath,
		Interfaces:   ifaces,
	}, nil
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
		_ = dir.Close()
		if err := pool.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return syncDiskDirectory(pool)
	})
}
