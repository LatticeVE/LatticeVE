package hostagent

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var ErrDiskImageExists = errors.New("root disk image already exists; reconcile it without replacement")

// CreateBlankRootDisk is for an authorized, trusted local pool. It publishes
// only a new blank image and never treats an existing image as a success.
func CreateBlankRootDisk(ctx context.Context, pool *os.Root, identity DiskIdentity) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return stageRootDisk(ctx, pool, identity, func(ctx context.Context, _ *os.Root, path string, size int64) error {
		return exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", path, strconv.FormatInt(size, 10)).Run()
	})
}

func stageRootDisk(ctx context.Context, pool *os.Root, identity DiskIdentity, create func(context.Context, *os.Root, string, int64) error) error {
	if pool == nil || !validDiskIdentity(identity) || identity.SizeBytes%512 != 0 {
		return errors.New("root disk requires a valid identity and a sector-aligned size")
	}
	return WithLocalDiskLock(pool, identity.DiskID, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := initializeRootDiskLocked(pool, identity); err != nil {
			return err
		}
		name := strings.ToLower(identity.DiskID)
		dir, err := pool.OpenRoot(name)
		if err != nil {
			return err
		}
		defer dir.Close()
		if _, err := dir.Lstat("root.qcow2"); err == nil {
			return ErrDiskImageExists
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		staged := ".image-" + rand.Text()
		file, err := dir.OpenFile(staged, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer file.Close()
		defer func() {
			if staged != "" {
				_ = dir.Remove(staged)
			}
		}()
		info, err := file.Stat()
		if err != nil {
			return err
		}
		path, err := filepath.Abs(filepath.Join(pool.Name(), name, staged))
		if err != nil {
			return err
		}
		if current, err := os.Lstat(path); err != nil || !os.SameFile(info, current) {
			return errors.New("configured pool path no longer resolves to the staged image")
		}
		if err := create(ctx, dir, path, identity.SizeBytes); err != nil {
			return fmt.Errorf("create staged QCOW2 image: %w", err)
		}
		current, err := dir.Lstat(staged)
		if err != nil || !os.SameFile(info, current) || current.Mode().Perm()&0077 != 0 {
			return errors.New("staged image identity or permissions changed")
		}
		ok, err := checkQCOW2Header(file, current.Size(), identity.SizeBytes)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("staged image failed QCOW2 header checks")
		}
		if current, err := os.Lstat(path); err != nil || !os.SameFile(info, current) {
			return errors.New("configured pool path no longer resolves to the staged image")
		}
		if err := exec.CommandContext(ctx, "qemu-img", "check", "-f", "qcow2", path).Run(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("staged QCOW2 consistency check: %w", err)
		}
		if err := file.Sync(); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if current, err := dir.Lstat(staged); err != nil || !os.SameFile(info, current) {
			return errors.New("staged image changed before publication")
		}
		if err := dir.Link(staged, "root.qcow2"); errors.Is(err, fs.ErrExist) {
			return ErrDiskImageExists
		} else if err != nil {
			return err
		}
		removeErr := dir.Remove(staged)
		if removeErr == nil {
			staged = ""
		}
		return errors.Join(removeErr, syncDiskDirectory(dir))
	})
}
