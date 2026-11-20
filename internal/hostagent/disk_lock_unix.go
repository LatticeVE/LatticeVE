//go:build linux || darwin

package hostagent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// WithLocalDiskLock serializes cooperating callers on one host and a trusted
// local pool filesystem. The callback must finish all protected work before
// returning. This does not cover disk use outside cooperating callers.
func WithLocalDiskLock(pool *os.Root, diskID string, operation func() error) error {
	if pool == nil || !validUUID(diskID) || operation == nil {
		return errors.New("invalid local disk lock request")
	}
	// Never unlink this file: a second inode would have an independent lock.
	name := ".latticeve-disk-" + strings.ToLower(diskID) + ".lock"
	file, err := pool.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return fmt.Errorf("open disk lock: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat disk lock: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("disk lock must be a private regular file")
	}
	err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return ErrDiskBusy
	}
	if err != nil {
		return fmt.Errorf("acquire disk lock: %w", err)
	}
	current, err := pool.Lstat(name)
	if err != nil {
		return fmt.Errorf("recheck disk lock: %w", err)
	}
	if !os.SameFile(info, current) {
		return errors.New("disk lock path changed while acquiring lock")
	}
	return operation()
}
