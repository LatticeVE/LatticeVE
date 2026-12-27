//go:build unix

package hostagent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var ErrVMLockHeld = errors.New("VM disk lock is held by another host or process")

// AcquireExclusiveVMLock opens lockPath and acquires a non-blocking whole-file
// POSIX write lock (fcntl F_SETLK). On NFSv4 this maps to a cross-host lease
// lock that is released automatically if the holding process exits or the host
// loses its lease. The caller must keep the returned *os.File open for the
// lifetime of the microVM.
func AcquireExclusiveVMLock(lockPath string) (*os.File, error) {
	if strings.TrimSpace(lockPath) == "" || !filepath.IsAbs(lockPath) {
		return nil, errors.New("VM lock path must be absolute")
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open VM lock %s: %w", lockPath, err)
	}
	flock := syscall.Flock_t{
		Type:   syscall.F_WRLCK,
		Whence: io.SeekStart,
		Start:  0,
		Len:    0,
	}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &flock); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("%w: %s", ErrVMLockHeld, lockPath)
		}
		return nil, fmt.Errorf("lock VM disk %s: %w", lockPath, err)
	}
	return f, nil
}
