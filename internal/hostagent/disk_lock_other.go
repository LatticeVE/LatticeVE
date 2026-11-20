//go:build !linux && !darwin

package hostagent

import (
	"errors"
	"os"
)

func WithLocalDiskLock(*os.Root, string, func() error) error {
	return errors.New("local disk locking is unavailable on this platform")
}
