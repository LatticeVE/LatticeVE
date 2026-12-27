//go:build !unix

package hostagent

import (
	"errors"
	"os"
)

var ErrVMLockHeld = errors.New("VM disk lock is held by another host or process")

func AcquireExclusiveVMLock(string) (*os.File, error) {
	return nil, errors.New("VM disk locking requires a unix host")
}
