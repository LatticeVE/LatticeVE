package hostagent

import "errors"

var ErrDiskBusy = errors.New("another local operation holds the disk lock")
