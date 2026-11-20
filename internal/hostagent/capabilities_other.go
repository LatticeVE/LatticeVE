//go:build !linux

package hostagent

import (
	"context"
	"errors"
)

func probeCapabilities(context.Context) (Capabilities, error) {
	return Capabilities{}, errors.New("host capability probing is supported on Linux only")
}
