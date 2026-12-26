//go:build !linux && !darwin

package hostagent

import (
	"errors"

	"github.com/latticeve/latticeve/internal/catalog"
)

type ConfiguredStoragePool struct {
	PoolID    string
	LocalPath string
}

func ParseStoragePools(string) ([]ConfiguredStoragePool, error) {
	return nil, errors.New("storage pool probing is unavailable on this platform")
}

func ProbeStoragePools([]ConfiguredStoragePool) []catalog.HostStoragePoolReport {
	return nil
}
