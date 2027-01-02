//go:build !linux && !darwin

package hostagent

import (
	"context"
	"errors"

	"github.com/latticeve/latticeve/internal/catalog"
)

type ConfiguredStoragePool struct {
	PoolID    string
	LocalPath string
}

type StoragePoolProber struct {
	Logf func(string, ...any)
}

func NewStoragePoolProber() *StoragePoolProber {
	return &StoragePoolProber{}
}

func (*StoragePoolProber) Probe(context.Context, []ConfiguredStoragePool) []catalog.HostStoragePoolReport {
	return nil
}

func ParseStoragePools(string) ([]ConfiguredStoragePool, error) {
	return nil, errors.New("storage pool probing is unavailable on this platform")
}

func ProbeStoragePools([]ConfiguredStoragePool) []catalog.HostStoragePoolReport {
	return nil
}
