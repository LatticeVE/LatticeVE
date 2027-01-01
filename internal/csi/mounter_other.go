//go:build !linux

package csi

import (
	"context"
	"errors"
)

var errUnsupportedPlatform = errors.New("latticeve-csi node mounting requires Linux")

type stubMounter struct{}

// NewMounter returns a stub mounter on non-Linux hosts so controller and unit
// tests compile and run cleanly outside Linux.
func NewMounter() Mounter {
	return stubMounter{}
}

func (stubMounter) FindBlockDevice(context.Context, string, string) (string, error) {
	return "", errUnsupportedPlatform
}

func (stubMounter) FormatAndMount(context.Context, string, string, string, []string) error {
	return errUnsupportedPlatform
}

func (stubMounter) BindMount(context.Context, string, string, bool, []string) error {
	return errUnsupportedPlatform
}

func (stubMounter) Unmount(context.Context, string) error {
	return errUnsupportedPlatform
}

func (stubMounter) IsMountPoint(string) (bool, error) {
	return false, errUnsupportedPlatform
}

func (stubMounter) ResizeFS(context.Context, string, string) error {
	return errUnsupportedPlatform
}

func (stubMounter) VolumeStats(string) (VolumeStats, error) {
	return VolumeStats{}, errUnsupportedPlatform
}
