package csi

import (
	"context"
	"strings"
)

// VolumeStats holds filesystem or block capacity usage reported by NodeGetVolumeStats.
type VolumeStats struct {
	TotalBytes      int64
	UsedBytes       int64
	AvailableBytes  int64
	TotalInodes     int64
	UsedInodes      int64
	AvailableInodes int64
}

// Mounter abstracts Linux block-device discovery, formatting, mounting, and resizing.
type Mounter interface {
	FindBlockDevice(ctx context.Context, volumeID, deviceName string) (string, error)
	FormatAndMount(ctx context.Context, source, target, fsType string, options []string) error
	BindMount(ctx context.Context, source, target string, readOnly bool, options []string) error
	Unmount(ctx context.Context, target string) error
	IsMountPoint(target string) (bool, error)
	ResizeFS(ctx context.Context, devicePath, mountPath string) error
	VolumeStats(targetPath string) (VolumeStats, error)
}

func volumeSerial20(volumeID string) string {
	s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(volumeID), "-", ""))
	if len(s) > 20 {
		s = s[:20]
	}
	return s
}
