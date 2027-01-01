//go:build linux

package csi

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var (
	validCSIDeviceName  = regexp.MustCompile(`^vd[b-z]$`)
	validCSIMountOption = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_=.:/-]*$`)
)

func validateCSIDeviceName(deviceName string) (string, error) {
	dev := strings.TrimSpace(deviceName)
	dev = strings.TrimPrefix(dev, "/dev/")
	if !validCSIDeviceName.MatchString(dev) {
		return "", fmt.Errorf("invalid CSI block device name %q (must match vd[b-z])", deviceName)
	}
	return "/dev/" + dev, nil
}

func validateCSIFSType(fsType string) (string, error) {
	if fsType == "" {
		return "ext4", nil
	}
	switch fsType {
	case "ext4", "xfs":
		return fsType, nil
	default:
		return "", fmt.Errorf("unsupported filesystem type %q", fsType)
	}
}

func validateCSIMountOptions(options []string) error {
	for _, opt := range options {
		if !validCSIMountOption.MatchString(opt) {
			return fmt.Errorf("invalid mount option %q", opt)
		}
	}
	return nil
}

type linuxMounter struct{}

// NewMounter returns the Linux block-device and filesystem mounter.
func NewMounter() Mounter {
	return linuxMounter{}
}

func (linuxMounter) FindBlockDevice(ctx context.Context, volumeID, deviceName string) (string, error) {
	candidates := make([]string, 0, 3)
	if serial := volumeSerial20(volumeID); serial != "" {
		candidates = append(candidates, "/dev/disk/by-id/virtio-"+serial)
	}
	if id := strings.TrimSpace(volumeID); id != "" {
		candidates = append(candidates, "/dev/disk/by-id/virtio-"+id)
	}
	if devRaw := strings.TrimSpace(deviceName); devRaw != "" {
		dev, err := validateCSIDeviceName(devRaw)
		if err != nil {
			return "", err
		}
		candidates = append(candidates, dev)
	}

	deadline := time.Now().Add(30 * time.Second)
	for {
		for _, path := range candidates {
			if info, err := os.Stat(path); err == nil && (info.Mode()&os.ModeDevice != 0 || info.Mode()&os.ModeSymlink != 0) {
				if resolved, err := filepath.EvalSymlinks(path); err == nil {
					return resolved, nil
				}
				return path, nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("block device for volume %s (%s) not found", volumeID, deviceName)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (m linuxMounter) IsMountPoint(target string) (bool, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	defer f.Close()
	clean := filepath.Clean(target)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 5 && filepath.Clean(fields[4]) == clean {
			return true, nil
		}
	}
	return false, scanner.Err()
}

func (m linuxMounter) FormatAndMount(ctx context.Context, source, target, fsType string, options []string) error {
	var err error
	fsType, err = validateCSIFSType(fsType)
	if err != nil {
		return err
	}
	if err := validateCSIMountOptions(options); err != nil {
		return err
	}
	if err := os.MkdirAll(target, 0o750); err != nil {
		return err
	}
	if mounted, err := m.IsMountPoint(target); err == nil && mounted {
		return nil
	}
	detected, _ := detectFS(ctx, source)
	if detected == "" {
		var mkfsArgs []string
		switch fsType {
		case "ext4":
			mkfsArgs = []string{"-F", "-m", "0", "--", source}
		case "xfs":
			mkfsArgs = []string{"-f", "--", source}
		}
		cmd := exec.CommandContext(ctx, "mkfs."+fsType, mkfsArgs...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("mkfs.%s %s: %w (%s)", fsType, source, err, strings.TrimSpace(string(out)))
		}
	}
	args := []string{"-t", fsType}
	if len(options) > 0 {
		args = append(args, "-o", strings.Join(options, ","))
	}
	args = append(args, "--", source, target)
	cmd := exec.CommandContext(ctx, "mount", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("mount %s %s: %w (%s)", source, target, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m linuxMounter) BindMount(ctx context.Context, source, target string, readOnly bool, options []string) error {
	if err := validateCSIMountOptions(options); err != nil {
		return err
	}
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(target, 0o750); err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_RDWR, 0o640)
		if err != nil {
			return err
		}
		_ = f.Close()
	}
	if mounted, err := m.IsMountPoint(target); err == nil && mounted {
		return nil
	}
	opts := append([]string{"bind"}, options...)
	if readOnly {
		opts = append(opts, "ro")
	}
	cmd := exec.CommandContext(ctx, "mount", "-o", strings.Join(opts, ","), "--", source, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("bind mount %s %s: %w (%s)", source, target, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m linuxMounter) Unmount(ctx context.Context, target string) error {
	mounted, err := m.IsMountPoint(target)
	if err != nil || !mounted {
		return nil
	}
	cmd := exec.CommandContext(ctx, "umount", "--", target)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("umount %s: %w (%s)", target, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (linuxMounter) ResizeFS(ctx context.Context, devicePath, mountPath string) error {
	fsType, err := detectFS(ctx, devicePath)
	if err != nil {
		return err
	}
	switch fsType {
	case "ext4", "ext3", "ext2":
		cmd := exec.CommandContext(ctx, "resize2fs", "--", devicePath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("resize2fs %s: %w (%s)", devicePath, err, strings.TrimSpace(string(out)))
		}
	case "xfs":
		cmd := exec.CommandContext(ctx, "xfs_growfs", "--", mountPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("xfs_growfs %s: %w (%s)", mountPath, err, strings.TrimSpace(string(out)))
		}
	default:
		return fmt.Errorf("unsupported filesystem %q for resize", fsType)
	}
	return nil
}

func (linuxMounter) VolumeStats(targetPath string) (VolumeStats, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(targetPath, &st); err != nil {
		return VolumeStats{}, err
	}
	total := int64(st.Blocks) * st.Bsize
	avail := int64(st.Bavail) * st.Bsize
	used := total - int64(st.Bfree)*st.Bsize
	if used < 0 {
		used = 0
	}
	return VolumeStats{
		TotalBytes:      total,
		UsedBytes:       used,
		AvailableBytes:  avail,
		TotalInodes:     int64(st.Files),
		AvailableInodes: int64(st.Ffree),
		UsedInodes:      int64(st.Files - st.Ffree),
	}, nil
}

func detectFS(ctx context.Context, devicePath string) (string, error) {
	cmd := exec.CommandContext(ctx, "blkid", "-o", "value", "-s", "TYPE", "--", devicePath)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
