//go:build linux

package templates

import (
	"os"
	"path/filepath"
	"syscall"
)

func statFilesystem(dir string) (filesystemStats, error) {
	resolved := dir
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		resolved = r
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(resolved, &st); err != nil {
		return filesystemStats{}, err
	}
	var total, avail, used uint64
	if st.Bsize > 0 {
		bsize := uint64(st.Bsize)
		total = st.Blocks * bsize
		avail = st.Bavail * bsize
		free := st.Bfree * bsize
		if total >= free {
			used = total - free
		}
	}
	fsType := ""
	if raw, err := os.ReadFile("/proc/mounts"); err == nil {
		fsType = detectProcMountsFSType(resolved, string(raw))
	}
	if fsType == "" {
		fsType = linuxFSTypeFromMagic(int64(st.Type))
	}
	return filesystemStats{
		totalBytes:     clampInt64(total),
		usedBytes:      clampInt64(used),
		availableBytes: clampInt64(avail),
		fsType:         fsType,
	}, nil
}

func linuxFSTypeFromMagic(magic int64) string {
	switch magic {
	case 0x6969:
		return "nfs"
	case 0xef53:
		return "ext4"
	case 0x58465342:
		return "xfs"
	case 0x9123683e:
		return "btrfs"
	case 0x2fc12fc1:
		return "zfs"
	case 0x01021994:
		return "tmpfs"
	case 0x00c36400:
		return "ceph"
	case 0xfe534d42, 0xff534d42:
		return "cifs"
	case 0x794c7630:
		return "overlay"
	default:
		return "unknown"
	}
}
