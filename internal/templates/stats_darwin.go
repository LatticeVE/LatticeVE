//go:build darwin

package templates

import (
	"bytes"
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
	rawType := make([]byte, 0, len(st.Fstypename))
	for _, b := range st.Fstypename {
		if b == 0 {
			break
		}
		rawType = append(rawType, byte(b))
	}
	fsType := string(bytes.TrimSpace(rawType))
	if fsType == "" {
		fsType = "unknown"
	}
	return filesystemStats{
		totalBytes:     clampInt64(total),
		usedBytes:      clampInt64(used),
		availableBytes: clampInt64(avail),
		fsType:         fsType,
	}, nil
}
