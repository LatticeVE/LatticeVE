package templates

import (
	"bufio"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// StorageStats reports live Secondary Storage filesystem health, capacity,
// mount type, and stored artifact breakdown (templates, ISOs, Firecracker kernels).
type StorageStats struct {
	Configured     bool   `json:"configured"`
	State          string `json:"state"`
	Path           string `json:"path,omitempty"`
	FilesystemType string `json:"filesystem_type,omitempty"`
	Remote         bool   `json:"remote"`
	TotalBytes     int64  `json:"total_bytes"`
	UsedBytes      int64  `json:"used_bytes"`
	AvailableBytes int64  `json:"available_bytes"`
	ArtifactsBytes int64  `json:"artifacts_bytes"`
	TemplatesCount int    `json:"templates_count"`
	TemplatesBytes int64  `json:"templates_bytes"`
	ISOsCount      int    `json:"isos_count"`
	ISOsBytes      int64  `json:"isos_bytes"`
	KernelsCount   int    `json:"kernels_count"`
	KernelsBytes   int64  `json:"kernels_bytes"`
	Error          string `json:"error,omitempty"`
}

// Stats inspects the Secondary Storage directory for live filesystem capacity,
// mount type, and stored artifact counts/sizes.
func (s *Store) Stats() StorageStats {
	if s == nil || s.root == nil || strings.TrimSpace(s.dir) == "" {
		return StorageStats{
			Configured: false,
			State:      "unconfigured",
		}
	}
	stats := StorageStats{
		Configured: true,
		State:      "ready",
		Path:       s.dir,
	}
	fsInfo, err := statFilesystem(s.dir)
	if err != nil {
		stats.State = "error"
		stats.Error = "secondary storage filesystem is unreachable"
		return stats
	}
	stats.TotalBytes = fsInfo.totalBytes
	stats.UsedBytes = fsInfo.usedBytes
	stats.AvailableBytes = fsInfo.availableBytes
	stats.FilesystemType = fsInfo.fsType
	stats.Remote = isRemoteFilesystem(fsInfo.fsType)

	stats.TemplatesCount, stats.TemplatesBytes = countArtifacts(s.dir, ".raw")
	stats.ISOsCount, stats.ISOsBytes = countArtifacts(filepath.Join(s.dir, isosSubdir), ".iso")
	stats.KernelsCount, stats.KernelsBytes = countArtifacts(filepath.Join(s.dir, kernelsSubdir), ".vmlinux")
	stats.ArtifactsBytes = stats.TemplatesBytes + stats.ISOsBytes + stats.KernelsBytes
	return stats
}

type filesystemStats struct {
	totalBytes     int64
	usedBytes      int64
	availableBytes int64
	fsType         string
}

func countArtifacts(dir, suffix string) (int, int64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	var count int
	var total int64
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, suffix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		count++
		if info.Size() > 0 && total <= math.MaxInt64-info.Size() {
			total += info.Size()
		}
	}
	return count, total
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func isRemoteFilesystem(fsType string) bool {
	switch strings.ToLower(strings.TrimSpace(fsType)) {
	case "nfs", "nfs4", "cifs", "smb", "smb3", "smbfs", "ceph",
		"glusterfs", "fuse.glusterfs", "fuse.sshfs", "fuse.rclone", "fuse.s3fs",
		"9p", "virtiofs":
		return true
	default:
		return false
	}
}

// detectProcMountsFSType returns the filesystem type for targetPath from Linux
// /proc/mounts content using longest-prefix mountpoint matching.
func detectProcMountsFSType(targetPath, mountsContent string) string {
	cleanTarget := filepath.Clean(targetPath)
	if cleanTarget == "" {
		return ""
	}
	bestLen := -1
	bestType := ""
	scanner := bufio.NewScanner(strings.NewReader(mountsContent))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		mountPoint := unescapeProcMountPath(fields[1])
		fsType := fields[2]
		if mountPoint == "/" {
			if bestLen < 1 {
				bestLen = 1
				bestType = fsType
			}
			continue
		}
		mountPoint = filepath.Clean(mountPoint)
		if cleanTarget == mountPoint || strings.HasPrefix(cleanTarget, mountPoint+"/") {
			if len(mountPoint) > bestLen {
				bestLen = len(mountPoint)
				bestType = fsType
			}
		}
	}
	return bestType
}

func unescapeProcMountPath(s string) string {
	r := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return r.Replace(s)
}
