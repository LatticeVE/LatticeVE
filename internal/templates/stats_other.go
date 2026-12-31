//go:build !linux && !darwin

package templates

import "os"

func statFilesystem(dir string) (filesystemStats, error) {
	if _, err := os.Stat(dir); err != nil {
		return filesystemStats{}, err
	}
	return filesystemStats{fsType: "unknown"}, nil
}
