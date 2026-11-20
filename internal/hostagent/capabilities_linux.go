//go:build linux

package hostagent

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const kvmGetAPIVersion = 0xAE00

func probeCapabilities(ctx context.Context) (Capabilities, error) {
	caps := Capabilities{Architecture: runtime.GOARCH, CPUs: runtime.NumCPU()}
	memory, err := totalMemoryBytes("/proc/meminfo")
	if err != nil {
		return Capabilities{}, err
	}
	caps.MemoryBytes = memory
	caps.KVMAvailable = probeKVM()
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(probeCtx, "virsh", "-c", "qemu:///system", "version").Output(); err == nil {
		caps.LibvirtVersion = libvirtVersion(string(output))
	}
	return caps, nil
}

func probeKVM() bool {
	device, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer device.Close()
	version, _, errno := syscall.Syscall(syscall.SYS_IOCTL, device.Fd(), kvmGetAPIVersion, 0)
	return errno == 0 && version == 12
}

func totalMemoryBytes(path string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 3 && fields[0] == "MemTotal:" && fields[2] == "kB" {
			kib, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil || kib <= 0 || kib > (1<<63-1)/1024 {
				return 0, os.ErrInvalid
			}
			return kib * 1024, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, os.ErrInvalid
}

func libvirtVersion(output string) string {
	version := strings.TrimSpace(output)
	if len(version) > 128 {
		version = version[:128]
	}
	return version
}
