//go:build linux

package hostagent

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
)

const kvmGetAPIVersion = 0xAE00

var (
	hostCPUMu    sync.Mutex
	hasPrevCPU   bool
	prevCPUTotal uint64
	prevCPUIdle  uint64
	libvirtCache libvirtVersionCache
)

func probeCapabilities(ctx context.Context) (Capabilities, error) {
	caps := Capabilities{Architecture: runtime.GOARCH, CPUs: runtime.NumCPU()}
	memory, used, err := meminfoBytes("/proc/meminfo")
	if err != nil {
		return Capabilities{}, err
	}
	caps.MemoryBytes = memory
	caps.MemoryUsedBytes = used
	if cpuPct, ok := sampleHostCPUPercent("/proc/stat"); ok {
		caps.CPUPercent = cpuPct
	}
	if load1m, ok := sampleLoadAvg1m("/proc/loadavg"); ok {
		caps.Load1m = load1m
	}
	caps.KVMAvailable = probeKVM()
	iommuEnabled, pciDevices := ProbePCIDevices()
	caps.IOMMUEnabled = iommuEnabled
	caps.PCIDevices = &pciDevices
	probeCtx, cancel := context.WithTimeout(ctx, getLibvirtProbeTimeout())
	defer cancel()
	output, err := exec.CommandContext(probeCtx, "virsh", "-c", "qemu:///system", "version").Output()
	caps.LibvirtVersion = libvirtCache.record(string(output), err)
	return caps, nil
}

func meminfoBytes(path string) (int64, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer file.Close()
	return parseMeminfoBytes(file)
}

func sampleHostCPUPercent(path string) (float64, bool) {
	file, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	total, idle, err := parseProcStatCPU(file)
	if err != nil {
		return 0, false
	}
	hostCPUMu.Lock()
	defer hostCPUMu.Unlock()
	if !hasPrevCPU {
		prevCPUTotal = total
		prevCPUIdle = idle
		hasPrevCPU = true
		return 0, false
	}
	pct := computeCPUPercent(prevCPUTotal, prevCPUIdle, total, idle)
	prevCPUTotal = total
	prevCPUIdle = idle
	return pct, true
}

func sampleLoadAvg1m(path string) (float64, bool) {
	file, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	v, err := parseLoadAvg1m(file)
	if err != nil {
		return 0, false
	}
	return v, true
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
