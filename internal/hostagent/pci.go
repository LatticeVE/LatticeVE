package hostagent

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

const maxReportedPCIDevices = 256

var pciVendorNames = map[string]string{
	"10de": "NVIDIA",
	"1002": "AMD",
	"8086": "Intel",
	"15b3": "Mellanox",
	"14e4": "Broadcom",
	"1ac1": "Google Coral",
	"144d": "Samsung",
	"10ec": "Realtek",
	"1912": "Renesas",
	"1b21": "ASMedia",
	"1022": "AMD",
	"1b4b": "Marvell",
	"1d0f": "Amazon",
	"1af4": "Red Hat Virtio",
}

var pciDeviceNames = map[string]string{
	"10de:2684": "GeForce RTX 4090",
	"10de:2704": "GeForce RTX 4080",
	"10de:2786": "GeForce RTX 4070",
	"10de:2204": "GeForce RTX 3090",
	"10de:2206": "GeForce RTX 3080",
	"10de:2484": "GeForce RTX 3070",
	"10de:2504": "GeForce RTX 3060",
	"10de:1eb8": "Tesla T4",
	"10de:20b0": "A100 SXM4 40GB",
	"10de:20b2": "A100 SXM4 80GB",
	"10de:20f1": "A100 PCIe 40GB",
	"10de:2230": "RTX A6000",
	"10de:26b5": "L40",
	"10de:27b8": "L4",
	"10de:2330": "H100 SXM5 80GB",
	"10de:2331": "H100 PCIe 80GB",
	"1002:744c": "Radeon RX 7900 XTX",
	"1002:73bf": "Radeon RX 6800/6900 XT",
	"1002:740c": "Instinct MI250X/MI250",
	"1002:67df": "Radeon RX 470/480/570/580/590",
	"1002:aaf0": "Polaris HDMI Audio",
	"8086:56a0": "Arc A770",
	"8086:56a1": "Arc A750",
	"8086:56a5": "Arc A380",
	"8086:1572": "Ethernet Controller X710",
	"8086:1592": "Ethernet Controller E810-C",
	"15b3:1017": "ConnectX-5",
	"15b3:101b": "ConnectX-6",
	"15b3:101d": "ConnectX-6 Dx",
	"1ac1:089a": "Coral Edge TPU",
}

// ParsePCIAddress validates a canonical lowercase PCI BDF address
// (DDDD:BB:DD.F) and returns libvirt XML hex components.
func ParsePCIAddress(addr string) (domain, bus, slot, function string, err error) {
	if len(addr) != 12 || addr[4] != ':' || addr[7] != ':' || addr[10] != '.' {
		return "", "", "", "", fmt.Errorf("invalid PCI address %q (expected DDDD:BB:DD.F)", addr)
	}
	isLowerHex := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
	}
	for i := 0; i < len(addr); i++ {
		if i == 4 || i == 7 || i == 10 {
			continue
		}
		if !isLowerHex(addr[i]) {
			return "", "", "", "", fmt.Errorf("invalid PCI address %q (must use lowercase hex)", addr)
		}
	}
	fn := addr[11]
	if fn < '0' || fn > '7' {
		return "", "", "", "", fmt.Errorf("invalid PCI function in %q (expected 0-7)", addr)
	}
	return "0x" + addr[0:4], "0x" + addr[5:7], "0x" + addr[8:10], "0x" + addr[11:12], nil
}

func classifyPCIDevice(pciClass string) (deviceType string, classLabel string, include bool) {
	if len(pciClass) < 4 {
		return "", "", false
	}
	base := pciClass[0:2]
	sub := pciClass[0:4]
	switch base {
	case "05", "06", "08", "0b":
		// Exclude memory controllers, bridges, system peripherals, and CPU descriptors.
		return "", "", false
	case "12":
		return "accelerator", "Processing Accelerator", true
	}
	switch sub {
	case "0300", "0302", "0380":
		return "gpu", "GPU", true
	case "0403":
		return "audio", "Audio Device", true
	case "0200", "0280":
		return "nic", "Network Controller", true
	case "0108", "0106", "0107", "0100", "0101", "0104":
		return "storage", "Storage Controller", true
	case "0c03":
		return "usb", "USB Controller", true
	default:
		return "other", "PCI Device", true
	}
}

func readTrimmedHex(path string, width int) (string, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	s := strings.ToLower(strings.TrimSpace(string(raw)))
	s = strings.TrimPrefix(s, "0x")
	if len(s) == 0 || len(s) > width {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	if len(s) < width {
		s = strings.Repeat("0", width-len(s)) + s
	}
	return s, true
}

func readIOMMUGroup(devDir string) int {
	target, err := os.Readlink(filepath.Join(devDir, "iommu_group"))
	if err != nil {
		return -1
	}
	base := filepath.Base(target)
	group, err := strconv.Atoi(base)
	if err != nil || group < 0 {
		return -1
	}
	return group
}

func readPCIDriver(devDir string) string {
	target, err := os.Readlink(filepath.Join(devDir, "driver"))
	if err != nil {
		return ""
	}
	base := filepath.Base(target)
	if base == "." || base == "/" || strings.ContainsRune(base, '\x00') {
		return ""
	}
	if len(base) > 64 {
		base = base[:64]
	}
	return base
}

func hasIOMMUGroups(sysfsRoot string) bool {
	entries, err := os.ReadDir(filepath.Join(sysfsRoot, "kernel", "iommu_groups"))
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err == nil {
			return true
		}
	}
	return false
}

// DiscoverPCIDevicesFromSysfs inspects a sysfs tree (normally "/sys") for
// IOMMU group presence and passthrough-eligible PCI devices.
func DiscoverPCIDevicesFromSysfs(sysfsRoot string) (bool, []catalog.HostPCIDeviceReport) {
	iommuEnabled := hasIOMMUGroups(sysfsRoot)
	pciDir := filepath.Join(sysfsRoot, "bus", "pci", "devices")
	entries, err := os.ReadDir(pciDir)
	if err != nil {
		return iommuEnabled, []catalog.HostPCIDeviceReport{}
	}
	devices := make([]catalog.HostPCIDeviceReport, 0, len(entries))
	for _, entry := range entries {
		addr := strings.ToLower(entry.Name())
		if _, _, _, _, err := ParsePCIAddress(addr); err != nil {
			continue
		}
		devDir := filepath.Join(pciDir, entry.Name())
		pciClass, ok := readTrimmedHex(filepath.Join(devDir, "class"), 6)
		if !ok {
			continue
		}
		deviceType, classLabel, include := classifyPCIDevice(pciClass)
		if !include {
			continue
		}
		vendorID, ok := readTrimmedHex(filepath.Join(devDir, "vendor"), 4)
		if !ok {
			continue
		}
		deviceID, ok := readTrimmedHex(filepath.Join(devDir, "device"), 4)
		if !ok {
			continue
		}
		vendorName := pciVendorNames[vendorID]
		if vendorName == "" {
			vendorName = "Vendor " + vendorID
		}
		deviceName := pciDeviceNames[vendorID+":"+deviceID]
		if deviceName == "" {
			deviceName = fmt.Sprintf("%s %s [%s:%s]", vendorName, classLabel, vendorID, deviceID)
		}
		driver := readPCIDriver(devDir)
		devices = append(devices, catalog.HostPCIDeviceReport{
			PCIAddress: addr,
			VendorID:   vendorID,
			DeviceID:   deviceID,
			PCIClass:   pciClass,
			DeviceType: deviceType,
			VendorName: vendorName,
			DeviceName: deviceName,
			IOMMUGroup: readIOMMUGroup(devDir),
			Driver:     driver,
			VFIOBound:  driver == "vfio-pci",
		})
	}
	sort.Slice(devices, func(i, j int) bool {
		return devices[i].PCIAddress < devices[j].PCIAddress
	})
	if len(devices) > maxReportedPCIDevices {
		devices = devices[:maxReportedPCIDevices]
	}
	return iommuEnabled, devices
}
