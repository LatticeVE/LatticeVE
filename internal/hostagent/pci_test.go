package hostagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePCIAddress(t *testing.T) {
	dom, bus, slot, fn, err := ParsePCIAddress("0000:01:00.0")
	if err != nil {
		t.Fatalf("ParsePCIAddress valid: %v", err)
	}
	if dom != "0x0000" || bus != "0x01" || slot != "0x00" || fn != "0x0" {
		t.Fatalf("unexpected parts: %s %s %s %s", dom, bus, slot, fn)
	}

	for _, bad := range []string{"01:00.0", "0000:01:00.8", "0000:0A:00.0", "0000-01-00.0", ""} {
		if _, _, _, _, err := ParsePCIAddress(bad); err == nil {
			t.Fatalf("expected error for invalid PCI address %q", bad)
		}
	}
}

func TestDiscoverPCIDevicesFromSysfs(t *testing.T) {
	root := t.TempDir()

	// No IOMMU groups initially.
	iommu, devs := DiscoverPCIDevicesFromSysfs(root)
	if iommu || len(devs) != 0 {
		t.Fatalf("empty sysfs: iommu=%v devs=%v", iommu, devs)
	}

	if err := os.MkdirAll(filepath.Join(root, "kernel", "iommu_groups", "12"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "kernel", "iommu_groups", "15"), 0o755); err != nil {
		t.Fatal(err)
	}
	pciBase := filepath.Join(root, "bus", "pci", "devices")
	makeDev := func(addr, class, vendor, device, iommuGroup, driver string) {
		dir := filepath.Join(pciBase, addr)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "class"), []byte(class+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "vendor"), []byte(vendor+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "device"), []byte(device+"\n"), 0o644)
		if iommuGroup != "" {
			_ = os.Symlink(filepath.Join(root, "kernel", "iommu_groups", iommuGroup), filepath.Join(dir, "iommu_group"))
		}
		if driver != "" {
			_ = os.Symlink(filepath.Join(root, "bus", "pci", "drivers", driver), filepath.Join(dir, "driver"))
		}
	}

	// GPU + HDMI audio in IOMMU group 12
	makeDev("0000:01:00.0", "0x030000", "0x10de", "0x2684", "12", "vfio-pci")
	makeDev("0000:01:00.1", "0x040300", "0x10de", "0x22ba", "12", "vfio-pci")
	// Mellanox NIC in IOMMU group 15 bound to mlx5_core
	makeDev("0000:03:00.0", "0x020000", "0x15b3", "0x101d", "15", "mlx5_core")
	// PCI bridge should be excluded
	makeDev("0000:00:01.0", "0x060400", "0x8086", "0x1901", "1", "pcieport")

	iommu, devs = DiscoverPCIDevicesFromSysfs(root)
	if !iommu {
		t.Fatal("expected iommuEnabled=true")
	}
	if len(devs) != 3 {
		t.Fatalf("got %d devices, want 3: %+v", len(devs), devs)
	}
	if devs[0].PCIAddress != "0000:01:00.0" || devs[0].DeviceType != "gpu" || !devs[0].VFIOBound || devs[0].IOMMUGroup != 12 || devs[0].DeviceName != "GeForce RTX 4090" {
		t.Fatalf("unexpected GPU entry: %+v", devs[0])
	}
	if devs[1].PCIAddress != "0000:01:00.1" || devs[1].DeviceType != "audio" || !devs[1].VFIOBound || devs[1].IOMMUGroup != 12 {
		t.Fatalf("unexpected audio entry: %+v", devs[1])
	}
	if devs[2].PCIAddress != "0000:03:00.0" || devs[2].DeviceType != "nic" || devs[2].VFIOBound || devs[2].Driver != "mlx5_core" || devs[2].IOMMUGroup != 15 {
		t.Fatalf("unexpected NIC entry: %+v", devs[2])
	}
}

func TestRenderDomainXMLWithPCIDevices(t *testing.T) {
	xmlBytes, err := RenderDomainXML(DomainSpec{
		VMID:         "11111111-1111-4111-8111-111111111111",
		Name:         "gpu-vm",
		Architecture: "amd64",
		Firmware:     "uefi",
		CPUs:         4,
		MemoryBytes:  8 << 30,
		DiskPath:     "/var/lib/latticeve/pool/disk/root.qcow2",
		PCIDevices: []DomainPCIDevice{
			{Address: "0000:01:00.0"},
			{Address: "0000:01:00.1"},
		},
	})
	if err != nil {
		t.Fatalf("RenderDomainXML: %v", err)
	}
	xmlText := string(xmlBytes)
	want := `<hostdev mode="subsystem" type="pci" managed="yes">`
	if !strings.Contains(xmlText, want) {
		t.Fatalf("missing hostdev tag in XML:\n%s", xmlText)
	}
	if !strings.Contains(xmlText, `domain="0x0000" bus="0x01" slot="0x00" function="0x0"`) ||
		!strings.Contains(xmlText, `domain="0x0000" bus="0x01" slot="0x00" function="0x1"`) {
		t.Fatalf("missing PCI source addresses in XML:\n%s", xmlText)
	}

	if _, err := RenderDomainXML(DomainSpec{
		VMID:         "11111111-1111-4111-8111-111111111111",
		Name:         "bad-gpu-vm",
		Architecture: "amd64",
		CPUs:         2,
		MemoryBytes:  2 << 30,
		DiskPath:     "/var/lib/latticeve/pool/disk/root.qcow2",
		PCIDevices:   []DomainPCIDevice{{Address: "not-a-pci-addr"}},
	}); err == nil {
		t.Fatal("expected error for invalid PCI address in RenderDomainXML")
	}
}
