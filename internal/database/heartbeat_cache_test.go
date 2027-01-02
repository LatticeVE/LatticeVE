package database

import (
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestHostPCIDeviceDirtyHashAndCertCache(t *testing.T) {
	c := NewCatalog(nil)
	now := time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)

	devs := []catalog.HostPCIDeviceReport{
		{
			PCIAddress: "0000:01:00.0",
			VendorID:   "10de",
			DeviceID:   "2684",
			PCIClass:   "030000",
			DeviceType: "gpu",
			VendorName: "NVIDIA",
			DeviceName: "RTX 4090",
			IOMMUGroup: 14,
			Driver:     "vfio-pci",
			VFIOBound:  true,
		},
	}
	h1 := hashHostPCIDevices(devs)
	if h1 != hashHostPCIDevices(devs) {
		t.Fatal("hashHostPCIDevices must be deterministic")
	}

	// Field mutations must produce distinct hashes.
	changedDriver := append([]catalog.HostPCIDeviceReport(nil), devs...)
	changedDriver[0].Driver = "nouveau"
	if hashHostPCIDevices(changedDriver) == h1 {
		t.Fatal("expected driver change to alter hash")
	}
	changedVFIO := append([]catalog.HostPCIDeviceReport(nil), devs...)
	changedVFIO[0].VFIOBound = false
	if hashHostPCIDevices(changedVFIO) == h1 {
		t.Fatal("expected vfio_bound change to alter hash")
	}
	changedGroup := append([]catalog.HostPCIDeviceReport(nil), devs...)
	changedGroup[0].IOMMUGroup = 15
	if hashHostPCIDevices(changedGroup) == h1 {
		t.Fatal("expected iommu_group change to alter hash")
	}
	addedDev := append(append([]catalog.HostPCIDeviceReport(nil), devs...), catalog.HostPCIDeviceReport{PCIAddress: "0000:01:00.1"})
	if hashHostPCIDevices(addedDev) == h1 {
		t.Fatal("expected device count change to alter hash")
	}

	// First sync runs; repeat within 10m skips; different host is independent.
	if !c.shouldSyncHostPCIDevices("host-1", h1, now) {
		t.Fatal("expected first PCI sync to run")
	}
	c.markHostPCIDevicesSynced("host-1", h1, now)
	if c.shouldSyncHostPCIDevices("HOST-1", h1, now.Add(5*time.Minute)) {
		t.Fatal("expected unchanged PCI hash within 10m to skip")
	}
	if !c.shouldSyncHostPCIDevices("host-2", h1, now.Add(time.Minute)) {
		t.Fatal("expected other host PCI sync to be independent")
	}
	h2 := hashHostPCIDevices(changedDriver)
	if !c.shouldSyncHostPCIDevices("host-1", h2, now.Add(time.Minute)) {
		t.Fatal("expected changed PCI hash to trigger sync immediately")
	}
	if !c.shouldSyncHostPCIDevices("host-1", h1, now.Add(pciHeartbeatRefreshInterval)) {
		t.Fatal("expected refresh interval expiry to trigger sync")
	}

	// Cert retirement check skips unchanged fingerprint, triggers on rotation.
	var fp1, fp2 [32]byte
	fp1[0] = 1
	fp2[0] = 2
	if !c.shouldRetireOlderHostCerts("host-1", fp1[:]) {
		t.Fatal("expected first cert check to run")
	}
	c.markHostCertObserved("host-1", fp1[:])
	if c.shouldRetireOlderHostCerts("HOST-1", fp1[:]) {
		t.Fatal("expected same cert fingerprint to skip retire check")
	}
	if !c.shouldRetireOlderHostCerts("host-1", fp2[:]) {
		t.Fatal("expected rotated cert fingerprint to trigger retire check")
	}
}
