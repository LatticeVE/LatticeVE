//go:build linux

package hostagent

import "github.com/latticeve/latticeve/internal/catalog"

func ProbePCIDevices() (bool, []catalog.HostPCIDeviceReport) {
	return DiscoverPCIDevicesFromSysfs("/sys")
}
