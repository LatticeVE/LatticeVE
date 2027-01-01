//go:build linux

package csi

import "testing"

func TestCSIValidationHelpers(t *testing.T) {
	for _, valid := range []string{"vdb", "/dev/vdb", "vdz"} {
		got, err := validateCSIDeviceName(valid)
		if err != nil || len(got) == 0 {
			t.Fatalf("validateCSIDeviceName(%q) = %q, %v; want valid", valid, got, err)
		}
	}
	for _, bad := range []string{"vda", "/dev/vda", "../vdb", "sda", "vdb;rm", ""} {
		if _, err := validateCSIDeviceName(bad); err == nil {
			t.Fatalf("validateCSIDeviceName(%q) succeeded; want error", bad)
		}
	}
	for _, valid := range []string{"", "ext4", "xfs"} {
		if _, err := validateCSIFSType(valid); err != nil {
			t.Fatalf("validateCSIFSType(%q) failed: %v", valid, err)
		}
	}
	for _, bad := range []string{"btrfs", "ext4 -o remount", "../xfs"} {
		if _, err := validateCSIFSType(bad); err == nil {
			t.Fatalf("validateCSIFSType(%q) succeeded; want error", bad)
		}
	}
	if err := validateCSIMountOptions([]string{"noatime", "discard", "errors=remount-ro"}); err != nil {
		t.Fatalf("validateCSIMountOptions valid failed: %v", err)
	}
	for _, bad := range [][]string{{"-t"}, {"noatime,exec;id"}, {""}} {
		if err := validateCSIMountOptions(bad); err == nil {
			t.Fatalf("validateCSIMountOptions(%v) succeeded; want error", bad)
		}
	}
}
