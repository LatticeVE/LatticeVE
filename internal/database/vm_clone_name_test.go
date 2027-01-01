package database

import (
	"strings"
	"testing"
)

func TestCloneVolumeNameRetainsDeviceSuffixWithinLimit(t *testing.T) {
	name := strings.Repeat("a", 128)
	got := cloneVolumeName(name, "vdb")
	if len([]rune(got)) > 128 {
		t.Fatalf("clone volume name length = %d, want <= 128", len([]rune(got)))
	}
	if !strings.HasSuffix(got, "-vdb") {
		t.Fatalf("clone volume name %q dropped device suffix", got)
	}
	if got == cloneVolumeName("b"+strings.Repeat("a", 127), "vdb") {
		t.Fatalf("different clone names collided: %q", got)
	}
}
