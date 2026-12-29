package ovn

import "testing"

func TestValidateChassisNameRejectsFlagsAndInjection(t *testing.T) {
	for _, valid := range []string{"host-1", "node01.lab.internal", "hv_02"} {
		if err := validateChassisName(valid); err != nil {
			t.Fatalf("expected %q to be valid, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "--", "-flag", "--timeout=0", "host name", "host\nname", "host:1", ".leadingdot", "../etc"} {
		if err := validateChassisName(invalid); err == nil {
			t.Fatalf("expected %q to be rejected", invalid)
		}
	}
}
