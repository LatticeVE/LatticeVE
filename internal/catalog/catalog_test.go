package catalog

import "testing"

func TestValidUUID(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"00000000-0000-4000-8000-000000000001", true},
		{"ABCDEF01-2345-6789-abcd-ef0123456789", true},
		{"12345678-1234-1234-1234-1234567890--", false},
		{"12345678-1234-1234-1234-12345678901", false},
		{"12345678-1234-1234-1234-1234567890123", false},
		{"12345678_1234-1234-1234-123456789012", false},
		{"12345678-1234-1234-1234-12345678901g", false},
		{"", false},
	} {
		if got := ValidUUID(tc.value); got != tc.want {
			t.Errorf("ValidUUID(%q) = %t, want %t", tc.value, got, tc.want)
		}
	}
}
