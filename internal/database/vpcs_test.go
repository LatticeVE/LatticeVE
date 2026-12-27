package database

import (
	"net/netip"
	"testing"
)

func TestUsableLoadBalancerVIP(t *testing.T) {
	prefix := netip.MustParsePrefix("10.110.0.0/16")
	for _, tc := range []struct {
		vip  string
		want bool
	}{
		{"10.110.1.100", true},
		{"10.110.0.1", true},
		{"10.110.255.254", true},
		{"10.110.0.0", false},     // network address
		{"10.110.255.255", false}, // broadcast
		{"10.111.1.1", false},     // outside VPC
		{"0.0.0.0", false},
		{"127.0.0.1", false},
		{"224.0.0.1", false},
		{"255.255.255.255", false},
		{"2001:db8::1", false},
	} {
		vip, err := netip.ParseAddr(tc.vip)
		if err != nil {
			t.Fatal(err)
		}
		if got := usableLoadBalancerVIP(vip, prefix); got != tc.want {
			t.Errorf("usableLoadBalancerVIP(%s) = %t, want %t", tc.vip, got, tc.want)
		}
	}
}
