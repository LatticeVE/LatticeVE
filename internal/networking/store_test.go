package networking

import (
	"context"
	"net/netip"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestIsReservedAddress(t *testing.T) {
	ipv4 := pgtype.Text{String: "10.20.0.0/16", Valid: true}
	gw4 := pgtype.Text{String: "10.20.0.1", Valid: true}
	ipv6 := pgtype.Text{String: "fd12:3456:789a:1::/64", Valid: true}
	gw6 := pgtype.Text{String: "fd12:3456:789a:1::1", Valid: true}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"10.20.0.0", true},
		{"10.20.0.1", true},
		{"10.20.255.255", true},
		{"10.20.0.2", false},
		{"fd12:3456:789a:1::", true},
		{"fd12:3456:789a:1::1", true},
		{"fd12:3456:789a:1::10", false},
	} {
		addr := netip.MustParseAddr(tc.addr)
		if got := isReservedAddress(ipv4, gw4, ipv6, gw6, true, addr); got != tc.want {
			t.Errorf("isReservedAddress(%s) = %t, want %t", tc.addr, got, tc.want)
		}
	}
	slash24 := pgtype.Text{String: "10.20.0.0/24", Valid: true}
	if !isReservedAddress(slash24, pgtype.Text{}, pgtype.Text{}, pgtype.Text{}, true, netip.MustParseAddr("10.20.0.254")) {
		t.Error("gatewayless /24 with dhcp4 enabled should reserve DHCP server_id .254")
	}
	if isReservedAddress(slash24, pgtype.Text{}, pgtype.Text{}, pgtype.Text{}, true, netip.MustParseAddr("10.20.0.253")) {
		t.Error("gatewayless /24 with dhcp4 enabled should not reserve .253")
	}
	if isReservedAddress(slash24, pgtype.Text{}, pgtype.Text{}, pgtype.Text{}, false, netip.MustParseAddr("10.20.0.254")) {
		t.Error("gatewayless /24 with dhcp4 disabled should not reserve .254")
	}
	gwSlash24 := pgtype.Text{String: "10.20.0.1", Valid: true}
	if !isReservedAddress(slash24, gwSlash24, pgtype.Text{}, pgtype.Text{}, true, netip.MustParseAddr("10.20.0.1")) {
		t.Error("/24 with gateway and dhcp4 enabled should reserve gateway .1")
	}
	if isReservedAddress(slash24, gwSlash24, pgtype.Text{}, pgtype.Text{}, true, netip.MustParseAddr("10.20.0.254")) {
		t.Error("/24 with gateway and dhcp4 enabled should not reserve .254")
	}
	p2p := pgtype.Text{String: "10.20.0.0/31", Valid: true}
	if isReservedAddress(p2p, pgtype.Text{}, pgtype.Text{}, pgtype.Text{}, false, netip.MustParseAddr("10.20.0.0")) {
		t.Error("/31 network address should not be reserved when no gateway is set and dhcp4 disabled")
	}
	if isReservedAddress(p2p, pgtype.Text{}, pgtype.Text{}, pgtype.Text{}, false, netip.MustParseAddr("10.20.0.1")) {
		t.Error("/31 broadcast address should not be reserved when no gateway is set and dhcp4 disabled")
	}
	if isReservedAddress(p2p, pgtype.Text{}, pgtype.Text{}, pgtype.Text{}, true, netip.MustParseAddr("10.20.0.0")) {
		t.Error("/31 .0 should not be reserved when no gateway is set and dhcp4 enabled")
	}
	if !isReservedAddress(p2p, pgtype.Text{}, pgtype.Text{}, pgtype.Text{}, true, netip.MustParseAddr("10.20.0.1")) {
		t.Error("/31 .1 should be reserved as DHCP server_id when no gateway is set and dhcp4 enabled")
	}
}

func TestWithinIPv4Range(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"198.51.100.9", false},
		{"198.51.100.10", true},
		{"198.51.100.100", true},
		{"198.51.100.200", true},
		{"198.51.100.201", false},
	} {
		if got := withinIPv4Range(netip.MustParseAddr(tc.addr), "198.51.100.10", "198.51.100.200"); got != tc.want {
			t.Errorf("withinIPv4Range(%s) = %t, want %t", tc.addr, got, tc.want)
		}
	}
}

func TestCreatePortRejectsInvalidSpecifications(t *testing.T) {
	valid := PortSpec{
		ID: "123e4567-e89b-42d3-a456-426614174000", ProjectID: "123e4567-e89b-42d3-a456-426614174001",
		NetworkID: "123e4567-e89b-42d3-a456-426614174002", OwnerType: "vm",
		OwnerID: "123e4567-e89b-42d3-a456-426614174003", MAC: "02:00:00:00:00:01",
	}
	for _, tc := range []struct {
		name string
		edit func(*PortSpec)
	}{
		{"invalid ID", func(p *PortSpec) { p.ID = "bad" }},
		{"unsupported owner", func(p *PortSpec) { p.OwnerType = "host" }},
		{"multicast MAC", func(p *PortSpec) { p.MAC = "01:00:5e:00:00:01" }},
		{"zero MAC", func(p *PortSpec) { p.MAC = "00:00:00:00:00:00" }},
		{"EUI-64 MAC", func(p *PortSpec) { p.MAC = "02:00:00:00:00:00:00:01" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := valid
			tc.edit(&spec)
			if _, err := (*Store)(nil).CreatePort(context.Background(), spec); err == nil {
				t.Fatal("invalid port specification accepted")
			}
		})
	}
}

func TestPrefixContains(t *testing.T) {
	ipv4 := pgtype.Text{String: "10.20.0.0/16", Valid: true}
	ipv6 := pgtype.Text{String: "fd12:3456:789a:1::/64", Valid: true}
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"10.20.4.5", true}, {"10.21.4.5", false},
		{"fd12:3456:789a:1::20", true}, {"fd12:3456:789a:2::20", false},
	} {
		address, err := netip.ParseAddr(tc.address)
		if err != nil {
			t.Fatal(err)
		}
		if got := prefixContains(ipv4, ipv6, address); got != tc.want {
			t.Fatalf("prefixContains(%s) = %t, want %t", tc.address, got, tc.want)
		}
	}
}

func TestParseNetworkPrefix(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prefix  string
		gateway string
		family  int
		valid   bool
	}{
		{"valid IPv4", "10.1.0.0/16", "10.1.0.1", 4, true},
		{"host bits", "10.1.2.3/16", "10.1.0.1", 4, false},
		{"wrong family", "fd12::/64", "", 4, false},
		{"IPv6 not /64", "fd12:3456::/56", "fd12:3456::1", 6, false},
		{"gateway outside", "10.1.0.0/16", "10.2.0.1", 4, false},
		{"gateway without prefix", "", "10.1.0.1", 4, false},
		{"valid IPv6 /64", "fd12:3456:789a:1::/64", "fd12:3456:789a:1::1", 6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseNetworkPrefix(tc.prefix, tc.gateway, tc.family)
			if (err == nil) != tc.valid {
				t.Fatalf("parseNetworkPrefix(%q, %q): %v", tc.prefix, tc.gateway, err)
			}
		})
	}
}
