package ovn

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls [][]string
	errOn string
	outOn map[string]string
}

func (f *fakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	joined := strings.Join(args, " ")
	if f.errOn != "" && len(args) > 0 && strings.Contains(joined, f.errOn) {
		return []byte("ovn-nbctl error"), errors.New("exit 1")
	}
	for pattern, out := range f.outOn {
		if strings.Contains(joined, pattern) {
			return []byte(out), nil
		}
	}
	return nil, nil
}

func TestBuildACLMatch(t *testing.T) {
	p22 := 22
	p80 := 80
	p443 := 443
	dir, match, verdict, err := BuildACLMatch("pg_1", SecurityGroupRule{
		Direction:  "ingress",
		Priority:   100,
		Action:     "allow",
		Protocol:   "tcp",
		RemoteCIDR: "192.0.2.0/24",
		PortStart:  &p22,
		PortEnd:    &p22,
	})
	if err != nil || dir != "to-lport" || verdict != "allow-related" ||
		match != "outport == @pg_1 && ip4.src == 192.0.2.0/24 && tcp && tcp.dst == 22" {
		t.Fatalf("ingress tcp match = (%q, %q, %q, %v)", dir, match, verdict, err)
	}

	dir, match, verdict, err = BuildACLMatch("pg_1", SecurityGroupRule{
		Direction:  "egress",
		Priority:   200,
		Action:     "deny",
		Protocol:   "udp",
		RemoteCIDR: "2001:db8::/32",
		PortStart:  &p80,
		PortEnd:    &p443,
	})
	if err != nil || dir != "from-lport" || verdict != "drop" ||
		match != "inport == @pg_1 && ip6.dst == 2001:db8::/32 && udp && udp.dst >= 80 && udp.dst <= 443" {
		t.Fatalf("egress v6 udp match = (%q, %q, %q, %v)", dir, match, verdict, err)
	}

	_, match, _, err = BuildACLMatch("pg_1", SecurityGroupRule{Direction: "ingress", Action: "allow", Protocol: "icmp", RemoteCIDR: "192.0.2.0/24"})
	if err != nil || !strings.Contains(match, "icmp4") {
		t.Fatalf("icmp v4 match = %q err=%v", match, err)
	}
	_, match, _, err = BuildACLMatch("pg_1", SecurityGroupRule{Direction: "ingress", Action: "allow", Protocol: "icmpv6", RemoteCIDR: "2001:db8::/32"})
	if err != nil || !strings.Contains(match, "icmp6") {
		t.Fatalf("icmpv6 match = %q err=%v", match, err)
	}
	for _, rule := range []SecurityGroupRule{
		{Direction: "ingress", Action: "allow", Protocol: "icmp", RemoteCIDR: "2001:db8::/32"},
		{Direction: "ingress", Action: "allow", Protocol: "icmpv6", RemoteCIDR: "192.0.2.0/24"},
	} {
		if _, _, _, err := BuildACLMatch("pg_1", rule); err == nil {
			t.Fatalf("expected ICMP CIDR family mismatch to fail for %+v", rule)
		}
	}
}

type fakeOVNStore struct {
	networks      []NetworkDesiredState
	ports         []PortDesiredState
	sgs           []SecurityGroupDesiredState
	fips          []FloatingIPDesiredState
	vpcs          []VPCDesiredState
	peerings      []VPCPeeringDesiredState
	lbs           []LoadBalancerDesiredState
	reconciledNet []string
	erroredNet    []string
	reconciledPrt []string
	reconciledSG  []string
	reconciledFIP []string
	reconciledVPC []string
	reconciledPr  []string
	reconciledLB  []string
}

func (f *fakeOVNStore) ListNetworksToReconcile(context.Context) ([]NetworkDesiredState, error) {
	return f.networks, nil
}
func (f *fakeOVNStore) MarkNetworkReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledNet = append(f.reconciledNet, id)
	return nil
}
func (f *fakeOVNStore) MarkNetworkError(_ context.Context, id string, _ int64, _ string) error {
	f.erroredNet = append(f.erroredNet, id)
	return nil
}
func (f *fakeOVNStore) ListPortsToReconcile(context.Context) ([]PortDesiredState, error) {
	return f.ports, nil
}
func (f *fakeOVNStore) MarkPortReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledPrt = append(f.reconciledPrt, id)
	return nil
}
func (f *fakeOVNStore) MarkPortError(context.Context, string, int64, string) error { return nil }
func (f *fakeOVNStore) ListSecurityGroupsToReconcile(context.Context) ([]SecurityGroupDesiredState, error) {
	return f.sgs, nil
}
func (f *fakeOVNStore) MarkSecurityGroupReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledSG = append(f.reconciledSG, id)
	return nil
}
func (f *fakeOVNStore) ListFloatingIPsToReconcile(context.Context) ([]FloatingIPDesiredState, error) {
	return f.fips, nil
}
func (f *fakeOVNStore) MarkFloatingIPReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledFIP = append(f.reconciledFIP, id)
	return nil
}
func (f *fakeOVNStore) MarkFloatingIPError(context.Context, string, int64, string) error { return nil }
func (f *fakeOVNStore) ListVPCsToReconcile(context.Context) ([]VPCDesiredState, error) {
	return f.vpcs, nil
}
func (f *fakeOVNStore) MarkVPCReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledVPC = append(f.reconciledVPC, id)
	return nil
}
func (f *fakeOVNStore) MarkVPCError(context.Context, string, int64, string) error { return nil }
func (f *fakeOVNStore) ListVPCPeeringsToReconcile(context.Context) ([]VPCPeeringDesiredState, error) {
	return f.peerings, nil
}
func (f *fakeOVNStore) MarkVPCPeeringReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledPr = append(f.reconciledPr, id)
	return nil
}
func (f *fakeOVNStore) MarkVPCPeeringError(context.Context, string, int64, string) error { return nil }
func (f *fakeOVNStore) ListLoadBalancersToReconcile(context.Context) ([]LoadBalancerDesiredState, error) {
	return f.lbs, nil
}
func (f *fakeOVNStore) MarkLoadBalancerReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledLB = append(f.reconciledLB, id)
	return nil
}
func (f *fakeOVNStore) MarkLoadBalancerError(context.Context, string, int64, string) error {
	return nil
}

func TestReconcileOnce(t *testing.T) {
	runner := &fakeRunner{}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "00000000-0000-4000-8000-000000000001"
	zoneID := "00000000-0000-4000-8000-000000000002"
	portID := "00000000-0000-4000-8000-000000000003"
	sgID := "00000000-0000-4000-8000-000000000004"

	fipID := "00000000-0000-4000-8000-000000000005"
	extProvID := "00000000-0000-4000-8000-000000000006"

	p22 := 22
	store := &fakeOVNStore{
		networks: []NetworkDesiredState{{
			ID: netID, ZoneID: zoneID, Topology: "routed",
			IPv4CIDR: "10.20.0.0/16", IPv4Gateway: "10.20.0.1",
			ExternalProviderNetworkID: extProvID, ExternalPhysicalNetwork: "external",
			ExternalIPv4CIDR: "192.168.1.0/24", ExternalIPv4Gateway: "192.168.1.254",
			SNATIP: "192.168.1.210", GatewayChassis: []string{"lve-host-1", "lve-host-2"},
			State: "pending", Generation: 1,
		}},
		ports: []PortDesiredState{{
			ID: portID, NetworkID: netID, MAC: "02:00:00:00:00:01",
			Addresses: []string{"10.20.0.10"}, State: "pending", Generation: 1,
		}},
		sgs: []SecurityGroupDesiredState{{
			ID: sgID, PortIDs: []string{portID}, Generation: 1,
			Rules: []SecurityGroupRule{{Direction: "ingress", Priority: 100, Action: "allow", Protocol: "tcp", RemoteCIDR: "0.0.0.0/0", PortStart: &p22, PortEnd: &p22}},
		}},
		fips: []FloatingIPDesiredState{{
			ID: fipID, NetworkID: netID, Address: "192.168.1.211", FixedIP: "10.20.0.10",
			State: "pending", Generation: 1,
		}},
	}
	rec, err := NewReconciler(store, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reconciledNet) != 1 || len(store.reconciledPrt) != 1 || len(store.reconciledSG) != 1 || len(store.reconciledFIP) != 1 {
		t.Fatalf("unexpected reconciled counts: net=%v port=%v sg=%v fip=%v", store.reconciledNet, store.reconciledPrt, store.reconciledSG, store.reconciledFIP)
	}
	var sawSNAT, sawDNAT, sawChassis bool
	for _, call := range runner.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "lr-nat-add lr-net-"+netID+" snat 192.168.1.210 10.20.0.0/16") {
			sawSNAT = true
		}
		if strings.Contains(joined, "lr-nat-add lr-net-"+netID+" dnat_and_snat 192.168.1.211 10.20.0.10") {
			sawDNAT = true
		}
		if strings.Contains(joined, "lrp-set-gateway-chassis lrp-ext-"+netID+" lve-host-1 2") {
			sawChassis = true
		}
	}
	if !sawSNAT || !sawDNAT || !sawChassis {
		t.Fatalf("missing OVN gateway/NAT calls: snat=%v dnat=%v chassis=%v", sawSNAT, sawDNAT, sawChassis)
	}
}

func TestReconcileVPCMultiSubnetPeeringAndLB(t *testing.T) {
	runner := &fakeRunner{}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	zoneID := "00000000-0000-4000-8000-000000000002"
	vpcAID := "00000000-0000-4000-8000-000000000010"
	vpcBID := "00000000-0000-4000-8000-000000000011"
	sub1ID := "00000000-0000-4000-8000-000000000012"
	sub2ID := "00000000-0000-4000-8000-000000000013"
	peerID := "00000000-0000-4000-8000-000000000014"
	lbID := "00000000-0000-4000-8000-000000000015"
	extProvID := "00000000-0000-4000-8000-000000000006"

	store := &fakeOVNStore{
		vpcs: []VPCDesiredState{
			{
				ID: vpcAID, ZoneID: zoneID, CIDR: "10.110.0.0/16",
				ExternalProviderNetworkID: extProvID, ExternalPhysicalNetwork: "external",
				ExternalIPv4CIDR: "192.168.1.0/24", ExternalIPv4Gateway: "192.168.1.254",
				SNATIP: "192.168.1.210", GatewayChassis: []string{"lve-host-1"},
				Routes: []VPCRouteDesiredState{{DestinationCIDR: "172.16.0.0/16", NextHop: "10.110.1.254"}},
				State:  "pending", Generation: 1,
			},
			{
				ID: vpcBID, ZoneID: zoneID, CIDR: "10.120.0.0/16",
				State: "pending", Generation: 1,
			},
		},
		networks: []NetworkDesiredState{
			{ID: sub1ID, ZoneID: zoneID, VPCID: vpcAID, Topology: "routed", IPv4CIDR: "10.110.1.0/24", IPv4Gateway: "10.110.1.1", State: "pending", Generation: 1},
			{ID: sub2ID, ZoneID: zoneID, VPCID: vpcAID, Topology: "routed", IPv4CIDR: "10.110.2.0/24", IPv4Gateway: "10.110.2.1", State: "pending", Generation: 1},
		},
		peerings: []VPCPeeringDesiredState{
			{ID: peerID, VPCAID: vpcAID, VPCBID: vpcBID, VPCACIDR: "10.110.0.0/16", VPCBCIDR: "10.120.0.0/16", TransitCIDR: "169.254.1.0/30", State: "pending", Generation: 1},
		},
		lbs: []LoadBalancerDesiredState{
			{
				ID: lbID, VPCID: vpcAID, VIP: "10.110.1.100", Protocol: "tcp", VIPPort: 80,
				Backends:  []LoadBalancerBackend{{IP: "10.110.2.10", Port: 8080}, {IP: "10.110.2.11", Port: 8080}},
				SubnetIDs: []string{sub1ID, sub2ID}, State: "pending", Generation: 1,
			},
		},
	}
	rec, err := NewReconciler(store, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reconciledVPC) != 2 || len(store.reconciledNet) != 2 || len(store.reconciledPr) != 1 || len(store.reconciledLB) != 1 {
		t.Fatalf("unexpected reconciled counts: vpc=%v net=%v peer=%v lb=%v", store.reconciledVPC, store.reconciledNet, store.reconciledPr, store.reconciledLB)
	}
	var sawSub1OnVPC, sawSub2OnVPC, sawCustomRoute, sawPeerA, sawPeerRoute, sawLBAdd, sawLRLB bool
	for _, call := range runner.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "lrp-add lr-vpc-"+vpcAID+" lrp-"+sub1ID) {
			sawSub1OnVPC = true
		}
		if strings.Contains(joined, "lrp-add lr-vpc-"+vpcAID+" lrp-"+sub2ID) {
			sawSub2OnVPC = true
		}
		if strings.Contains(joined, "lr-route-add lr-vpc-"+vpcAID+" 172.16.0.0/16 10.110.1.254") {
			sawCustomRoute = true
		}
		if strings.Contains(joined, "lrp-add lr-vpc-"+vpcAID+" lrp-peera-"+peerID) && strings.Contains(joined, "peer=lrp-peerb-"+peerID) {
			sawPeerA = true
		}
		if strings.Contains(joined, "lr-route-add lr-vpc-"+vpcAID+" 10.120.0.0/16 169.254.1.2") {
			sawPeerRoute = true
		}
		if strings.Contains(joined, "lb-add lb-"+lbID+" 10.110.1.100:80 10.110.2.10:8080,10.110.2.11:8080 tcp") {
			sawLBAdd = true
		}
		if strings.Contains(joined, "lr-lb-add lr-vpc-"+vpcAID+" lb-"+lbID) {
			sawLRLB = true
		}
	}
	if !sawSub1OnVPC || !sawSub2OnVPC || !sawCustomRoute || !sawPeerA || !sawPeerRoute || !sawLBAdd || !sawLRLB {
		t.Fatalf("missing OVN VPC calls: sub1=%v sub2=%v route=%v peerA=%v peerRoute=%v lbAdd=%v lrLB=%v",
			sawSub1OnVPC, sawSub2OnVPC, sawCustomRoute, sawPeerA, sawPeerRoute, sawLBAdd, sawLRLB)
	}
}

func TestEnsureVPCRemovesStaleRoutesAndPreservesPeeringRoutes(t *testing.T) {
	vpcID := "00000000-0000-4000-8000-000000000010"
	runner := &fakeRunner{
		outOn: map[string]string{
			"lr-route-list lr-vpc-" + vpcID: strings.Join([]string{
				"IPv4 Routes",
				"Route Table <main>:",
				"               172.16.0.0/16                10.110.1.254 dst-ip",
				"               172.17.0.0/16                10.110.1.254 dst-ip",
				"               10.120.0.0/16                 169.254.1.2 dst-ip",
				"                   0.0.0.0/0               192.168.1.254 dst-ip",
			}, "\n"),
		},
	}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	err = client.EnsureVPC(context.Background(), VPCDesiredState{
		ID:                        vpcID,
		ZoneID:                    "00000000-0000-4000-8000-000000000002",
		CIDR:                      "10.110.0.0/16",
		ExternalProviderNetworkID: "00000000-0000-4000-8000-000000000006",
		ExternalPhysicalNetwork:   "external",
		ExternalIPv4CIDR:          "192.168.1.0/24",
		ExternalIPv4Gateway:       "192.168.1.254",
		SNATIP:                    "192.168.1.210",
		GatewayChassis:            []string{"lve-host-1"},
		Routes:                    []VPCRouteDesiredState{{DestinationCIDR: "172.17.0.0/16", NextHop: "10.110.1.254"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var deletedStale, deletedPeering, keptStatic bool
	for _, call := range runner.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "lr-route-del lr-vpc-"+vpcID+" 172.16.0.0/16 10.110.1.254") {
			deletedStale = true
		}
		if strings.Contains(joined, "lr-route-del lr-vpc-"+vpcID+" 10.120.0.0/16") {
			deletedPeering = true
		}
		if strings.Contains(joined, "lr-route-add lr-vpc-"+vpcID+" 172.17.0.0/16 10.110.1.254") {
			keptStatic = true
		}
	}
	if !deletedStale || deletedPeering || !keptStatic {
		t.Fatalf("unexpected route diffing calls: deletedStale=%v deletedPeering=%v keptStatic=%v calls=%v",
			deletedStale, deletedPeering, keptStatic, runner.calls)
	}
}
