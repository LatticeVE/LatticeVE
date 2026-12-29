package ovn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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

func aclTransactionCalls(calls [][]string) [][]string {
	var out [][]string
	for _, call := range calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "acl-del") || strings.Contains(joined, "acl-add") {
			out = append(out, call)
		}
	}
	return out
}

func TestEnsureSecurityGroupDefaultDenyAndAllowOverride(t *testing.T) {
	runner := &fakeRunner{}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	sgID := "00000000-0000-4000-8000-000000000004"
	portID := "00000000-0000-4000-8000-000000000003"
	pg := PortGroupName(sgID)
	p22 := 22
	sg := SecurityGroupDesiredState{
		ID: sgID, PortIDs: []string{portID}, Generation: 1,
		Rules: []SecurityGroupRule{{Direction: "ingress", Priority: 100, Action: "allow", Protocol: "tcp", RemoteCIDR: "0.0.0.0/0", PortStart: &p22, PortEnd: &p22}},
	}
	if err := client.EnsureSecurityGroup(context.Background(), sg); err != nil {
		t.Fatal(err)
	}
	tx := aclTransactionCalls(runner.calls)
	if len(tx) != 1 {
		t.Fatalf("ACL replacement must be one atomic transaction, got calls: %v", runner.calls)
	}
	joined := strings.Join(tx[0], " ")
	if !strings.Contains(joined, "-- --type=port-group acl-del "+pg+" --") {
		t.Fatalf("transaction missing acl-del: %v", tx[0])
	}
	for _, want := range []string{
		"pg-set-ports " + pg + " " + portID,
		"acl-add " + pg + " to-lport 0 outport == @" + pg + " && ip4.src == 0.0.0.0/0 drop",
		"acl-add " + pg + " to-lport 0 outport == @" + pg + " && ip6.src == ::/0 drop",
		"acl-add " + pg + " from-lport 0 inport == @" + pg + " && ip4.dst == 0.0.0.0/0 drop",
		"acl-add " + pg + " from-lport 0 inport == @" + pg + " && ip6.dst == ::/0 drop",
		"acl-add " + pg + " from-lport 1 inport == @" + pg + " && ip4 && udp.src == 68 && udp.dst == 67 allow",
		"acl-add " + pg + " from-lport 1 inport == @" + pg + " && ip6 && udp.src == 546 && udp.dst == 547 allow",
		"acl-add " + pg + " to-lport 100 outport == @" + pg + " && ip4.src == 0.0.0.0/0 && tcp && tcp.dst == 22 allow-related",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("transaction missing %q: %v", want, tx[0])
		}
	}
}

func TestEnsureSecurityGroupEmptyRulesDefaultDeny(t *testing.T) {
	runner := &fakeRunner{}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	sgID := "00000000-0000-4000-8000-000000000004"
	pg := PortGroupName(sgID)
	if err := client.EnsureSecurityGroup(context.Background(), SecurityGroupDesiredState{ID: sgID, Generation: 1}); err != nil {
		t.Fatal(err)
	}
	tx := aclTransactionCalls(runner.calls)
	if len(tx) != 1 {
		t.Fatalf("ACL replacement must be one atomic transaction, got calls: %v", runner.calls)
	}
	joined := strings.Join(tx[0], " ")
	if !strings.Contains(joined, "clear Port_Group "+pg+" ports") {
		t.Fatalf("empty port set should clear ports atomically: %v", tx[0])
	}
	if got := strings.Count(joined, "acl-add"); got != 8 {
		t.Fatalf("empty security group must install 4 default-deny + 4 infra-allow ACLs, got %d: %v", got, tx[0])
	}
	for _, verdict := range []string{
		"to-lport 0 outport == @" + pg + " && ip4.src == 0.0.0.0/0 drop",
		"to-lport 0 outport == @" + pg + " && ip6.src == ::/0 drop",
		"from-lport 0 inport == @" + pg + " && ip4.dst == 0.0.0.0/0 drop",
		"from-lport 0 inport == @" + pg + " && ip6.dst == ::/0 drop",
	} {
		if !strings.Contains(joined, verdict) {
			t.Fatalf("missing default deny %q: %v", verdict, tx[0])
		}
	}
	if strings.Contains(joined, "allow-related") {
		t.Fatalf("empty security group should not install allow rules: %v", tx[0])
	}
}

func TestEnsureSecurityGroupFailureAndInvalidRulePreserveOldRules(t *testing.T) {
	sgID := "00000000-0000-4000-8000-000000000004"
	sg := SecurityGroupDesiredState{
		ID: sgID, Generation: 1,
		Rules: []SecurityGroupRule{{Direction: "ingress", Priority: 100, Action: "allow", Protocol: "any", RemoteCIDR: "0.0.0.0/0"}},
	}
	runner := &fakeRunner{errOn: "acl-add"}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.EnsureSecurityGroup(context.Background(), sg); err == nil {
		t.Fatal("expected OVN transaction error")
	}
	tx := aclTransactionCalls(runner.calls)
	if len(tx) != 1 {
		t.Fatalf("failed ACL replacement must still be a single transaction, got: %v", runner.calls)
	}
	if !strings.Contains(strings.Join(tx[0], " "), "acl-del") || !strings.Contains(strings.Join(tx[0], " "), "acl-add") {
		t.Fatalf("transaction must contain both delete and adds: %v", tx[0])
	}

	invalidRunner := &fakeRunner{}
	invalidClient, err := NewClient(invalidRunner)
	if err != nil {
		t.Fatal(err)
	}
	invalid := sg
	invalid.Rules = []SecurityGroupRule{{Direction: "bogus", Priority: 100, Action: "allow", Protocol: "any", RemoteCIDR: "0.0.0.0/0"}}
	if err := invalidClient.EnsureSecurityGroup(context.Background(), invalid); err == nil {
		t.Fatal("expected invalid rule error")
	}
	if len(invalidRunner.calls) != 0 {
		t.Fatalf("invalid rule must fail before any OVN mutation, got: %v", invalidRunner.calls)
	}
}

func TestExternalProviderNetworkPhysicalNetworkValidation(t *testing.T) {
	runner := &fakeRunner{}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "00000000-0000-4000-8000-000000000001"
	zoneID := "00000000-0000-4000-8000-000000000002"
	extProvID := "00000000-0000-4000-8000-000000000006"
	err = client.EnsureNetwork(context.Background(), NetworkDesiredState{
		ID: netID, ZoneID: zoneID, Topology: "routed",
		IPv4CIDR: "10.20.0.0/16", IPv4Gateway: "10.20.0.1",
		ExternalProviderNetworkID: extProvID, ExternalPhysicalNetwork: "bad net",
		ExternalVLANID: 7, ExternalIPv4CIDR: "192.168.1.0/24", ExternalIPv4Gateway: "192.168.1.254", SNATIP: "192.168.1.210",
	})
	if err == nil || !strings.Contains(err.Error(), "invalid physical network name") {
		t.Fatalf("EnsureNetwork external physical network error = %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("invalid external physical network must be rejected before OVN mutation: %v", runner.calls)
	}
	vpcID := "00000000-0000-4000-8000-000000000010"
	err = client.EnsureVPC(context.Background(), VPCDesiredState{
		ID: vpcID, ZoneID: zoneID, CIDR: "10.30.0.0/16",
		ExternalProviderNetworkID: extProvID, ExternalPhysicalNetwork: "bad=net",
		ExternalIPv4CIDR: "192.168.1.0/24", ExternalIPv4Gateway: "192.168.1.254", SNATIP: "192.168.1.211",
	})
	if err == nil || !strings.Contains(err.Error(), "invalid physical network name") {
		t.Fatalf("EnsureVPC external physical network error = %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("invalid external physical network must be rejected before OVN mutation: %v", runner.calls)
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

func TestEnsureStandaloneNetworkLoadBalancers(t *testing.T) {
	runner := &fakeRunner{}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "11111111-1111-4111-8111-111111111111"
	lbL2 := "22222222-2222-4222-8222-222222222222"
	lbRouted := "33333333-3333-4333-8333-333333333333"

	if err := client.EnsureLoadBalancer(context.Background(), LoadBalancerDesiredState{
		ID:         lbL2,
		VIP:        "192.168.10.50",
		Protocol:   "tcp",
		VIPPort:    80,
		Backends:   []LoadBalancerBackend{{IP: "192.168.10.20", Port: 30080}},
		SubnetIDs:  []string{netID},
		State:      "pending",
		Generation: 1,
	}); err != nil {
		t.Fatalf("EnsureLoadBalancer(L2) error = %v", err)
	}
	if err := client.EnsureLoadBalancer(context.Background(), LoadBalancerDesiredState{
		ID:         lbRouted,
		RouterName: TenantRouterName(netID),
		VIP:        "10.42.0.50",
		Protocol:   "udp",
		VIPPort:    53,
		Backends:   []LoadBalancerBackend{{IP: "10.42.0.10", Port: 30053}},
		SubnetIDs:  []string{netID},
		State:      "pending",
		Generation: 1,
	}); err != nil {
		t.Fatalf("EnsureLoadBalancer(routed) error = %v", err)
	}

	var sawL2Switch, sawL2Router, sawRoutedSwitch, sawRoutedRouter bool
	for _, call := range runner.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "ls-lb-add ls-"+netID+" lb-"+lbL2) {
			sawL2Switch = true
		}
		if strings.Contains(joined, "lr-lb-add") && strings.Contains(joined, "lb-"+lbL2) {
			sawL2Router = true
		}
		if strings.Contains(joined, "ls-lb-add ls-"+netID+" lb-"+lbRouted) {
			sawRoutedSwitch = true
		}
		if strings.Contains(joined, "lr-lb-add lr-net-"+netID+" lb-"+lbRouted) {
			sawRoutedRouter = true
		}
	}
	if !sawL2Switch || sawL2Router || !sawRoutedSwitch || !sawRoutedRouter {
		t.Fatalf("unexpected standalone LB OVN calls: l2Sw=%v l2Rtr=%v rSw=%v rRtr=%v",
			sawL2Switch, sawL2Router, sawRoutedSwitch, sawRoutedRouter)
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

type dhcpFakeRunner struct {
	calls   [][]string
	nextID  int
	rows    map[string]map[string]string
	seedDup []string
}

func newDHCPFakeRunner() *dhcpFakeRunner {
	return &dhcpFakeRunner{rows: make(map[string]map[string]string)}
}

func (f *dhcpFakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if len(args) == 0 {
		return nil, nil
	}
	if len(args) >= 4 && args[0] == "--bare" && args[1] == "--columns=_uuid" && args[2] == "find" && args[3] == "DHCP_Options" {
		var netFilter, famFilter string
		for _, a := range args[4:] {
			if strings.HasPrefix(a, "external_ids:latticeve_network_id=") {
				netFilter = strings.TrimPrefix(a, "external_ids:latticeve_network_id=")
			}
			if strings.HasPrefix(a, "external_ids:latticeve_ip_family=") {
				famFilter = strings.TrimPrefix(a, "external_ids:latticeve_ip_family=")
			}
		}
		var out []string
		for uuid, meta := range f.rows {
			if meta["net"] == netFilter && meta["fam"] == famFilter {
				out = append(out, uuid)
			}
		}
		if len(f.seedDup) > 0 && famFilter == "v4" {
			out = append(out, f.seedDup...)
			f.seedDup = nil
		}
		return []byte(strings.Join(out, "\n")), nil
	}
	if args[0] == "dhcp-options-create" && len(args) >= 2 {
		f.nextID++
		uuid := fmt.Sprintf("dhcp-uuid-%d", f.nextID)
		meta := map[string]string{"cidr": args[1]}
		for _, a := range args[2:] {
			if strings.HasPrefix(a, "latticeve_network_id=") {
				meta["net"] = strings.TrimPrefix(a, "latticeve_network_id=")
			}
			if strings.HasPrefix(a, "latticeve_ip_family=") {
				meta["fam"] = strings.TrimPrefix(a, "latticeve_ip_family=")
			}
		}
		f.rows[uuid] = meta
		return nil, nil
	}
	if args[0] == "dhcp-options-del" && len(args) >= 2 {
		delete(f.rows, args[1])
		return nil, nil
	}
	return nil, nil
}

func (f *dhcpFakeRunner) hasCallContaining(substr string) bool {
	for _, call := range f.calls {
		if strings.Contains(strings.Join(call, " "), substr) {
			return true
		}
	}
	return false
}

func (f *dhcpFakeRunner) countPrefix(prefix string) int {
	n := 0
	for _, call := range f.calls {
		if strings.HasPrefix(strings.Join(call, " "), prefix) {
			n++
		}
	}
	return n
}

func TestEUI64IPv6AndLastUsableIPv4(t *testing.T) {
	got, err := EUI64IPv6("2001:db8:10::/64", "02:11:22:33:44:55")
	if err != nil {
		t.Fatalf("EUI64IPv6 err = %v", err)
	}
	if got != "2001:db8:10:0:11:22ff:fe33:4455" {
		t.Fatalf("EUI64IPv6 = %q, want 2001:db8:10:0:11:22ff:fe33:4455", got)
	}
	for _, bad := range [][2]string{
		{"2001:db8::/48", "02:11:22:33:44:55"},
		{"10.0.0.0/24", "02:11:22:33:44:55"},
		{"2001:db8:10::/64", "not-a-mac"},
	} {
		if _, err := EUI64IPv6(bad[0], bad[1]); err == nil {
			t.Fatalf("expected EUI64IPv6(%q, %q) to fail", bad[0], bad[1])
		}
	}
	cases := []struct {
		cidr string
		want string
	}{
		{"10.30.0.0/24", "10.30.0.254"},
		{"10.30.0.0/30", "10.30.0.2"},
		{"10.30.0.0/31", "10.30.0.1"},
		{"10.30.0.5/32", "10.30.0.5"},
	}
	for _, tc := range cases {
		p := netip.MustParsePrefix(tc.cidr)
		if got := lastUsableIPv4(p); got != tc.want {
			t.Fatalf("lastUsableIPv4(%s) = %q, want %q", tc.cidr, got, tc.want)
		}
	}
}

func TestReconcileDualStackDHCPAndRA(t *testing.T) {
	runner := newDHCPFakeRunner()
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "00000000-0000-4000-8000-000000000101"
	zoneID := "00000000-0000-4000-8000-000000000102"
	portID := "00000000-0000-4000-8000-000000000103"

	netState := NetworkDesiredState{
		ID: netID, ZoneID: zoneID, Topology: "routed",
		IPv4CIDR: "10.20.0.0/24", IPv4Gateway: "10.20.0.1",
		IPv6Prefix: "2001:db8:20::/64", IPv6Gateway: "2001:db8:20::1",
		DHCP4Enabled: true, DHCP6Enabled: true, RAEnabled: true,
		MTU: 1450, State: "pending", Generation: 1,
	}
	portState := PortDesiredState{
		ID: portID, NetworkID: netID, MAC: "02:00:00:00:00:10",
		Addresses:    []string{"10.20.0.10", "2001:db8:20::10"},
		DHCP4Enabled: true, DHCP6Enabled: true, RAEnabled: true,
		IPv6Prefix: "2001:db8:20::/64", State: "pending", Generation: 1,
	}
	store := &fakeOVNStore{
		networks: []NetworkDesiredState{netState},
		ports:    []PortDesiredState{portState},
	}
	rec, err := NewReconciler(store, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	mac := deterministicRouterMAC(netID)
	lrp := RouterPortName(netID)
	for _, want := range []string{
		"clear Logical_Router_Port " + lrp + " ipv6_ra_configs",
		"set Logical_Router_Port " + lrp + " ipv6_ra_configs:address_mode=dhcpv6_stateful ipv6_ra_configs:send_periodic=true ipv6_ra_configs:min_interval=30 ipv6_ra_configs:max_interval=60 ipv6_ra_configs:rdnss=" + defaultIPv6RDNSS + " ipv6_ra_configs:mtu=1450",
		"dhcp-options-create 10.20.0.0/24 latticeve_network_id=" + netID + " latticeve_ip_family=v4",
		"dhcp-options-set-options dhcp-uuid-1 dns_server={1.1.1.1,8.8.8.8} lease_time=3600 mtu=1450 router=10.20.0.1 server_id=10.20.0.1 server_mac=" + mac,
		"dhcp-options-create 2001:db8:20::/64 latticeve_network_id=" + netID + " latticeve_ip_family=v6",
		"dhcp-options-set-options dhcp-uuid-2 dns_server={2606:4700:4700::1111,2001:4860:4860::8888} server_id=" + mac,
		"lsp-set-dhcpv4-options " + portID + " dhcp-uuid-1",
		"lsp-set-dhcpv6-options " + portID + " dhcp-uuid-2",
	} {
		if !runner.hasCallContaining(want) {
			t.Fatalf("missing call containing %q", want)
		}
	}

	// Re-run idempotently: reuse existing DHCP_Options UUIDs and delete any stray duplicate.
	runner.seedDup = []string{"dhcp-dup-99"}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := runner.countPrefix("dhcp-options-create"); got != 2 {
		t.Fatalf("dhcp-options-create count = %d, want 2 (reused existing)", got)
	}
	if !runner.hasCallContaining("dhcp-options-del dhcp-dup-99") {
		t.Fatalf("expected duplicate DHCP_Options row to be deleted")
	}

	// DeleteNetwork removes both v4 and v6 DHCP_Options.
	if err := client.DeleteNetwork(context.Background(), netState); err != nil {
		t.Fatal(err)
	}
	if !runner.hasCallContaining("dhcp-options-del dhcp-uuid-1") || !runner.hasCallContaining("dhcp-options-del dhcp-uuid-2") {
		t.Fatalf("expected DeleteNetwork to remove both v4 and v6 DHCP_Options")
	}
}

func TestEnsureNetworkAndPortSLAACOnly(t *testing.T) {
	runner := newDHCPFakeRunner()
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "00000000-0000-4000-8000-000000000201"
	zoneID := "00000000-0000-4000-8000-000000000202"
	portID := "00000000-0000-4000-8000-000000000203"
	mac := "02:11:22:33:44:55"
	eui, err := EUI64IPv6("2001:db8:30::/64", mac)
	if err != nil {
		t.Fatal(err)
	}

	err = client.EnsureNetwork(context.Background(), NetworkDesiredState{
		ID: netID, ZoneID: zoneID, Topology: "routed",
		IPv6Prefix: "2001:db8:30::/64", IPv6Gateway: "2001:db8:30::1",
		RAEnabled: true, DHCP6Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if runner.countPrefix("dhcp-options-create") != 0 {
		t.Fatalf("expected no DHCP_Options for SLAAC-only network")
	}
	if !runner.hasCallContaining("ipv6_ra_configs:address_mode=slaac") {
		t.Fatalf("expected slaac address_mode on router port")
	}

	err = client.EnsurePort(context.Background(), PortDesiredState{
		ID: portID, NetworkID: netID, MAC: mac,
		RAEnabled: true, DHCP6Enabled: false, IPv6Prefix: "2001:db8:30::/64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !runner.hasCallContaining("lsp-set-port-security "+portID+" "+mac+" "+eui) ||
		!runner.hasCallContaining("clear Logical_Switch_Port "+portID+" dhcpv6_options") {
		t.Fatalf("expected EUI-64 port security and cleared dhcpv6_options, calls=%v", runner.calls)
	}
}

func TestEnsureNetworkL2DHCPv4WithoutGateway(t *testing.T) {
	runner := newDHCPFakeRunner()
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "00000000-0000-4000-8000-000000000301"
	zoneID := "00000000-0000-4000-8000-000000000302"

	err = client.EnsureNetwork(context.Background(), NetworkDesiredState{
		ID: netID, ZoneID: zoneID, Topology: "l2",
		IPv4CIDR: "10.30.0.0/24", DHCP4Enabled: true, PhysicalNetwork: "physnet1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if runner.hasCallContaining("lr-add") || runner.hasCallContaining("ipv6_ra_configs") {
		t.Fatalf("L2 network should not create router or RA configs")
	}
	if !runner.hasCallContaining("server_id=10.30.0.254") {
		t.Fatalf("expected last usable IPv4 10.30.0.254 as server_id")
	}
	for _, call := range runner.calls {
		if call[0] == "dhcp-options-set-options" && strings.Contains(strings.Join(call, " "), "router=") {
			t.Fatalf("L2 network without gateway should not set router= option: %v", call)
		}
	}
}

func TestEnsurePortMissingDHCPv4OptionsAndIPv4OnlyPortOnDualStack(t *testing.T) {
	runner := newDHCPFakeRunner()
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "00000000-0000-4000-8000-000000000401"
	portID := "00000000-0000-4000-8000-000000000402"
	store := &fakeOVNStore{
		ports: []PortDesiredState{{
			ID: portID, NetworkID: netID, MAC: "02:00:00:00:00:40",
			Addresses: []string{"10.40.0.10"}, DHCP4Enabled: true, State: "pending", Generation: 1,
		}},
	}
	rec, err := NewReconciler(store, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reconciledPrt) != 0 {
		t.Fatalf("expected port with missing DHCPv4 options not to reconcile, got %v", store.reconciledPrt)
	}

	// Provision v4 options only, and ensure an IPv4-only port on a dual-stack network binds v4 and clears v6.
	if err := client.EnsureNetwork(context.Background(), NetworkDesiredState{
		ID: netID, ZoneID: "00000000-0000-4000-8000-000000000403", Topology: "routed",
		IPv4CIDR: "10.40.0.0/24", IPv4Gateway: "10.40.0.1", DHCP4Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	err = client.EnsurePort(context.Background(), PortDesiredState{
		ID: portID, NetworkID: netID, MAC: "02:00:00:00:00:40",
		Addresses: []string{"10.40.0.10"}, DHCP4Enabled: true, DHCP6Enabled: true,
	})
	if err != nil {
		t.Fatalf("EnsurePort IPv4-only on dual-stack err = %v", err)
	}
	if !runner.hasCallContaining("lsp-set-dhcpv4-options "+portID+" dhcp-uuid-1") ||
		!runner.hasCallContaining("clear Logical_Switch_Port "+portID+" dhcpv6_options") {
		t.Fatalf("expected v4 bound and v6 cleared, calls=%v", runner.calls)
	}
}
