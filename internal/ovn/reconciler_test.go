package ovn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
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

type customErrRunner struct {
	calls  [][]string
	errOn  string
	errOut string
}

func (r *customErrRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string(nil), args...))
	joined := strings.Join(args, " ")
	if r.errOn != "" && strings.Contains(joined, r.errOn) {
		return []byte(r.errOut), errors.New("exit 1")
	}
	return nil, nil
}

func TestEnsureSecurityGroupExistingPortGroupAndConstraintViolation(t *testing.T) {
	sgID := "00000000-0000-4000-8000-000000000004"
	portID := "00000000-0000-4000-8000-000000000003"
	pg := PortGroupName(sgID)
	sg := SecurityGroupDesiredState{ID: sgID, PortIDs: []string{portID}, Generation: 3}

	// Case 1: Port_Group already exists -> get returns UUID, pg-add is skipped, pg-set-ports runs.
	runner := &fakeRunner{outOn: map[string]string{"get Port_Group " + pg: "96e35f8d-cb88-465f-a74e-bde1aabfd3af\n"}}
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.EnsureSecurityGroup(context.Background(), sg); err != nil {
		t.Fatalf("EnsureSecurityGroup existing PG failed: %v", err)
	}
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "pg-add" {
			t.Fatalf("pg-add should be skipped when Port_Group already exists, calls=%v", runner.calls)
		}
	}
	tx := aclTransactionCalls(runner.calls)
	if len(tx) != 1 || !strings.Contains(strings.Join(tx[0], " "), "pg-set-ports "+pg+" "+portID) {
		t.Fatalf("expected pg-set-ports transaction, got calls=%v", runner.calls)
	}

	// Case 2: Race where get returns empty and pg-add hits OVN's constraint violation -> tolerated and pg-set-ports runs.
	raceRunner := &customErrRunner{
		errOn:  "pg-add",
		errOut: `ovn-nbctl: transaction error: {"details":"Transaction causes multiple rows in \"Port_Group\" table to have identical values (` + pg + `)","error":"constraint violation"}`,
	}
	raceClient, err := NewClient(raceRunner)
	if err != nil {
		t.Fatal(err)
	}
	if err := raceClient.EnsureSecurityGroup(context.Background(), sg); err != nil {
		t.Fatalf("EnsureSecurityGroup should ignore OVN constraint violation on pg-add: %v", err)
	}
	if len(aclTransactionCalls(raceRunner.calls)) != 1 {
		t.Fatalf("expected pg-set-ports transaction after constraint violation, got calls=%v", raceRunner.calls)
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

func TestDHCPv4ReservedServerIP(t *testing.T) {
	cases := []struct {
		name         string
		cidr         string
		gateway      string
		dhcp4Enabled bool
		wantAddr     string
		wantOK       bool
	}{
		{"gatewayless /24 dhcp4 on", "10.20.0.0/24", "", true, "10.20.0.254", true},
		{"gatewayless /30 dhcp4 on", "10.20.0.0/30", "", true, "10.20.0.2", true},
		{"gatewayless /31 dhcp4 on", "10.20.0.0/31", "", true, "10.20.0.1", true},
		{"gateway set dhcp4 on", "10.20.0.0/24", "10.20.0.1", true, "", false},
		{"gatewayless dhcp4 off", "10.20.0.0/24", "", false, "", false},
		{"ipv6 prefix", "2001:db8::/64", "", true, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DHCPv4ReservedServerIP(netip.MustParsePrefix(tc.cidr), tc.gateway, tc.dhcp4Enabled)
			if ok != tc.wantOK {
				t.Fatalf("DHCPv4ReservedServerIP ok = %t, want %t (addr=%v)", ok, tc.wantOK, got)
			}
			if tc.wantOK && got.String() != tc.wantAddr {
				t.Fatalf("DHCPv4ReservedServerIP addr = %s, want %s", got, tc.wantAddr)
			}
		})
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

func TestEnsurePortDefaultDenyFallbackACLs(t *testing.T) {
	runner := newDHCPFakeRunner()
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	netID := "00000000-0000-4000-8000-000000000451"
	portID := "00000000-0000-4000-8000-000000000452"
	ls := SwitchName(netID)
	lsp := PortName(portID)

	if err := client.EnsurePort(context.Background(), PortDesiredState{
		ID: portID, NetworkID: netID, MAC: "02:00:00:00:00:45", Addresses: []string{"10.45.0.10"},
	}); err != nil {
		t.Fatalf("EnsurePort ungrouped: %v", err)
	}
	if !runner.hasCallContaining(`--may-exist acl-add `+ls+` from-lport 0 inport == "`+lsp+`" && ip4 drop`) ||
		!runner.hasCallContaining(`--may-exist acl-add `+ls+` to-lport 0 outport == "`+lsp+`" && ip4 drop`) ||
		!runner.hasCallContaining(`--may-exist acl-add `+ls+` from-lport 1 inport == "`+lsp+`" && ip4 && udp.src == 68 && udp.dst == 67 allow`) {
		t.Fatalf("expected fallback default-deny + DHCP allow ACLs for ungrouped port, calls=%v", runner.calls)
	}

	runner.calls = nil
	if err := client.EnsurePort(context.Background(), PortDesiredState{
		ID: portID, NetworkID: netID, MAC: "02:00:00:00:00:45", Addresses: []string{"10.45.0.10"},
		SecurityGroupIDs: []string{"00000000-0000-4000-8000-000000000453"},
	}); err != nil {
		t.Fatalf("EnsurePort with SG: %v", err)
	}
	if !runner.hasCallContaining(`--may-exist acl-add `+ls+` from-lport 0 inport == "`+lsp+`" && ip4 drop`) ||
		!runner.hasCallContaining(`--may-exist acl-add `+ls+` to-lport 0 outport == "`+lsp+`" && ip4 drop`) ||
		!runner.hasCallContaining(`--may-exist acl-add `+ls+` from-lport 1 inport == "`+lsp+`" && ip4 && udp.src == 68 && udp.dst == 67 allow`) {
		t.Fatalf("expected fallback ACLs kept installed when SG attached, calls=%v", runner.calls)
	}

	runner.calls = nil
	if err := client.DeletePort(context.Background(), PortDesiredState{ID: portID, NetworkID: netID}); err != nil {
		t.Fatalf("DeletePort: %v", err)
	}
	if !runner.hasCallContaining(`--if-exists acl-del `+ls+` from-lport 0 inport == "`+lsp+`" && ip4`) ||
		!runner.hasCallContaining(`--if-exists lsp-del `+lsp) {
		t.Fatalf("expected DeletePort to clean fallback ACLs and delete LSP, calls=%v", runner.calls)
	}
}

type failingMarkPortStore struct {
	fakeOVNStore
	markPortErr error
	pfRules     []PortForwardingRuleDesiredState
	reconciledPF []string
}

func (f *failingMarkPortStore) MarkPortReconciled(_ context.Context, _ string, _ int64, _ bool) error {
	return f.markPortErr
}

func (f *failingMarkPortStore) ListPortForwardingRulesToReconcile(context.Context) ([]PortForwardingRuleDesiredState, error) {
	return f.pfRules, nil
}

func (f *failingMarkPortStore) MarkPortForwardingRuleReconciled(_ context.Context, id string, _ int64, _ bool) error {
	f.reconciledPF = append(f.reconciledPF, id)
	return nil
}

func (f *failingMarkPortStore) MarkPortForwardingRuleError(context.Context, string, int64, string) error {
	return nil
}

func TestWave1HardeningOVNBehaviors(t *testing.T) {
	zoneID := "00000000-0000-4000-8000-000000000501"
	netID := "00000000-0000-4000-8000-000000000502"
	vpcID := "00000000-0000-4000-8000-000000000503"
	peerID := "00000000-0000-4000-8000-000000000504"
	fipID := "00000000-0000-4000-8000-000000000505"
	lbID := "00000000-0000-4000-8000-000000000506"
	pfID := "00000000-0000-4000-8000-000000000507"
	portID := "00000000-0000-4000-8000-000000000508"

	// #1: Non-VPC routed network without external provider uses per-network router.
	r1 := &fakeRunner{}
	c1, _ := NewClient(r1)
	if err := c1.EnsureNetwork(context.Background(), NetworkDesiredState{
		ID: netID, ZoneID: zoneID, Topology: "routed", IPv4CIDR: "10.50.0.0/24", IPv4Gateway: "10.50.0.1",
	}); err != nil {
		t.Fatalf("EnsureNetwork err = %v", err)
	}
	var sawTenantRouter, sawZoneRouter bool
	for _, call := range r1.calls {
		j := strings.Join(call, " ")
		if strings.Contains(j, TenantRouterName(netID)) {
			sawTenantRouter = true
		}
		if strings.Contains(j, RouterName(zoneID)) {
			sawZoneRouter = true
		}
	}
	if !sawTenantRouter || sawZoneRouter {
		t.Fatalf("expected isolated tenant router, sawTenant=%v sawZone=%v calls=%v", sawTenantRouter, sawZoneRouter, r1.calls)
	}

	// #5: EnsureFloatingIP propagates lr-nat-del error.
	c5, _ := NewClient(&fakeRunner{errOn: "lr-nat-del"})
	if err := c5.EnsureFloatingIP(context.Background(), FloatingIPDesiredState{
		ID: fipID, NetworkID: netID, Address: "203.0.113.10",
	}); err == nil {
		t.Fatal("expected EnsureFloatingIP to propagate lr-nat-del error")
	}

	// #6: DeleteVPCPeering propagates lr-route-del, lrp-del, and invalid transit CIDR errors.
	c6a, _ := NewClient(&fakeRunner{errOn: "lr-route-del"})
	if err := c6a.DeleteVPCPeering(context.Background(), VPCPeeringDesiredState{
		ID: peerID, VPCAID: vpcID, VPCBID: netID, VPCACIDR: "10.1.0.0/16", VPCBCIDR: "10.2.0.0/16", TransitCIDR: "169.254.1.0/30",
	}); err == nil {
		t.Fatal("expected DeleteVPCPeering to propagate lr-route-del error")
	}
	c6b, _ := NewClient(&fakeRunner{errOn: "lrp-del"})
	if err := c6b.DeleteVPCPeering(context.Background(), VPCPeeringDesiredState{
		ID: peerID, VPCAID: vpcID, VPCBID: netID, TransitCIDR: "169.254.1.0/30",
	}); err == nil {
		t.Fatal("expected DeleteVPCPeering to propagate lrp-del error")
	}
	c6c, _ := NewClient(&fakeRunner{})
	if err := c6c.DeleteVPCPeering(context.Background(), VPCPeeringDesiredState{
		ID: peerID, VPCAID: vpcID, VPCBID: netID, TransitCIDR: "invalid",
	}); err == nil {
		t.Fatal("expected DeleteVPCPeering to reject invalid transit CIDR")
	}

	// #7: DeleteVPC and DeleteNetwork propagate teardown errors.
	c7a, _ := NewClient(&fakeRunner{errOn: "lsp-del"})
	if err := c7a.DeleteVPC(context.Background(), VPCDesiredState{
		ID: vpcID, ExternalProviderNetworkID: fipID,
	}); err == nil {
		t.Fatal("expected DeleteVPC to propagate lsp-del error")
	}
	c7b, _ := NewClient(&fakeRunner{errOn: "lr-del"})
	if err := c7b.DeleteNetwork(context.Background(), NetworkDesiredState{
		ID: netID, Topology: "routed",
	}); err == nil {
		t.Fatal("expected DeleteNetwork to propagate lr-del error")
	}

	// #26: EnsureLoadBalancer runs delete, add, and attachments in one transaction.
	r26 := &fakeRunner{}
	c26, _ := NewClient(r26)
	if err := c26.EnsureLoadBalancer(context.Background(), LoadBalancerDesiredState{
		ID: lbID, VPCID: vpcID, VIP: "10.60.0.10", Protocol: "tcp", VIPPort: 443,
		Backends: []LoadBalancerBackend{{IP: "10.60.0.20", Port: 8443}}, SubnetIDs: []string{netID},
	}); err != nil {
		t.Fatalf("EnsureLoadBalancer err = %v", err)
	}
	if len(r26.calls) != 1 {
		t.Fatalf("expected 1 atomic ovn-nbctl call for EnsureLoadBalancer, got %d: %v", len(r26.calls), r26.calls)
	}

	// #8 + #24: ReconcileOnce continues past MarkPortReconciled error and reconciles port forwarding.
	wantErr := errors.New("port fk violation")
	st := &failingMarkPortStore{
		fakeOVNStore: fakeOVNStore{
			ports: []PortDesiredState{{ID: portID, NetworkID: netID, MAC: "02:00:00:00:00:55", State: "deleting", Generation: 1}},
			fips:  []FloatingIPDesiredState{{ID: fipID, NetworkID: netID, Address: "203.0.113.20", FixedIP: "10.50.0.10", State: "pending", Generation: 1}},
		},
		markPortErr: wantErr,
		pfRules: []PortForwardingRuleDesiredState{{
			ID: pfID, NetworkID: netID, PublicIP: "203.0.113.20", Protocol: "tcp", PublicPort: 443, TargetIP: "10.50.0.10", PrivatePort: 8443, State: "pending", Generation: 1,
		}},
	}
	r24 := &fakeRunner{}
	c24, _ := NewClient(r24)
	rec, _ := NewReconciler(st, c24)
	if err := rec.ReconcileOnce(context.Background()); !errors.Is(err, wantErr) {
		t.Fatalf("expected joined error containing %v, got %v", wantErr, err)
	}
	if len(st.reconciledFIP) != 1 || len(st.reconciledPF) != 1 {
		t.Fatalf("expected FIP and PF reconciliation to proceed despite port error: fips=%v pfs=%v", st.reconciledFIP, st.reconciledPF)
	}

	// Deleting a floating IP with a deleting port-forwarding rule must delete
	// pf-<id> from OVN before deleting the floating IP row.
	rDel := &fakeRunner{}
	cDel, _ := NewClient(rDel)
	stDel := &failingMarkPortStore{
		fakeOVNStore: fakeOVNStore{
			fips: []FloatingIPDesiredState{{ID: fipID, NetworkID: netID, Address: "203.0.113.20", State: "deleting", Generation: 2}},
		},
		pfRules: []PortForwardingRuleDesiredState{{
			ID: pfID, NetworkID: netID, PublicIP: "203.0.113.20", Protocol: "tcp", PublicPort: 443, TargetIP: "10.50.0.10", PrivatePort: 8443, State: "deleting", Generation: 2,
		}},
	}
	recDel, _ := NewReconciler(stDel, cDel)
	if err := recDel.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("ReconcileOnce delete FIP+PF err = %v", err)
	}
	pfDelIdx, fipDelIdx := -1, -1
	for i, call := range rDel.calls {
		j := strings.Join(call, " ")
		if pfDelIdx < 0 && strings.Contains(j, "lb-del "+PortForwardingRuleName(pfID)) {
			pfDelIdx = i
		}
		if fipDelIdx < 0 && strings.Contains(j, "lr-nat-del "+TenantRouterName(netID)+" dnat_and_snat 203.0.113.20") {
			fipDelIdx = i
		}
	}
	if pfDelIdx < 0 || fipDelIdx < 0 || pfDelIdx >= fipDelIdx {
		t.Fatalf("expected PF delete before FIP delete: pfDelIdx=%d fipDelIdx=%d calls=%v", pfDelIdx, fipDelIdx, rDel.calls)
	}
}

type gatewayChassisRunner struct {
	calls  [][]string
	output string
}

func (r *gatewayChassisRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string(nil), args...))
	if len(args) >= 2 && args[0] == "--if-exists" && args[1] == "lrp-get-gateway-chassis" {
		return []byte(r.output), nil
	}
	return nil, nil
}

func TestPruneStaleGatewayChassis(t *testing.T) {
	const (
		netID = "00000000-0000-4000-8000-000000000021"
		vpcID = "00000000-0000-4000-8000-000000000022"
	)
	netLRP := RouterExtPortName(netID)
	netRunner := &gatewayChassisRunner{
		output: netLRP + "_lve-host-1 2\n" + netLRP + "_lve-host-stale 1\n",
	}
	netClient, err := NewClient(netRunner)
	if err != nil {
		t.Fatal(err)
	}
	if err := netClient.pruneStaleGatewayChassis(context.Background(), netLRP, map[string]struct{}{"lve-host-1": {}}); err != nil {
		t.Fatal(err)
	}
	var delCalls []string
	for _, call := range netRunner.calls {
		j := strings.Join(call, " ")
		if strings.Contains(j, "lrp-del-gateway-chassis") {
			delCalls = append(delCalls, j)
		}
	}
	if len(delCalls) != 1 || delCalls[0] != "--if-exists lrp-del-gateway-chassis "+netLRP+" lve-host-stale" {
		t.Fatalf("unexpected stale chassis delete calls: %v", delCalls)
	}

	vpcLRP := VPCRouterExtPortName(vpcID)
	vpcRunner := &gatewayChassisRunner{output: vpcLRP + "_lve-host-2 1\n"}
	vpcClient, err := NewClient(vpcRunner)
	if err != nil {
		t.Fatal(err)
	}
	if err := vpcClient.pruneStaleGatewayChassis(context.Background(), vpcLRP, map[string]struct{}{"lve-host-2": {}}); err != nil {
		t.Fatal(err)
	}
	for _, call := range vpcRunner.calls {
		if strings.Contains(strings.Join(call, " "), "lrp-del-gateway-chassis") {
			t.Fatalf("unexpected delete for active VPC chassis: %v", call)
		}
	}
}

func TestParseFullReconcileInterval(t *testing.T) {
	if got, err := ParseFullReconcileInterval(""); err != nil || got != 5*time.Minute {
		t.Fatalf("empty = (%v, %v), want (5m, nil)", got, err)
	}
	for _, off := range []string{"0", "off", "OFF", "false"} {
		if got, err := ParseFullReconcileInterval(off); err != nil || got != 0 {
			t.Fatalf("%q = (%v, %v), want (0, nil)", off, got, err)
		}
	}
	if got, err := ParseFullReconcileInterval("2m"); err != nil || got != 2*time.Minute {
		t.Fatalf("2m = (%v, %v), want (2m, nil)", got, err)
	}
	for _, bad := range []string{"5s", "48h", "not-a-duration"} {
		if _, err := ParseFullReconcileInterval(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

type fullFlagStore struct {
	fakeOVNStore
	flags []bool
}

func (f *fullFlagStore) ListVPCsToReconcile(ctx context.Context) ([]VPCDesiredState, error) {
	f.flags = append(f.flags, IsFullReconcile(ctx))
	return nil, nil
}

func TestReconcilerRunTriggersFullSweep(t *testing.T) {
	st := &fullFlagStore{}
	client, err := NewClient(&fakeRunner{})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := NewReconciler(st, client)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetFullReconcileInterval(25 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
	defer cancel()
	if err := rec.Run(ctx, 10*time.Millisecond, nil); err != nil {
		t.Fatalf("Run err = %v", err)
	}
	if len(st.flags) < 2 {
		t.Fatalf("expected multiple ticks, got %v", st.flags)
	}
	if st.flags[0] {
		t.Fatalf("expected first immediate tick to be incremental, got %v", st.flags)
	}
	sawFull := false
	for _, flag := range st.flags {
		if flag {
			sawFull = true
			break
		}
	}
	if !sawFull {
		t.Fatalf("expected at least one full reconcile tick, got %v", st.flags)
	}
}

type dnsOnlyStore struct {
	fakeOVNStore
	zones []DNSZoneDesiredState
}

func (s *dnsOnlyStore) ListDNSZonesToReconcile(context.Context) ([]DNSZoneDesiredState, error) {
	return s.zones, nil
}

func TestReconcilerSkipsUnchangedDNSZones(t *testing.T) {
	const netID = "00000000-0000-4000-8000-000000000033"
	st := &dnsOnlyStore{
		zones: []DNSZoneDesiredState{{
			Scope:     "network:" + netID,
			SubnetIDs: []string{netID},
			Records:   map[string][]string{"web.app.internal": {"10.20.0.10"}},
		}},
	}
	runner := newDNSFakeRunner()
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := NewReconciler(st, client)
	if err != nil {
		t.Fatal(err)
	}

	// 1st tick reconciles DNS zone.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("first ReconcileOnce: %v", err)
	}
	callsAfterFirst := len(runner.calls)
	if callsAfterFirst == 0 {
		t.Fatal("expected OVN calls on first DNS reconcile")
	}

	// 2nd incremental tick with identical zone skips EnsureDNSZone completely.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("second ReconcileOnce: %v", err)
	}
	if len(runner.calls) != callsAfterFirst {
		t.Fatalf("expected unchanged DNS zone to be skipped: before=%d after=%d", callsAfterFirst, len(runner.calls))
	}

	// Modifying a record triggers EnsureDNSZone again.
	st.zones[0].Records["api.app.internal"] = []string{"10.20.0.20"}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("third ReconcileOnce: %v", err)
	}
	if len(runner.calls) <= callsAfterFirst {
		t.Fatal("expected changed DNS zone to trigger reconcile")
	}
	callsAfterChange := len(runner.calls)

	// Full reconcile sweep always re-applies DNS zone to repair drift.
	if err := rec.ReconcileOnce(WithFullReconcile(context.Background())); err != nil {
		t.Fatalf("full ReconcileOnce: %v", err)
	}
	if len(runner.calls) <= callsAfterChange {
		t.Fatal("expected full reconcile to re-apply DNS zone")
	}
}
