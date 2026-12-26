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
}

func (f *fakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if f.errOn != "" && len(args) > 0 && strings.Contains(strings.Join(args, " "), f.errOn) {
		return []byte("ovn-nbctl error"), errors.New("exit 1")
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
}

type fakeOVNStore struct {
	networks      []NetworkDesiredState
	ports         []PortDesiredState
	sgs           []SecurityGroupDesiredState
	reconciledNet []string
	erroredNet    []string
	reconciledPrt []string
	reconciledSG  []string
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
func (f *fakeOVNStore) MarkSecurityGroupReconciled(_ context.Context, id string, _ int64) error {
	f.reconciledSG = append(f.reconciledSG, id)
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

	p22 := 22
	store := &fakeOVNStore{
		networks: []NetworkDesiredState{{
			ID: netID, ZoneID: zoneID, Topology: "routed",
			IPv4CIDR: "10.20.0.0/16", IPv4Gateway: "10.20.0.1",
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
	}
	rec, err := NewReconciler(store, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.reconciledNet) != 1 || len(store.reconciledPrt) != 1 || len(store.reconciledSG) != 1 {
		t.Fatalf("unexpected reconciled counts: net=%v port=%v sg=%v", store.reconciledNet, store.reconciledPrt, store.reconciledSG)
	}
}
