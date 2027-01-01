package ovn

import (
	"context"
	"strings"
	"testing"
)

type dnsFakeRunner struct {
	calls     [][]string
	rows      map[string][]string
	nextIndex int
}

func newDNSFakeRunner() *dnsFakeRunner {
	return &dnsFakeRunner{rows: make(map[string][]string)}
}

func (f *dnsFakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	cp := append([]string(nil), args...)
	f.calls = append(f.calls, cp)
	if len(args) >= 4 && args[0] == "--bare" && args[1] == "--columns=_uuid" && args[2] == "find" && args[3] == "DNS" {
		scope := ""
		for _, a := range args[4:] {
			if strings.HasPrefix(a, "external_ids:latticeve_dns_scope=") {
				scope = strings.Trim(strings.TrimPrefix(a, "external_ids:latticeve_dns_scope="), "\"")
			}
		}
		return []byte(strings.Join(f.rows[scope], "\n")), nil
	}
	if len(args) >= 3 && args[0] == "create" && args[1] == "DNS" {
		scope := strings.Trim(strings.TrimPrefix(args[2], "external_ids:latticeve_dns_scope="), "\"")
		f.nextIndex++
		id := "dns-uuid-" + string(rune('0'+f.nextIndex))
		f.rows[scope] = append(f.rows[scope], id)
		return []byte(id + "\n"), nil
	}
	if len(args) >= 4 && args[0] == "--if-exists" && args[1] == "destroy" && args[2] == "DNS" {
		target := args[3]
		for scope, list := range f.rows {
			var keep []string
			for _, id := range list {
				if id != target {
					keep = append(keep, id)
				}
			}
			f.rows[scope] = keep
		}
	}
	return nil, nil
}

func (f *dnsFakeRunner) hasCall(needle string) bool {
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), needle) {
			return true
		}
	}
	return false
}

func TestEnsureAndDeleteDNSZone(t *testing.T) {
	vpcID := "10000000-0000-4000-8000-000000000001"
	subA := "20000000-0000-4000-8000-000000000001"
	subB := "20000000-0000-4000-8000-000000000002"
	runner := newDNSFakeRunner()
	client, err := NewClient(runner)
	if err != nil {
		t.Fatal(err)
	}

	// Create DNS row and attach to both switches.
	err = client.EnsureDNSZone(context.Background(), DNSZoneDesiredState{
		Scope:     "vpc:" + vpcID,
		SubnetIDs: []string{subA, subB},
		Records: map[string][]string{
			"web.app.internal": {"10.20.1.5", "10.20.1.6"},
			"api.app.internal": {"10.20.1.10"},
		},
	})
	if err != nil {
		t.Fatalf("EnsureDNSZone create: %v", err)
	}
	if !runner.hasCall(`create DNS external_ids:latticeve_dns_scope="vpc:` + vpcID + `"`) {
		t.Fatalf("expected quoted DNS row creation, calls=%v", runner.calls)
	}
	if !runner.hasCall(`find DNS external_ids:latticeve_dns_scope="vpc:` + vpcID + `"`) {
		t.Fatalf("expected quoted find DNS scope, calls=%v", runner.calls)
	}
	if !runner.hasCall(`clear DNS dns-uuid-1 records -- set DNS dns-uuid-1 records:"api.app.internal"="10.20.1.10" records:"web.app.internal"="10.20.1.5 10.20.1.6"`) {
		t.Fatalf("expected atomic clear+set DNS records transaction, calls=%v", runner.calls)
	}
	if !runner.hasCall("--if-exists set Logical_Switch "+SwitchName(subA)+" dns_records=dns-uuid-1") ||
		!runner.hasCall("--if-exists set Logical_Switch "+SwitchName(subB)+" dns_records=dns-uuid-1") {
		t.Fatalf("expected Logical_Switch dns_records attachment with --if-exists, calls=%v", runner.calls)
	}

	// Deduplicate stale duplicate rows on update.
	runner.rows["vpc:"+vpcID] = append(runner.rows["vpc:"+vpcID], "dns-dup-99")
	runner.calls = nil
	err = client.EnsureDNSZone(context.Background(), DNSZoneDesiredState{
		Scope:     "vpc:" + vpcID,
		SubnetIDs: []string{subA},
		Records:   map[string][]string{"db.app.internal": {"10.20.2.20"}},
	})
	if err != nil {
		t.Fatalf("EnsureDNSZone dedupe: %v", err)
	}
	if !runner.hasCall("--if-exists remove Logical_Switch " + SwitchName(subA) + " dns_records dns-dup-99") {
		t.Fatalf("expected duplicate DNS ref removed from switch with --if-exists, calls=%v", runner.calls)
	}
	if !runner.hasCall("--if-exists destroy DNS dns-dup-99") {
		t.Fatalf("expected duplicate DNS row destroyed, calls=%v", runner.calls)
	}

	// Empty records detaches and deletes the DNS row.
	runner.calls = nil
	if err := client.EnsureDNSZone(context.Background(), DNSZoneDesiredState{
		Scope:     "vpc:" + vpcID,
		SubnetIDs: []string{subA},
		Records:   map[string][]string{},
	}); err != nil {
		t.Fatalf("EnsureDNSZone empty cleanup: %v", err)
	}
	if !runner.hasCall("--if-exists destroy DNS dns-uuid-1") {
		t.Fatalf("expected DNS row destroyed when empty, calls=%v", runner.calls)
	}

	// Reject invalid scope.
	if err := client.EnsureDNSZone(context.Background(), DNSZoneDesiredState{Scope: "bad:scope"}); err == nil {
		t.Fatal("expected error for invalid DNS scope")
	}

	// DeleteVPC and DeleteNetwork clean up DNS rows.
	runner.rows["vpc:"+vpcID] = []string{"dns-vpc-1"}
	runner.rows["network:"+subA] = []string{"dns-net-1"}
	runner.calls = nil
	if err := client.DeleteVPC(context.Background(), VPCDesiredState{ID: vpcID}); err != nil {
		t.Fatalf("DeleteVPC: %v", err)
	}
	if !runner.hasCall("--if-exists destroy DNS dns-vpc-1") {
		t.Fatalf("expected DeleteVPC to destroy vpc DNS row, calls=%v", runner.calls)
	}
	if err := client.DeleteNetwork(context.Background(), NetworkDesiredState{ID: subA}); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	if !runner.hasCall("--if-exists destroy DNS dns-net-1") {
		t.Fatalf("expected DeleteNetwork to destroy standalone network DNS row, calls=%v", runner.calls)
	}
}
