package hostagent

import (
	"context"
	"strings"
	"testing"
)

type fakeReconcileRunner struct {
	libvirtListAll     string
	libvirtListRunning string
	fcUnits            string
	calls              [][]string
}

func (f *fakeReconcileRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	joined := strings.Join(call, " ")
	switch {
	case joined == "virsh list --all --name":
		return []byte(f.libvirtListAll), nil
	case joined == "virsh list --name --state-running":
		return []byte(f.libvirtListRunning), nil
	case strings.HasPrefix(joined, "systemctl list-units"):
		return []byte(f.fcUnits), nil
	case name == "systemctl" && len(args) > 0 && args[0] == "is-active":
		return nil, context.DeadlineExceeded
	default:
		return nil, nil
	}
}

type fakeVirshRunner struct {
	calls [][]string
}

func (f *fakeVirshRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, args)
	if len(args) >= 2 && args[0] == "domstate" {
		return []byte("shut off\n"), nil
	}
	return nil, nil
}

func TestHostVMReconcilerStopsOnlyOrphans(t *testing.T) {
	assignedID := "11111111-1111-4111-8111-111111111111"
	orphanLibvirtID := "22222222-2222-4222-8222-222222222222"
	orphanFCID := "33333333-3333-4333-8333-333333333333"

	runner := &fakeReconcileRunner{
		libvirtListAll: "latticeve-" + assignedID + "\nlatticeve-" + orphanLibvirtID + "\nunrelated-vm\n",
		fcUnits:        "latticeve-fc-" + assignedID + ".service loaded active running\nlatticeve-fc-" + orphanFCID + ".service loaded active running\n",
	}
	virshRunner := &fakeVirshRunner{}
	fcMgr := NewFirecrackerManager("/usr/bin/firecracker", "/var/lib/latticeve/vmlinux", t.TempDir())
	fcMgr.Runner = runner
	orphanPort := "aaaaaaaa-0000-4000-8000-000000000011"
	assignedPort := "bbbbbbbb-0000-4000-8000-000000000012"
	if err := fcMgr.saveInterfaceState(orphanFCID, []DomainInterface{{Bridge: "br-int", MACAddress: "02:11:22:33:44:55", OVNPort: orphanPort}}); err != nil {
		t.Fatal(err)
	}
	if err := fcMgr.saveInterfaceState(assignedID, []DomainInterface{{Bridge: "br-int", MACAddress: "02:11:22:33:44:56", OVNPort: assignedPort}}); err != nil {
		t.Fatal(err)
	}

	reconciler := &HostVMReconciler{
		Libvirt:     NewLibvirtManager(virshRunner),
		Firecracker: fcMgr,
		Runner:      runner,
	}

	stopped := reconciler.ReconcileAssigned(context.Background(), []string{assignedID})
	if len(stopped) != 2 {
		t.Fatalf("stopped = %v, want 2 orphans", stopped)
	}
	var orphanCleaned, assignedCleaned bool
	for _, call := range runner.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "ip link del "+TAPName(orphanPort)) {
			orphanCleaned = true
		}
		if strings.Contains(joined, "ip link del "+TAPName(assignedPort)) {
			assignedCleaned = true
		}
	}
	if !orphanCleaned || assignedCleaned {
		t.Fatalf("orphan TAP cleanup=%v assigned TAP cleanup=%v calls=%v", orphanCleaned, assignedCleaned, runner.calls)
	}
	for _, call := range virshRunner.calls {
		if len(call) >= 2 && call[0] == "undefine" && call[1] == assignedID {
			t.Fatalf("assigned VM %s was undefined", assignedID)
		}
	}
}

func TestHostVMReconcilerFenceAllRunning(t *testing.T) {
	vmLibvirt := "44444444-4444-4444-8444-444444444444"
	vmFC := "55555555-5555-4555-8555-555555555555"

	runner := &fakeReconcileRunner{
		libvirtListRunning: "latticeve-" + vmLibvirt + "\n",
		fcUnits:            "latticeve-fc-" + vmFC + ".service loaded active running\n",
	}
	fcMgr := NewFirecrackerManager("/usr/bin/firecracker", "/var/lib/latticeve/vmlinux", t.TempDir())
	fcMgr.Runner = runner

	reconciler := &HostVMReconciler{
		Libvirt:     NewLibvirtManager(&fakeVirshRunner{}),
		Firecracker: fcMgr,
		Runner:      runner,
	}
	stopped := reconciler.FenceAllRunning(context.Background())
	if len(stopped) != 2 {
		t.Fatalf("FenceAllRunning stopped = %v, want 2", stopped)
	}
}
