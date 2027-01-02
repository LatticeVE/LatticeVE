package hostagent

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeReconcileRunner struct {
	mu                 sync.Mutex
	libvirtListAll     string
	libvirtListRunning string
	libvirtErr         error
	fcUnits            string
	fcErr              error
	calls              [][]string
	onRun              func(joined string)
}

func (f *fakeReconcileRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	joined := strings.Join(call, " ")
	f.mu.Lock()
	f.calls = append(f.calls, call)
	libvirtListAll := f.libvirtListAll
	libvirtListRunning := f.libvirtListRunning
	libvirtErr := f.libvirtErr
	fcUnits := f.fcUnits
	fcErr := f.fcErr
	onRun := f.onRun
	f.mu.Unlock()
	if onRun != nil {
		onRun(joined)
	}
	switch {
	case joined == "virsh list --all --name":
		return []byte(libvirtListAll), libvirtErr
	case joined == "virsh list --name --state-running --state-paused":
		return []byte(libvirtListRunning), libvirtErr
	case strings.HasPrefix(joined, "systemctl list-units"):
		return []byte(fcUnits), fcErr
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
	stopped, ok := reconciler.FenceAllRunning(context.Background())
	if !ok || len(stopped) != 2 {
		t.Fatalf("FenceAllRunning stopped=%v ok=%v, want 2/true", stopped, ok)
	}
}

func TestHostVMReconcilerDiscoverRunningVMs(t *testing.T) {
	vmLibvirt := "44444444-4444-4444-8444-444444444444"
	vmFC := "55555555-5555-4555-8555-555555555555"

	runner := &fakeReconcileRunner{
		libvirtListRunning: "latticeve-" + vmFC + "\nlatticeve-" + vmLibvirt + "\nunrelated\n",
		fcUnits:            "latticeve-fc-" + vmFC + ".service loaded active running\n",
	}
	fcMgr := NewFirecrackerManager("/usr/bin/firecracker", "/var/lib/latticeve/vmlinux", t.TempDir())
	fcMgr.Runner = runner
	reconciler := &HostVMReconciler{
		Libvirt:     NewLibvirtManager(&fakeVirshRunner{}),
		Firecracker: fcMgr,
		Runner:      runner,
	}

	got, err := reconciler.DiscoverRunningVMs(context.Background())
	if err != nil {
		t.Fatalf("DiscoverRunningVMs error = %v", err)
	}
	if len(got) != 2 || got[0] != vmLibvirt || got[1] != vmFC {
		t.Fatalf("DiscoverRunningVMs = %v, want [%s %s]", got, vmLibvirt, vmFC)
	}

	runner.libvirtListRunning = ""
	runner.fcUnits = ""
	got, err = reconciler.DiscoverRunningVMs(context.Background())
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("DiscoverRunningVMs empty = %#v err=%v, want non-nil empty slice", got, err)
	}

	runner.libvirtErr = context.DeadlineExceeded
	if _, err := reconciler.DiscoverRunningVMs(context.Background()); err == nil {
		t.Fatal("DiscoverRunningVMs swallowed virsh error")
	}
	runner.libvirtErr = nil
	runner.fcErr = context.DeadlineExceeded
	if _, err := reconciler.DiscoverRunningVMs(context.Background()); err == nil {
		t.Fatal("DiscoverRunningVMs swallowed systemctl error")
	}
	if _, err := (&HostVMReconciler{}).DiscoverRunningVMs(context.Background()); err == nil {
		t.Fatal("DiscoverRunningVMs succeeded with no runtime")
	}
}

func TestHostVMReconcilerDiscoverRunningVMsConcurrent(t *testing.T) {
	vmLibvirt := "44444444-4444-4444-8444-444444444444"
	vmFC := "55555555-5555-4555-8555-555555555555"

	bothStarted := make(chan struct{})
	var countMu sync.Mutex
	started := 0
	runner := &fakeReconcileRunner{
		libvirtListRunning: "latticeve-" + vmLibvirt + "\n",
		fcUnits:            "latticeve-fc-" + vmFC + ".service loaded active running\n",
		onRun: func(joined string) {
			if joined == "virsh list --name --state-running --state-paused" || strings.HasPrefix(joined, "systemctl list-units") {
				countMu.Lock()
				started++
				if started == 2 {
					close(bothStarted)
				}
				countMu.Unlock()
				select {
				case <-bothStarted:
				case <-time.After(2 * time.Second):
				}
			}
		},
	}
	fcMgr := NewFirecrackerManager("/usr/bin/firecracker", "/var/lib/latticeve/vmlinux", t.TempDir())
	fcMgr.Runner = runner
	reconciler := &HostVMReconciler{
		Libvirt:     NewLibvirtManager(&fakeVirshRunner{}),
		Firecracker: fcMgr,
		Runner:      runner,
	}

	got, err := reconciler.DiscoverRunningVMs(context.Background())
	if err != nil {
		t.Fatalf("DiscoverRunningVMs concurrent error = %v", err)
	}
	select {
	case <-bothStarted:
	default:
		t.Fatal("virsh and systemctl did not execute concurrently")
	}
	if len(got) != 2 || got[0] != vmLibvirt || got[1] != vmFC {
		t.Fatalf("DiscoverRunningVMs concurrent = %v, want [%s %s]", got, vmLibvirt, vmFC)
	}
}

func TestHostVMReconcilerFenceVMs(t *testing.T) {
	vmShared := "44444444-4444-4444-8444-444444444444"
	vmLocal := "55555555-5555-4555-8555-555555555555"
	vmFCShared := "66666666-6666-4666-8666-666666666666"
	vmFCLocal := "77777777-7777-4777-8777-777777777777"

	runner := &fakeReconcileRunner{
		libvirtListRunning: "latticeve-" + vmShared + "\nlatticeve-" + vmLocal + "\n",
		fcUnits:            "latticeve-fc-" + vmFCShared + ".service loaded active running\nlatticeve-fc-" + vmFCLocal + ".service loaded active running\n",
	}
	fcMgr := NewFirecrackerManager("/usr/bin/firecracker", "/var/lib/latticeve/vmlinux", t.TempDir())
	fcMgr.Runner = runner
	reconciler := &HostVMReconciler{
		Libvirt:     NewLibvirtManager(&fakeVirshRunner{}),
		Firecracker: fcMgr,
		Runner:      runner,
	}

	if stopped, ok := reconciler.FenceVMs(context.Background(), []string{}); !ok || len(stopped) != 0 {
		t.Fatalf("FenceVMs empty stopped=%v ok=%v, want none/true", stopped, ok)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("FenceVMs empty invoked commands: %v", runner.calls)
	}

	stopped, ok := reconciler.FenceVMs(context.Background(), []string{strings.ToUpper(vmShared), vmFCShared})
	if !ok || len(stopped) != 2 || stopped[0] != vmShared || stopped[1] != vmFCShared {
		t.Fatalf("FenceVMs targeted stopped=%v ok=%v, want [%s %s]/true", stopped, ok, vmShared, vmFCShared)
	}

	stopped, ok = reconciler.FenceVMs(context.Background(), nil)
	if !ok || len(stopped) != 4 {
		t.Fatalf("FenceVMs nil fallback stopped=%v ok=%v, want 4/true", stopped, ok)
	}
}
