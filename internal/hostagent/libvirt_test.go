package hostagent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeLibvirtRunner struct {
	calls [][]string
	state string
	err   error
}

func (f *fakeLibvirtRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if f.err != nil {
		return []byte(f.err.Error()), f.err
	}
	if len(args) > 0 && args[0] == "domstate" {
		if f.state == "missing" {
			return []byte("error: failed to get domain 'x'\nerror: Domain not found"), errors.New("exit 1")
		}
		return []byte(f.state + "\n"), nil
	}
	return nil, nil
}

func TestRenderDomainXML(t *testing.T) {
	xmlDoc, err := RenderDomainXML(DomainSpec{
		VMID:         "00000000-0000-4000-8000-000000000001",
		Name:         "web<1>&test",
		Architecture: "amd64",
		CPUs:         2,
		MemoryBytes:  2 << 30,
		DiskPath:     "/var/lib/latticeve/pools/p1/d1/root.qcow2",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(xmlDoc)
	if !strings.Contains(s, `<arch>`) && !strings.Contains(s, `arch="x86_64"`) {
		t.Fatalf("missing x86_64 arch in XML:\n%s", s)
	}
	if !strings.Contains(s, `<cpu mode="host-passthrough"></cpu>`) {
		t.Fatalf("missing host-passthrough CPU in XML:\n%s", s)
	}
	if !strings.Contains(s, `file="/var/lib/latticeve/pools/p1/d1/root.qcow2"`) || !strings.Contains(s, `cache="none"`) {
		t.Fatalf("missing disk path or cache=none in XML:\n%s", s)
	}
	if !strings.Contains(s, `<graphics type="vnc" port="-1" autoport="yes" listen="127.0.0.1"></graphics>`) {
		t.Fatalf("missing loopback VNC graphics in XML:\n%s", s)
	}
	if !strings.Contains(s, `<model type="vga"></model>`) {
		t.Fatalf("missing VGA video device in XML:\n%s", s)
	}

	armXML, err := RenderDomainXML(DomainSpec{
		VMID:         "00000000-0000-4000-8000-000000000002",
		Name:         "arm-vm",
		Architecture: "arm64",
		CPUs:         4,
		MemoryBytes:  1 << 30,
		DiskPath:     "/var/lib/latticeve/pools/p1/d2/root.qcow2",
		CloudInitISO: "/var/lib/latticeve/pools/p1/d2/cidata.iso",
		Interfaces: []DomainInterface{{
			Bridge:     "br-int",
			MACAddress: "02:aa:bb:cc:dd:ee",
			OVNPort:    "00000000-0000-4000-8000-000000000099",
		}},
	})
	if err != nil || !strings.Contains(string(armXML), `arch="aarch64" machine="virt"`) {
		t.Fatalf("arm64 XML = %s err=%v", armXML, err)
	}
	if !strings.Contains(string(armXML), `<virtualport type="openvswitch">`) ||
		!strings.Contains(string(armXML), `interfaceid="00000000-0000-4000-8000-000000000099"`) ||
		!strings.Contains(string(armXML), `device="cdrom"`) ||
		!strings.Contains(string(armXML), `file="/var/lib/latticeve/pools/p1/d2/cidata.iso"`) {
		t.Fatalf("missing OVS virtualport or cloud-init cdrom in XML:\n%s", armXML)
	}
	if !strings.Contains(string(armXML), `<model type="virtio"></model>`) {
		t.Fatalf("missing virtio video device in arm64 XML:\n%s", armXML)
	}

	if _, err := RenderDomainXML(DomainSpec{
		VMID:         "00000000-0000-4000-8000-000000000003",
		Name:         "bad-iface",
		Architecture: "amd64",
		CPUs:         1,
		MemoryBytes:  1 << 30,
		DiskPath:     "/var/lib/latticeve/pools/p1/d3/root.qcow2",
		Interfaces:   []DomainInterface{{Bridge: "br-int", MACAddress: "not-a-mac", OVNPort: "00000000-0000-4000-8000-000000000099"}},
	}); err == nil {
		t.Fatal("expected invalid MAC address to fail")
	}

	dataXML, err := RenderDomainXML(DomainSpec{
		VMID:         "00000000-0000-4000-8000-000000000004",
		Name:         "data-vm",
		Architecture: "amd64",
		CPUs:         2,
		MemoryBytes:  1 << 30,
		DiskPath:     "/var/lib/latticeve/pools/p1/d4/root.qcow2",
		DataDisks: []DomainDataDisk{
			{Path: "/var/lib/latticeve/pools/p1/volumes/v1/data.qcow2", DeviceName: "vdb", Format: "qcow2"},
			{Path: "/var/lib/latticeve/pools/p1/volumes/v2/data.raw", DeviceName: "vdc", Format: "raw"},
		},
	})
	if err != nil {
		t.Fatalf("dataXML failed: %v", err)
	}
	if !strings.Contains(string(dataXML), `dev="vdb" bus="virtio"`) || !strings.Contains(string(dataXML), `type="qcow2"`) ||
		!strings.Contains(string(dataXML), `dev="vdc" bus="virtio"`) || !strings.Contains(string(dataXML), `type="raw"`) {
		t.Fatalf("missing data disks in XML:\n%s", dataXML)
	}
	if _, err := RenderDomainXML(DomainSpec{
		VMID:         "00000000-0000-4000-8000-000000000004",
		Name:         "bad-dev",
		Architecture: "amd64",
		CPUs:         1,
		MemoryBytes:  1 << 30,
		DiskPath:     "/var/lib/latticeve/pools/p1/d4/root.qcow2",
		DataDisks:    []DomainDataDisk{{Path: "/var/lib/latticeve/pools/p1/v1/data.raw", DeviceName: "vda", Format: "raw"}},
	}); err == nil {
		t.Fatal("expected vda data disk to be rejected")
	}
}

func TestLibvirtStartDomainResumesPausedDomain(t *testing.T) {
	runner := &fakeLibvirtRunner{state: "paused"}
	mgr := NewLibvirtManager(runner)
	if err := mgr.StartDomain(context.Background(), "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatalf("StartDomain paused: %v", err)
	}
	if len(runner.calls) != 3 || runner.calls[0][0] != "domstate" || runner.calls[1][0] != "domstate" || runner.calls[2][0] != "resume" {
		t.Fatalf("paused domain start calls = %v, want domstate, domstate, resume", runner.calls)
	}
}

func TestLibvirtManagerLifecycle(t *testing.T) {
	runner := &fakeLibvirtRunner{state: "running"}
	mgr := NewLibvirtManager(runner)

	// StartDomain is a no-op if already running.
	if err := mgr.StartDomain(context.Background(), "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) != 1 || runner.calls[0][0] != "domstate" {
		t.Fatalf("expected only domstate when already running, got %v", runner.calls)
	}

	// StopDomain falls back to destroy when graceful wait expires.
	runner.calls = nil
	if err := mgr.StopDomain(context.Background(), "00000000-0000-4000-8000-000000000001", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	last := runner.calls[len(runner.calls)-1]
	if last[0] != "destroy" {
		t.Fatalf("expected destroy fallback, got calls=%v", runner.calls)
	}

	// UndefineDomain is a no-op if domain is already missing.
	runner.calls = nil
	runner.state = "missing"
	if err := mgr.UndefineDomain(context.Background(), "00000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) != 1 || runner.calls[0][0] != "domstate" {
		t.Fatalf("expected only domstate for missing domain, got %v", runner.calls)
	}

	runner.calls = nil
	if err := mgr.MigrateDomain(context.Background(), "00000000-0000-4000-8000-000000000001", "10.88.0.12", true); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) != 1 || strings.Join(runner.calls[0], " ") != "migrate --live --persistent --undefinesource --unsafe --migrateuri tcp://10.88.0.12 00000000-0000-4000-8000-000000000001 qemu+tcp://10.88.0.12/system" {
		t.Fatalf("unexpected migrate calls: %v", runner.calls)
	}
}
