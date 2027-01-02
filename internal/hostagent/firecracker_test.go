//go:build linux || darwin

package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeCmdRunner struct {
	calls [][]string
}

func (f *fakeCmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		return nil, context.DeadlineExceeded
	}
	return nil, nil
}

func TestTAPName(t *testing.T) {
	if got := TAPName("D5597F42-1270-4af9-bd08-0737c1c3ed54"); got != "tapd5597f421270" {
		t.Fatalf("TAPName = %q, want tapd5597f421270", got)
	}
	if got := TAPName("D5597F42-1270-4af9-bd08-0737c1c3ed54"); len(got) > 15 {
		t.Fatalf("TAPName length = %d, want <= 15", len(got))
	}
	if got := TAPName("not-a-port"); len(got) != 15 || !strings.HasPrefix(got, "tap") {
		t.Fatalf("TAPName fallback = %q", got)
	}
}

func TestStageInspectAndExecuteFirecracker(t *testing.T) {
	poolDir := t.TempDir()
	root, err := os.OpenRoot(poolDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	hostID := "00000000-0000-4000-8000-000000000003"
	poolID := "00000000-0000-4000-8000-000000000004"
	vmID := "00000000-0000-4000-8000-000000000002"
	diskID := "00000000-0000-4000-8000-000000000001"
	portID := "00000000-0000-4000-8000-000000000099"
	ext4Bytes := bytes.Repeat([]byte("E"), 4096)
	digest := sha256.Sum256(ext4Bytes)

	var putPaths []string
	runner := &fakeCmdRunner{}
	fcMgr := &FirecrackerManager{
		BinaryPath:         "/usr/local/bin/firecracker",
		KernelPath:         "/var/lib/latticeve/firecracker/vmlinux",
		ConsoleWrapperPath: "/usr/bin/latticeve-agent",
		RunDir:             t.TempDir(),
		Runner:             runner,
		HTTPClientFactory: func(string) *http.Client {
			return &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					putPaths = append(putPaths, req.Method+" "+req.URL.Path)
					return &http.Response{
						StatusCode: http.StatusNoContent,
						Body:       io.NopCloser(strings.NewReader("")),
						Header:     make(http.Header),
					}, nil
				}),
			}
		},
		WaitForLockReady: func(context.Context, string) error { return nil },
		WaitForSocket:    func(context.Context, string) error { return nil },
	}

	exec := &VMExecutor{
		HostID:      hostID,
		Pools:       map[string]*os.Root{poolID: root},
		PoolPaths:   map[string]string{poolID: poolDir},
		Firecracker: fcMgr,
		Templates:   fakeTemplateDownloader{data: ext4Bytes},
	}

	task := catalog.HostVMTask{
		JobID:          "00000000-0000-4000-8000-000000000010",
		Action:         "create",
		VMID:           vmID,
		VMName:         "k3s-fc-0",
		Runtime:        "firecracker",
		Architecture:   "amd64",
		CPUs:           2,
		MemoryBytes:    1 << 30,
		RootDiskBytes:  64 << 20,
		DiskID:         diskID,
		StoragePoolID:  poolID,
		PoolPath:       poolDir,
		TemplateID:     "00000000-0000-4000-8000-000000000005",
		TemplateFormat: "firecracker_ext4",
		RawSizeBytes:   int64(len(ext4Bytes)),
		RawSHA256:      hex.EncodeToString(digest[:]),
		BootArgs:       "console=ttyS0 root=/dev/vda rw",
		MMDSJSON:       `{"role":"server","token":"tok","init":"1"}`,
		Interfaces:     []catalog.HostVMInterface{{PortID: portID, MACAddress: "02:11:22:33:44:55", Bridge: "br-int", OVNPort: portID}},
		VMGeneration:   1,
	}

	if err := exec.Execute(context.Background(), task); err != nil {
		t.Fatalf("firecracker create failed: %v", err)
	}
	info, err := os.Stat(filepath.Join(poolDir, diskID, "rootfs.ext4"))
	if err != nil || info.Size() != 64<<20 {
		t.Fatalf("rootfs.ext4 stat = %v err=%v", info, err)
	}

	task.Action = "start"
	task.DiskGeneration = 1
	task.VMGeneration = 2
	if err := exec.Execute(context.Background(), task); err != nil {
		t.Fatalf("firecracker start failed: %v", err)
	}
	wantPuts := []string{
		"PUT /machine-config",
		"PUT /boot-source",
		"PUT /drives/rootfs",
		"PUT /network-interfaces/eth0",
		"PUT /mmds/config",
		"PUT /mmds",
		"PUT /actions",
	}
	if strings.Join(putPaths, ",") != strings.Join(wantPuts, ",") {
		t.Fatalf("firecracker API sequence = %v, want %v", putPaths, wantPuts)
	}

	task.Action = "delete"
	task.VMGeneration = 3
	if err := exec.Execute(context.Background(), task); err != nil {
		t.Fatalf("firecracker delete failed: %v", err)
	}
	state, err := InspectExt4RootDisk(root, DiskIdentity{
		DiskID: diskID, VMID: vmID, HostID: hostID, PoolID: poolID, VMGeneration: 1, SizeBytes: 64 << 20,
	})
	if err != nil || state != DiskMissing {
		t.Fatalf("expected DiskMissing after delete, got %q err=%v", state, err)
	}
	_ = time.Second
	_ = io.Discard
}

type fcLifecycleRunner struct {
	active          bool
	stopErr         error
	stopStaysActive bool
	calls           [][]string
}

func (r *fcLifecycleRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if name == "systemctl" && len(args) > 0 {
		switch args[0] {
		case "stop":
			if r.stopErr != nil {
				return []byte(r.stopErr.Error()), r.stopErr
			}
			if !r.stopStaysActive {
				r.active = false
			}
			return nil, nil
		case "is-active":
			if r.active {
				return nil, nil
			}
			return nil, errors.New("inactive")
		case "show":
			if r.active {
				return []byte("active\n"), nil
			}
			return []byte("inactive\n"), nil
		}
	}
	return nil, nil
}

func (r *fcLifecycleRunner) hasCall(prefix string) bool {
	for _, call := range r.calls {
		if strings.HasPrefix(strings.Join(call, " "), prefix) {
			return true
		}
	}
	return false
}

func TestStopMicroVMRequiresConfirmedStop(t *testing.T) {
	vmID := "00000000-0000-4000-8000-0000000000bb"
	iface := DomainInterface{Bridge: "br-int", MACAddress: "02:11:22:33:44:55", OVNPort: "00000000-0000-4000-8000-000000000099"}
	runDir := t.TempDir()
	runner := &fcLifecycleRunner{active: true, stopErr: errors.New("systemctl stop failed")}
	mgr := &FirecrackerManager{BinaryPath: "/usr/bin/firecracker", KernelPath: "/vmlinux", RunDir: runDir, Runner: runner}
	sockPath := mgr.SocketPath(vmID)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sockPath, []byte("socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.saveInterfaceState(vmID, []DomainInterface{iface}); err != nil {
		t.Fatal(err)
	}

	if err := mgr.StopMicroVM(context.Background(), vmID, nil); err == nil || !strings.Contains(err.Error(), "stop firecracker unit") {
		t.Fatalf("StopMicroVM with stop failure error = %v", err)
	}
	if _, err := os.Stat(sockPath); err != nil {
		t.Fatalf("socket removed despite failed stop: %v", err)
	}
	if _, err := os.Stat(mgr.interfaceStatePath(vmID)); err != nil {
		t.Fatalf("interface state removed despite failed stop: %v", err)
	}
	if runner.hasCall("ip link del") {
		t.Fatalf("TAP cleaned up despite failed stop: %v", runner.calls)
	}

	runner.stopErr = nil
	runner.stopStaysActive = true
	if err := mgr.StopMicroVM(context.Background(), vmID, nil); err == nil || !strings.Contains(err.Error(), "still active") {
		t.Fatalf("StopMicroVM with unit still active error = %v", err)
	}
	if _, err := os.Stat(sockPath); err != nil {
		t.Fatalf("socket removed despite still-active unit: %v", err)
	}

	runner.stopStaysActive = false
	runner.active = false
	runner.stopErr = errors.New("unit not loaded")
	if err := mgr.StopMicroVM(context.Background(), vmID, nil); err != nil {
		t.Fatalf("StopMicroVM for confirmed inactive unit: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("socket still present after confirmed stop: %v", err)
	}
	if _, err := os.Stat(mgr.interfaceStatePath(vmID)); !os.IsNotExist(err) {
		t.Fatalf("interface state still present after confirmed stop: %v", err)
	}
	if !runner.hasCall("ovs-vsctl --if-exists del-port br-int tap000000000000") || !runner.hasCall("ip link del tap000000000000") {
		t.Fatalf("persisted TAP was not cleaned up: %v", runner.calls)
	}
}

type fcConfigRoundTripper struct {
	config        []byte
	status        int
	instanceState string
	puts          []string
}

func (rt *fcConfigRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet && req.URL.Path == "/" {
		state := rt.instanceState
		if state == "" {
			state = "Running"
		}
		body := fmt.Sprintf(`{"state":%q}`, state)
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	if req.Method == http.MethodGet && req.URL.Path == "/vm/config" {
		status := rt.status
		if status == 0 {
			status = http.StatusOK
		}
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(rt.config))}, nil
	}
	rt.puts = append(rt.puts, req.Method+" "+req.URL.Path)
	return &http.Response{StatusCode: http.StatusNoContent, Status: "204 No Content", Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func TestStartMicroVMRestartsActiveUnitWithIncompleteConfig(t *testing.T) {
	vmID := "00000000-0000-4000-8000-0000000000cc"
	runDir := t.TempDir()
	spec := FirecrackerSpec{
		VMID:        vmID,
		CPUs:        2,
		MemoryBytes: 512 << 20,
		RootfsPath:  "/pool/rootfs.ext4",
	}
	validConfig := []byte(`{"boot-source":{"kernel_image_path":"/var/lib/latticeve/firecracker/vmlinux"},"machine-config":{"vcpu_count":2,"mem_size_mib":512},"drives":[{"drive_id":"rootfs","path_on_host":"/pool/rootfs.ext4","is_root_device":true,"is_read_only":false}],"network-interfaces":[]}`)

	newManager := func(runner CmdRunner, rt *fcConfigRoundTripper) *FirecrackerManager {
		mgr := &FirecrackerManager{
			BinaryPath:         "/usr/bin/firecracker",
			KernelPath:         "/var/lib/latticeve/firecracker/vmlinux",
			ConsoleWrapperPath: "/usr/bin/latticeve-agent",
			RunDir:             runDir,
			Runner:             runner,
			WaitForLockReady:   func(context.Context, string) error { return nil },
			WaitForSocket:      func(context.Context, string) error { return nil },
			HTTPClientFactory: func(string) *http.Client {
				return &http.Client{Transport: rt}
			},
		}
		sock := mgr.SocketPath(vmID)
		if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sock, []byte("socket"), 0o600); err != nil {
			t.Fatal(err)
		}
		return mgr
	}

	runner := &fcLifecycleRunner{active: true}
	rt := &fcConfigRoundTripper{config: validConfig}
	mgr := newManager(runner, rt)
	if err := mgr.StartMicroVM(context.Background(), spec); err != nil {
		t.Fatalf("StartMicroVM with matching active unit: %v", err)
	}
	if runner.hasCall("systemd-run") || len(rt.puts) != 0 {
		t.Fatalf("matching active unit was restarted: calls=%v puts=%v", runner.calls, rt.puts)
	}

	runner = &fcLifecycleRunner{active: true}
	rt = &fcConfigRoundTripper{config: []byte(`{"boot-source":{"kernel_image_path":"/old/vmlinux"},"machine-config":{"vcpu_count":1,"mem_size_mib":128},"drives":[],"network-interfaces":[]}`)}
	mgr = newManager(runner, rt)
	if err := mgr.StartMicroVM(context.Background(), spec); err != nil {
		t.Fatalf("StartMicroVM with incomplete active unit: %v", err)
	}
	if !runner.hasCall("systemctl stop latticeve-fc-" + vmID) {
		t.Fatalf("incomplete active unit was not stopped: %v", runner.calls)
	}
	if !runner.hasCall("systemd-run") {
		t.Fatalf("incomplete active unit was not restarted: %v", runner.calls)
	}
	if len(rt.puts) == 0 || rt.puts[len(rt.puts)-1] != "PUT /actions" {
		t.Fatalf("API boot sequence incomplete: puts=%v", rt.puts)
	}
}

type fcCtxRunner struct {
	calls    [][]string
	canceled []bool
}

func (r *fcCtxRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	r.canceled = append(r.canceled, ctx.Err() != nil)
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		return nil, errors.New("inactive")
	}
	if name == "ip" && len(args) > 1 && args[0] == "link" && args[1] == "show" {
		return nil, errors.New("link does not exist")
	}
	return nil, nil
}

func TestStartMicroVMCleanupUsesFreshContext(t *testing.T) {
	vmID := "00000000-0000-4000-8000-0000000000dd"
	runner := &fcCtxRunner{}
	mgr := &FirecrackerManager{
		BinaryPath:         "/usr/bin/firecracker",
		KernelPath:         "/vmlinux",
		ConsoleWrapperPath: "/usr/bin/latticeve-agent",
		RunDir:             t.TempDir(),
		Runner:             runner,
		PrepareJail: func(context.Context, FirecrackerSpec, int, int) error {
			return errors.New("jail setup failed")
		},
		JailerPath: "/usr/bin/jailer",
		CleanupJail: func(context.Context, string) error {
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := mgr.StartMicroVM(ctx, FirecrackerSpec{
		VMID:        vmID,
		CPUs:        1,
		MemoryBytes: 256 << 20,
		RootfsPath:  "/pool/rootfs.ext4",
		Interfaces:  []DomainInterface{{Bridge: "br-int", MACAddress: "02:11:22:33:44:55", OVNPort: "00000000-0000-4000-8000-000000000099"}},
	})
	if err == nil || !strings.Contains(err.Error(), "jail setup failed") {
		t.Fatalf("StartMicroVM error = %v", err)
	}
	foundStop, foundTapDelete := false, false
	for i, call := range runner.calls {
		joined := strings.Join(call, " ")
		if strings.HasPrefix(joined, "systemctl stop ") {
			foundStop = true
			if runner.canceled[i] {
				t.Fatalf("systemctl stop cleanup used canceled context: %v", call)
			}
		}
		if strings.HasPrefix(joined, "ip link del ") {
			foundTapDelete = true
			if runner.canceled[i] {
				t.Fatalf("TAP cleanup used canceled context: %v", call)
			}
		}
	}
	if !foundStop || !foundTapDelete {
		t.Fatalf("expected stop and TAP cleanup calls, got %v", runner.calls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeterministicJailUIDAndJailedLifecycle(t *testing.T) {
	vmID := "00000000-0000-4000-8000-0000000000aa"
	uid1, gid1 := DeterministicJailUID(vmID)
	uid2, gid2 := DeterministicJailUID(strings.ToUpper(vmID))
	if uid1 != uid2 || gid1 != gid2 || uid1 != gid1 {
		t.Fatalf("DeterministicJailUID not deterministic: (%d,%d) vs (%d,%d)", uid1, gid1, uid2, gid2)
	}
	if uid1 < 300000 || uid1 >= 2_000_300_000 {
		t.Fatalf("DeterministicJailUID out of range [300000,2000299999]: %d", uid1)
	}

	chrootBase := t.TempDir()
	runner := &fakeCmdRunner{}
	var putBodies = map[string]string{}
	var preparedUID, preparedGID int
	cleaned := false

	fcMgr := &FirecrackerManager{
		BinaryPath:         "/usr/local/bin/firecracker",
		JailerPath:         "/usr/local/bin/jailer",
		ChrootBaseDir:      chrootBase,
		KernelPath:         "/var/lib/latticeve/firecracker/vmlinux",
		ConsoleWrapperPath: "/usr/bin/latticeve-agent",
		RunDir:             t.TempDir(),
		Runner:             runner,
		WaitForLockReady:   func(context.Context, string) error { return nil },
		WaitForSocket:      func(context.Context, string) error { return nil },
		PrepareJail: func(_ context.Context, _ FirecrackerSpec, uid, gid int) error {
			preparedUID, preparedGID = uid, gid
			return nil
		},
		CleanupJail: func(_ context.Context, gotVMID string) error {
			if !strings.EqualFold(gotVMID, vmID) {
				t.Fatalf("CleanupJail got %q want %q", gotVMID, vmID)
			}
			cleaned = true
			return nil
		},
		HTTPClientFactory: func(sockPath string) *http.Client {
			wantSock := filepath.Join(chrootBase, "firecracker", vmID, "root", "firecracker.socket")
			if sockPath != wantSock {
				t.Fatalf("SocketPath = %q, want %q", sockPath, wantSock)
			}
			return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body, _ := io.ReadAll(r.Body)
				putBodies[r.URL.Path] = string(body)
				return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
		},
	}

	ifaces := []DomainInterface{{
		Bridge:     "br-int",
		MACAddress: "02:11:22:33:44:55",
		OVNPort:    "00000000-0000-4000-8000-000000000099",
	}}
	spec := FirecrackerSpec{
		VMID:        vmID,
		CPUs:        2,
		MemoryBytes: 512 << 20,
		RootfsPath:  "/var/lib/latticeve/pools/shared/projects/p1/d1/rootfs.ext4",
		Interfaces:  ifaces,
	}
	if err := fcMgr.StartMicroVM(context.Background(), spec); err != nil {
		t.Fatalf("StartMicroVM jailed failed: %v", err)
	}
	if preparedUID != uid1 || preparedGID != gid1 {
		t.Fatalf("PrepareJail got (%d,%d), want (%d,%d)", preparedUID, preparedGID, uid1, gid1)
	}
	if !strings.Contains(putBodies["/boot-source"], `"/vmlinux"`) {
		t.Fatalf("boot-source did not use chroot /vmlinux: %s", putBodies["/boot-source"])
	}
	if !strings.Contains(putBodies["/drives/rootfs"], `"/rootfs.ext4"`) {
		t.Fatalf("drives/rootfs did not use chroot /rootfs.ext4: %s", putBodies["/drives/rootfs"])
	}

	var sawTuntap, sawJailer bool
	for _, call := range runner.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "ip tuntap add dev tap000000000000 mode tap user ") {
			sawTuntap = true
		}
		if strings.Contains(joined, "/usr/local/bin/jailer --id "+vmID+" --exec-file /usr/local/bin/firecracker --uid ") &&
			strings.Contains(joined, "--chroot-base-dir "+chrootBase+" -- --api-sock /firecracker.socket") {
			sawJailer = true
		}
	}
	if !sawTuntap {
		t.Fatalf("expected user/group tuntap call, got %v", runner.calls)
	}
	if !sawJailer {
		t.Fatalf("expected jailed systemd-run call, got %v", runner.calls)
	}

	if err := fcMgr.StopMicroVM(context.Background(), vmID, ifaces); err != nil {
		t.Fatalf("StopMicroVM jailed failed: %v", err)
	}
	if !cleaned {
		t.Fatal("expected CleanupJail to be called on StopMicroVM")
	}

	// Verify jailed DataDrives staging and /drives/vdb API call.
	putBodies = map[string]string{}
	if err := fcMgr.StartMicroVM(context.Background(), FirecrackerSpec{
		VMID:        vmID,
		CPUs:        1,
		MemoryBytes: 512 << 20,
		RootfsPath:  "/var/lib/latticeve/pools/p1/d1/rootfs.ext4",
		DataDrives:  []FirecrackerDrive{{DriveID: "vdb", HostPath: "/var/lib/latticeve/pools/p1/volumes/v1/data.raw"}},
		Interfaces:  ifaces,
	}); err != nil {
		t.Fatalf("StartMicroVM with data drive failed: %v", err)
	}
	if body, ok := putBodies["/drives/vdb"]; !ok || !strings.Contains(body, `"/drive-vdb.raw"`) || !strings.Contains(body, `"is_root_device":false`) {
		t.Fatalf("expected /drives/vdb with /drive-vdb.raw, got %q", body)
	}

	// Verify PrepareJail failure cleans up created TAP/OVS ports.
	failRunner := &fakeCmdRunner{}
	failMgr := &FirecrackerManager{
		BinaryPath:         "/usr/local/bin/firecracker",
		JailerPath:         "/usr/local/bin/jailer",
		ChrootBaseDir:      chrootBase,
		KernelPath:         "/var/lib/latticeve/firecracker/vmlinux",
		ConsoleWrapperPath: "/usr/bin/latticeve-agent",
		RunDir:             t.TempDir(),
		Runner:             failRunner,
		PrepareJail:   func(context.Context, FirecrackerSpec, int, int) error { return errors.New("jail setup failed") },
		CleanupJail:   func(context.Context, string) error { return nil },
	}
	if err := failMgr.StartMicroVM(context.Background(), spec); err == nil {
		t.Fatal("expected StartMicroVM to fail when PrepareJail fails")
	}
	var delPort, delLink bool
	for _, call := range failRunner.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "ovs-vsctl --if-exists del-port br-int tap000000000000") {
			delPort = true
		}
		if strings.Contains(joined, "ip link del tap000000000000") {
			delLink = true
		}
	}
	if !delPort || !delLink {
		t.Fatalf("expected TAP cleanup on PrepareJail failure, delPort=%v delLink=%v calls=%v", delPort, delLink, failRunner.calls)
	}
}

type ovsOutRunner struct{ out []byte }

func (r ovsOutRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return r.out, nil
}

func TestDiscoverVMInterfacesOVSDBTable(t *testing.T) {
	vmID := "11111111-1111-4111-8111-111111111111"
	portID := "00000000-0000-4000-8000-000000000003"
	ovsJSON := `{"headings":["name","external_ids"],"data":[["tap000000000000",["map",[["attached-mac","02:00:00:00:00:03"],["iface-id","00000000-0000-4000-8000-000000000003"],["latticeve-bridge","br-int"],["latticeve-vm-id","11111111-1111-4111-8111-111111111111"]]]],["tap999999999999",["map",[["latticeve-vm-id","22222222-2222-4222-8222-222222222222"]]]]]}`
	mgr := &FirecrackerManager{
		Runner: ovsOutRunner{out: []byte(ovsJSON)},
	}
	ifaces := mgr.discoverVMInterfaces(context.Background(), vmID)
	if len(ifaces) != 1 || ifaces[0].OVNPort != portID || ifaces[0].Bridge != "br-int" || ifaces[0].MACAddress != "02:00:00:00:00:03" {
		t.Fatalf("discoverVMInterfaces = %#v", ifaces)
	}
}

func TestVerifyRunningConfigRejectsNotStartedAndExtraDrive(t *testing.T) {
	vmID := "11111111-1111-4111-8111-111111111111"
	runDir := t.TempDir()
	sockPath := filepath.Join(runDir, strings.ToLower(vmID)+".sock")
	if err := os.WriteFile(sockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgJSON := `{"boot-source":{"kernel_image_path":"/vmlinux"},"machine-config":{"vcpu_count":2,"mem_size_mib":512},"drives":[{"drive_id":"rootfs","path_on_host":"/rootfs.ext4","is_root_device":true,"is_read_only":false}],"network-interfaces":[]}`
	rt := &fcConfigRoundTripper{config: []byte(cfgJSON), instanceState: "Not started"}
	mgr := &FirecrackerManager{
		RunDir:     runDir,
		KernelPath: "/vmlinux",
		HTTPClientFactory: func(string) *http.Client {
			return &http.Client{Transport: rt}
		},
	}
	spec := FirecrackerSpec{VMID: vmID, CPUs: 2, MemoryBytes: 512 << 20, RootfsPath: "/rootfs.ext4"}
	if err := mgr.verifyRunningConfig(context.Background(), spec); err == nil {
		t.Fatal("expected Not started instance state to fail verifyRunningConfig")
	}

	rt.instanceState = "Running"
	rt.config = []byte(`{"boot-source":{"kernel_image_path":"/vmlinux"},"machine-config":{"vcpu_count":2,"mem_size_mib":512},"drives":[{"drive_id":"rootfs","path_on_host":"/rootfs.ext4","is_root_device":true,"is_read_only":false},{"drive_id":"vdb","path_on_host":"/extra.raw","is_root_device":false,"is_read_only":false}],"network-interfaces":[]}`)
	if err := mgr.verifyRunningConfig(context.Background(), spec); err == nil {
		t.Fatal("expected extra drive to fail verifyRunningConfig")
	}
}

func TestStartMicroVMRequiresConsoleWrapperForDiskLock(t *testing.T) {
	mgr := &FirecrackerManager{
		BinaryPath: "/usr/bin/firecracker",
		KernelPath: "/vmlinux",
		RunDir:     t.TempDir(),
		Runner:     &fakeCmdRunner{},
	}
	err := mgr.StartMicroVM(context.Background(), FirecrackerSpec{
		VMID:        "00000000-0000-4000-8000-0000000000ee",
		CPUs:        1,
		MemoryBytes: 256 << 20,
		RootfsPath:  filepath.Join(t.TempDir(), "rootfs.ext4"),
	})
	if err == nil || !strings.Contains(err.Error(), "console wrapper") {
		t.Fatalf("expected missing console wrapper error, got %v", err)
	}
}

type fakeKernelDownloader struct {
	data  []byte
	calls int
}

func (f *fakeKernelDownloader) OpenRawTemplate(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("unused")
}

func (f *fakeKernelDownloader) OpenTemplateKernel(context.Context, string) (io.ReadCloser, error) {
	f.calls++
	return io.NopCloser(bytes.NewReader(f.data)), nil
}

func TestFirecrackerMultiArchBootArgsAndKernelCache(t *testing.T) {
	if got := defaultFirecrackerBootArgs("amd64"); !strings.Contains(got, "console=ttyS0") {
		t.Fatalf("amd64 boot args = %q", got)
	}
	if got := defaultFirecrackerBootArgs("arm64"); !strings.Contains(got, "console=ttyAMA0") || strings.Contains(got, "reboot=k") {
		t.Fatalf("arm64 boot args = %q", got)
	}

	kernelData := []byte("fake-arm64-Image-kernel-bytes")
	sum := sha256.Sum256(kernelData)
	shaHex := hex.EncodeToString(sum[:])
	dl := &fakeKernelDownloader{data: kernelData}
	cacheDir := filepath.Join(t.TempDir(), "kernels")
	exec := &VMExecutor{
		KernelCacheDir: cacheDir,
		Templates:      dl,
	}
	task := catalog.HostVMTask{
		TemplateID:   "00000000-0000-4000-8000-0000000000aa",
		KernelSHA256: shaHex,
	}

	// First call downloads and caches kernel.
	p1, err := exec.ensureFirecrackerKernel(context.Background(), task)
	if err != nil {
		t.Fatalf("ensureFirecrackerKernel first call: %v", err)
	}
	if dl.calls != 1 || p1 != filepath.Join(cacheDir, shaHex+".vmlinux") {
		t.Fatalf("first call path=%q calls=%d", p1, dl.calls)
	}
	// Second call hits cache without downloading again.
	p2, err := exec.ensureFirecrackerKernel(context.Background(), task)
	if err != nil || p2 != p1 || dl.calls != 1 {
		t.Fatalf("second call path=%q calls=%d err=%v", p2, dl.calls, err)
	}
	// Mismatched checksum fails.
	badTask := catalog.HostVMTask{
		TemplateID:   "00000000-0000-4000-8000-0000000000aa",
		KernelSHA256: strings.Repeat("f", 64),
	}
	if _, err := exec.ensureFirecrackerKernel(context.Background(), badTask); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch, got %v", err)
	}
}

func TestAgentSystemdUnitSharesHostMountNamespace(t *testing.T) {
	unitPath := filepath.Join("..", "..", "packaging", "latticeve-agent.service")
	data, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read %s: %v", unitPath, err)
	}
	forbidden := []string{
		"ProtectHome=",
		"ProtectSystem=",
		"ProtectKernelModules=",
		"ProtectKernelLogs=",
		"PrivateTmp=",
		"PrivateDevices=",
		"MountFlags=",
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		for _, prefix := range forbidden {
			if strings.HasPrefix(line, prefix) {
				t.Errorf("latticeve-agent.service contains mount-namespace-isolating directive %q", line)
			}
		}
	}
}

func TestCheckMountNamespaceIDs(t *testing.T) {
	if err := checkMountNamespaceIDs("mnt:[4026531841]", "mnt:[4026531841]"); err != nil {
		t.Fatalf("matching namespaces rejected: %v", err)
	}
	if err := checkMountNamespaceIDs("", "mnt:[4026531841]"); err != nil {
		t.Fatalf("empty self namespace rejected: %v", err)
	}
	if err := checkMountNamespaceIDs("mnt:[4026532347]", "mnt:[4026531841]"); err == nil {
		t.Fatal("mismatched namespaces accepted")
	} else if !strings.Contains(err.Error(), "host mount namespace") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestDefaultPrepareJailRejectsIsolatedMountNamespace(t *testing.T) {
	chrootBase := t.TempDir()
	vmID := "00000000-0000-4000-8000-000000000077"
	expectedErr := errors.New("isolated mount namespace")
	mgr := &FirecrackerManager{
		BinaryPath:    "/usr/bin/firecracker",
		JailerPath:    "/usr/bin/jailer",
		ChrootBaseDir: chrootBase,
		KernelPath:    "/nonexistent/vmlinux",
		CheckHostMountNamespace: func() error {
			return expectedErr
		},
	}
	err := mgr.defaultPrepareJail(context.Background(), FirecrackerSpec{
		VMID:       vmID,
		RootfsPath: "/nonexistent/rootfs.ext4",
	}, 300001, 300001)
	if !errors.Is(err, expectedErr) {
		t.Fatalf("defaultPrepareJail err = %v, want %v", err, expectedErr)
	}
	if _, statErr := os.Lstat(mgr.JailDir(vmID)); !os.IsNotExist(statErr) {
		t.Fatalf("jail dir should not be created when mount namespace check fails (statErr=%v)", statErr)
	}
}
