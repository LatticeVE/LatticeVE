//go:build linux || darwin

package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
		BinaryPath: "/usr/local/bin/firecracker",
		KernelPath: "/var/lib/latticeve/firecracker/vmlinux",
		RunDir:     t.TempDir(),
		Runner:     runner,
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
		WaitForSocket: func(context.Context, string) error { return nil },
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
		BinaryPath:    "/usr/local/bin/firecracker",
		JailerPath:    "/usr/local/bin/jailer",
		ChrootBaseDir: chrootBase,
		KernelPath:    "/var/lib/latticeve/firecracker/vmlinux",
		RunDir:        t.TempDir(),
		Runner:        runner,
		WaitForSocket: func(context.Context, string) error { return nil },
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
		BinaryPath:    "/usr/local/bin/firecracker",
		JailerPath:    "/usr/local/bin/jailer",
		ChrootBaseDir: chrootBase,
		KernelPath:    "/var/lib/latticeve/firecracker/vmlinux",
		RunDir:        t.TempDir(),
		Runner:        failRunner,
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
