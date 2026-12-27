//go:build linux || darwin

package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeCloudInitBuilder struct{}

func (fakeCloudInitBuilder) BuildNoCloudISO(_ context.Context, destPath string, _ catalog.HostVMCloudInit) error {
	return os.WriteFile(destPath, []byte("cidata-iso"), 0644)
}

type fakeTemplateDownloader struct {
	data []byte
}

func (f fakeTemplateDownloader) OpenRawTemplate(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(f.data)), nil
}

func TestVMExecutorLifecycleAndDeleteGuard(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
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
	templateID := "00000000-0000-4000-8000-000000000005"

	raw := bytes.Repeat([]byte("L"), 512)
	digest := sha256.Sum256(raw)
	runner := &fakeLibvirtRunner{state: "shut off"}
	var diskUsers []string
	exec := &VMExecutor{
		HostID:           hostID,
		Pools:            map[string]*os.Root{poolID: root},
		PoolPaths:        map[string]string{poolID: poolDir},
		Libvirt:          NewLibvirtManager(runner),
		Templates:        fakeTemplateDownloader{data: raw},
		CloudInit:        fakeCloudInitBuilder{},
		GracefulStopWait: time.Millisecond,
		ObserveDiskUsers: func(context.Context, string) ([]string, error) {
			return diskUsers, nil
		},
	}

	task := catalog.HostVMTask{
		JobID:         "00000000-0000-4000-8000-000000000010",
		Action:        "create",
		VMID:          vmID,
		VMName:        "vm-1",
		Architecture:  "amd64",
		CPUs:          2,
		MemoryBytes:   1 << 30,
		RootDiskBytes: 2 << 20,
		DiskID:        diskID,
		StoragePoolID: poolID,
		PoolPath:      poolDir,
		TemplateID:    templateID,
		RawSizeBytes:  int64(len(raw)),
		RawSHA256:     hex.EncodeToString(digest[:]),
		CloudInit:     &catalog.HostVMCloudInit{InstanceID: vmID, Hostname: "vm-1", UserData: "#cloud-config\n"},
		Interfaces:    []catalog.HostVMInterface{{PortID: "00000000-0000-4000-8000-000000000099", MACAddress: "02:11:22:33:44:55", Bridge: "br-int", OVNPort: "00000000-0000-4000-8000-000000000099"}},
		VMGeneration:  1,
	}

	if err := exec.Execute(context.Background(), task); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(poolDir, diskID, "cidata.iso")); err != nil {
		t.Fatalf("expected cidata.iso on create: %v", err)
	}
	if len(runner.calls) == 0 || runner.calls[0][0] != "define" {
		t.Fatalf("expected virsh define on create, got %v", runner.calls)
	}

	// Start on a different host (simulating shared-storage HA failover) and Stop.
	execFailover := *exec
	execFailover.HostID = "00000000-0000-4000-8000-000000000099"
	task.Action = "start"
	task.DiskHostID = hostID
	task.DiskGeneration = 1
	task.VMGeneration = 2
	if err := execFailover.Execute(context.Background(), task); err != nil {
		t.Fatalf("cross-host start failed: %v", err)
	}
	runner.state = "running"
	task.Action = "stop"
	task.VMGeneration = 3
	if err := execFailover.Execute(context.Background(), task); err != nil {
		t.Fatalf("stop failed: %v", err)
	}

	// Delete refuses if disk is still referenced by another domain.
	runner.state = "missing"
	diskUsers = []string{"other-domain"}
	task.Action = "delete"
	if err := exec.Execute(context.Background(), task); err == nil || !strings.Contains(err.Error(), "still referenced") {
		t.Fatalf("expected delete refusal when disk is referenced, got %v", err)
	}

	// Delete succeeds once unreferenced and removes disk directory.
	diskUsers = nil
	if err := exec.Execute(context.Background(), task); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	state, err := InspectRootDisk(root, DiskIdentity{
		DiskID: diskID, VMID: vmID, HostID: hostID, PoolID: poolID, VMGeneration: 1, SizeBytes: 2 << 20,
	})
	if err != nil || state != DiskMissing {
		t.Fatalf("expected DiskMissing after delete, got %q err=%v", state, err)
	}
}

func TestVMExecutorPerProjectStorageAndLegacyFallback(t *testing.T) {
	poolDir := t.TempDir()
	root, err := os.OpenRoot(poolDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	hostID := "00000000-0000-4000-8000-000000000003"
	poolID := "00000000-0000-4000-8000-000000000004"
	projID := "00000000-0000-4000-8000-000000000005"
	vmID := "00000000-0000-4000-8000-000000000006"
	newDiskID := "00000000-0000-4000-8000-000000000007"
	legacyDiskID := "00000000-0000-4000-8000-000000000008"

	ext4Bytes := bytes.Repeat([]byte("E"), 4096)
	digest := sha256.Sum256(ext4Bytes)

	var startedRootfs []string
	fcMgr := &FirecrackerManager{
		BinaryPath: "/usr/local/bin/firecracker",
		KernelPath: "/var/lib/latticeve/firecracker/vmlinux",
		RunDir:     t.TempDir(),
		Runner:     &fakeCmdRunner{},
		WaitForSocket: func(context.Context, string) error {
			return nil
		},
		HTTPClientFactory: func(string) *http.Client {
			return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/drives/rootfs" {
					b, _ := io.ReadAll(r.Body)
					startedRootfs = append(startedRootfs, string(b))
				}
				return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
		},
	}

	exec := &VMExecutor{
		HostID:      hostID,
		Pools:       map[string]*os.Root{poolID: root},
		PoolPaths:   map[string]string{poolID: poolDir},
		Firecracker: fcMgr,
		Templates:   fakeTemplateDownloader{data: ext4Bytes},
	}

	// 1. New disk with ProjectID is placed under projects/<projectID>/<diskID>/rootfs.ext4.
	task := catalog.HostVMTask{
		Action:         "create",
		VMID:           vmID,
		ProjectID:      projID,
		VMName:         "proj-fc",
		Runtime:        "firecracker",
		Architecture:   "amd64",
		CPUs:           1,
		MemoryBytes:    256 << 20,
		RootDiskBytes:  64 << 20,
		DiskID:         newDiskID,
		StoragePoolID:  poolID,
		PoolPath:       poolDir,
		TemplateID:     "00000000-0000-4000-8000-000000000010",
		TemplateFormat: "firecracker_ext4",
		RawSizeBytes:   int64(len(ext4Bytes)),
		RawSHA256:      hex.EncodeToString(digest[:]),
		VMGeneration:   1,
	}
	if err := exec.Execute(context.Background(), task); err != nil {
		t.Fatalf("per-project create failed: %v", err)
	}
	projRootfs := filepath.Join(poolDir, "projects", projID, newDiskID, "rootfs.ext4")
	if _, err := os.Stat(projRootfs); err != nil {
		t.Fatalf("expected per-project rootfs at %s: %v", projRootfs, err)
	}
	ownerBytes, err := os.ReadFile(filepath.Join(poolDir, "projects", projID, newDiskID, "owner.json"))
	if err != nil || !strings.Contains(string(ownerBytes), projID) {
		t.Fatalf("expected project_id in owner.json, got %q err=%v", string(ownerBytes), err)
	}

	// 2. Legacy disk at <pool>/<legacyDiskID>/ still resolves there even when ProjectID is set.
	legacyIdentity := DiskIdentity{
		DiskID: legacyDiskID, VMID: vmID, HostID: hostID, PoolID: poolID, VMGeneration: 1, SizeBytes: 64 << 20,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := StageExt4RootDisk(ctx, root, legacyIdentity, bytes.NewReader(ext4Bytes), int64(len(ext4Bytes)), digest); err != nil {
		t.Fatalf("stage legacy disk failed: %v", err)
	}
	task.Action = "start"
	task.DiskID = legacyDiskID
	task.DiskGeneration = 1
	if err := exec.Execute(context.Background(), task); err != nil {
		t.Fatalf("legacy fallback start failed: %v", err)
	}
	if len(startedRootfs) != 1 || !strings.Contains(startedRootfs[0], filepath.Join(poolDir, legacyDiskID, "rootfs.ext4")) {
		t.Fatalf("expected legacy rootfs path in start, got %v", startedRootfs)
	}
}
