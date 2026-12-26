//go:build linux || darwin

package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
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
