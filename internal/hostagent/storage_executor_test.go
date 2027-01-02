package hostagent

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	testProjectID = "00000000-0000-4000-8000-000000001001"
	testPoolID    = "00000000-0000-4000-8000-000000001002"
	testVMID      = "00000000-0000-4000-8000-000000001003"
	testVolumeID  = "00000000-0000-4000-8000-000000001004"
	testVolume2ID = "00000000-0000-4000-8000-000000001005"
	testSnapshot  = "00000000-0000-4000-8000-000000001006"
	testRootDisk  = "00000000-0000-4000-8000-000000001007"
)

type storageLibvirtRunner struct {
	state string
	calls [][]string
	err   error
}

func (r *storageLibvirtRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string(nil), args...))
	if r.err != nil {
		return []byte(r.err.Error()), r.err
	}
	if len(args) == 0 {
		return nil, nil
	}
	switch args[0] {
	case "domstate":
		return []byte(r.state + "\n"), nil
	case "suspend":
		r.state = "paused"
	case "resume", "start":
		r.state = "running"
	case "shutdown", "destroy":
		r.state = "shut off"
	}
	return nil, nil
}

type storageCmdRunner struct {
	calls [][]string
}

func (r *storageCmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	return nil, nil
}

func (r *storageLibvirtRunner) hasCall(name string) bool {
	for _, call := range r.calls {
		if len(call) > 0 && call[0] == name {
			return true
		}
	}
	return false
}

func newStorageTestExecutor(t *testing.T, libvirtState string) (*VMExecutor, *storageLibvirtRunner, string) {
	t.Helper()
	poolPath := t.TempDir()
	root, err := os.OpenRoot(poolPath)
	if err != nil {
		t.Fatalf("open pool root: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	runner := &storageLibvirtRunner{state: libvirtState}
	executor := &VMExecutor{
		HostID:    testVMID,
		Pools:     map[string]*os.Root{strings.ToLower(testPoolID): root},
		PoolPaths: map[string]string{strings.ToLower(testPoolID): poolPath},
		Libvirt:   NewLibvirtManager(runner),
		Runner:    &storageCmdRunner{},
	}
	return executor, runner, poolPath
}

func writeTestFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestStorageExecutorVolumeSnapshotCloneAndDelete(t *testing.T) {
	executor, _, poolPath := newStorageTestExecutor(t, "running")
	sourcePath, err := volumeArtifactPath(poolPath, testProjectID, testVolumeID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, sourcePath, "volume-original")

	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &catalog.HostStorageTask{
		Kind:          "volume_snapshot_create",
		ProjectID:     testProjectID,
		VolumeID:      testVolumeID,
		Format:        "raw",
		SizeBytes:     1024,
		StoragePoolID: testPoolID,
		PoolPath:      poolPath,
		SnapshotID:    testSnapshot,
	}}); err != nil {
		t.Fatalf("volume snapshot create: %v", err)
	}
	snapshotPath, err := volumeSnapshotArtifactPath(poolPath, testProjectID, testSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, snapshotPath); got != "volume-original" {
		t.Fatalf("snapshot contents = %q", got)
	}

	// Snapshotting an unmaterialized lazy raw volume should initialize the sparse file first.
	const lazySnapID = "00000000-0000-4000-8000-000000001099"
	const lazyVolID = "00000000-0000-4000-8000-000000001098"
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &catalog.HostStorageTask{
		Kind:          "volume_snapshot_create",
		ProjectID:     testProjectID,
		VolumeID:      lazyVolID,
		Format:        "raw",
		SizeBytes:     4096,
		StoragePoolID: testPoolID,
		PoolPath:      poolPath,
		SnapshotID:    lazySnapID,
	}}); err != nil {
		t.Fatalf("lazy volume snapshot create: %v", err)
	}
	lazySnapPath, err := volumeSnapshotArtifactPath(poolPath, testProjectID, lazySnapID)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(lazySnapPath); err != nil || info.Size() != 4096 {
		t.Fatalf("lazy snapshot stat = (%v, %v), want size 4096", info, err)
	}

	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &catalog.HostStorageTask{
		Kind:             "volume_clone",
		ProjectID:        testProjectID,
		VolumeID:         testVolume2ID,
		Format:           "raw",
		SizeBytes:        4096,
		StoragePoolID:    testPoolID,
		PoolPath:         poolPath,
		SourceSnapshotID: testSnapshot,
		SnapshotFormat:   "raw",
	}}); err != nil {
		t.Fatalf("volume clone: %v", err)
	}
	clonePath, err := volumeArtifactPath(poolPath, testProjectID, testVolume2ID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(clonePath)
	if err != nil {
		t.Fatalf("stat clone: %v", err)
	}
	if info.Size() != 4096 {
		t.Fatalf("clone size = %d, want 4096", info.Size())
	}
	if got := readTestFile(t, clonePath); !strings.HasPrefix(got, "volume-original") || len(got) != 4096 {
		t.Fatalf("clone contents length=%d prefix mismatch", len(got))
	}

	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &catalog.HostStorageTask{
		Kind:          "volume_snapshot_delete",
		ProjectID:     testProjectID,
		SnapshotID:    testSnapshot,
		StoragePoolID: testPoolID,
		PoolPath:      poolPath,
	}}); err != nil {
		t.Fatalf("volume snapshot delete: %v", err)
	}
	if _, err := os.Stat(snapshotPath); !os.IsNotExist(err) {
		t.Fatalf("snapshot artifact still present: %v", err)
	}
}

func TestStorageExecutorOnlineVolumeKVMAndFirecrackerRejections(t *testing.T) {
	executor, runner, poolPath := newStorageTestExecutor(t, "running")
	attach := catalog.HostStorageTask{
		Kind:          "volume_attach",
		ProjectID:     testProjectID,
		VMID:          testVMID,
		VMName:        "vm-1",
		Runtime:       "libvirt",
		VolumeID:      testVolumeID,
		DeviceName:    "vdb",
		Format:        "raw",
		SizeBytes:     1024,
		StoragePoolID: testPoolID,
		PoolPath:      poolPath,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &attach}); err != nil {
		t.Fatalf("volume attach: %v", err)
	}
	if !runner.hasCall("attach-disk") {
		t.Fatalf("attach-disk not called: %v", runner.calls)
	}
	volPath, err := volumeArtifactPath(poolPath, testProjectID, testVolumeID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(volPath); err != nil || info.Size() != 1024 {
		t.Fatalf("attached volume file size=%v err=%v", info, err)
	}

	resize := attach
	resize.Kind, resize.SizeBytes = "volume_resize", 2048
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &resize}); err != nil {
		t.Fatalf("volume resize: %v", err)
	}
	if !runner.hasCall("blockresize") {
		t.Fatalf("blockresize not called: %v", runner.calls)
	}
	if info, err := os.Stat(volPath); err != nil || info.Size() != 2048 {
		t.Fatalf("resized volume file size=%v err=%v", info, err)
	}

	detach := attach
	detach.Kind = "volume_detach"
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &detach}); err != nil {
		t.Fatalf("volume detach: %v", err)
	}
	if !runner.hasCall("detach-disk") {
		t.Fatalf("detach-disk not called: %v", runner.calls)
	}

	unsupported := detach
	unsupported.Runtime = "firecracker"
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &unsupported}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("firecracker detach error = %v, want unsupported", err)
	}
	unsupported.Kind = "volume_resize"
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &unsupported}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("firecracker resize error = %v, want unsupported", err)
	}
}

func TestStorageExecutorVMSnapshotCreatePauseRevertAndDelete(t *testing.T) {
	executor, runner, poolPath := newStorageTestExecutor(t, "running")
	rootPath, err := executor.resolveRootArtifactPath(executor.Pools[strings.ToLower(testPoolID)], poolPath, testProjectID, testRootDisk, "libvirt")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, rootPath, "root-original")
	dataPath, err := volumeArtifactPath(poolPath, testProjectID, testVolumeID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, dataPath, "data-original")

	disks := []catalog.HostStorageDisk{
		{Kind: "root", DiskID: testRootDisk, Format: "qcow2", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
		{Kind: "data", VolumeID: testVolumeID, DeviceName: "vdb", Format: "raw", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
	}
	create := catalog.HostStorageTask{
		Kind:       "vm_snapshot_create",
		ProjectID:  testProjectID,
		VMID:       testVMID,
		VMName:     "vm-1",
		Runtime:    "libvirt",
		SnapshotID: testSnapshot,
		PauseVM:    true,
		Quiesce:    true,
		Disks:      disks,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &create}); err != nil {
		t.Fatalf("VM snapshot create: %v", err)
	}
	for _, call := range []string{"domfsfreeze", "suspend", "resume", "domfsthaw"} {
		if !runner.hasCall(call) {
			t.Fatalf("%s not called: %v", call, runner.calls)
		}
	}
	if runner.state != "running" {
		t.Fatalf("VM state after snapshot = %q, want running", runner.state)
	}
	rootSnap, _ := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, "root")
	dataSnap, _ := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, "volume-"+testVolumeID)
	if got := readTestFile(t, rootSnap); got != "root-original" {
		t.Fatalf("root snapshot contents = %q", got)
	}
	if got := readTestFile(t, dataSnap); got != "data-original" {
		t.Fatalf("data snapshot contents = %q", got)
	}

	writeTestFile(t, rootPath, "root-changed")
	writeTestFile(t, dataPath, "data-changed")
	revert := catalog.HostStorageTask{
		Kind:       "vm_snapshot_revert",
		ProjectID:  testProjectID,
		VMID:       testVMID,
		VMName:     "vm-1",
		Runtime:    "libvirt",
		SnapshotID: testSnapshot,
		WasRunning: true,
		Disks:      disks,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &revert}); err != nil {
		t.Fatalf("VM snapshot revert: %v", err)
	}
	if got := readTestFile(t, rootPath); got != "root-original" {
		t.Fatalf("root disk after revert = %q", got)
	}
	if got := readTestFile(t, dataPath); got != "data-original" {
		t.Fatalf("data disk after revert = %q", got)
	}
	if !runner.hasCall("shutdown") || !runner.hasCall("start") || runner.state != "running" {
		t.Fatalf("revert did not stop/restart VM: state=%q calls=%v", runner.state, runner.calls)
	}

	del := catalog.HostStorageTask{
		Kind:       "vm_snapshot_delete",
		ProjectID:  testProjectID,
		SnapshotID: testSnapshot,
		Disks:      disks,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &del}); err != nil {
		t.Fatalf("VM snapshot delete: %v", err)
	}
	if _, err := os.Stat(rootSnap); !os.IsNotExist(err) {
		t.Fatalf("root snapshot still present: %v", err)
	}
	if _, err := os.Stat(dataSnap); !os.IsNotExist(err) {
		t.Fatalf("data snapshot still present: %v", err)
	}
}

type firecrackerStorageRT struct {
	calls []string
}

func (f *firecrackerStorageRT) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	f.calls = append(f.calls, req.Method+" "+req.URL.Path+" "+strings.TrimSpace(string(body)))
	return &http.Response{StatusCode: http.StatusNoContent, Status: "204 No Content", Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

func TestStorageExecutorFirecrackerPauseAndAddDrive(t *testing.T) {
	executor, _, poolPath := newStorageTestExecutor(t, "running")
	rt := &firecrackerStorageRT{}
	executor.Firecracker = &FirecrackerManager{HTTPClientFactory: func(string) *http.Client {
		return &http.Client{Transport: rt}
	}}
	sourcePath, err := volumeArtifactPath(poolPath, testProjectID, testVolumeID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, sourcePath, "raw-data")

	snapshot := catalog.HostStorageTask{
		Kind:          "volume_snapshot_create",
		ProjectID:     testProjectID,
		VMID:          testVMID,
		Runtime:       "firecracker",
		VolumeID:      testVolumeID,
		Format:        "raw",
		SizeBytes:     1024,
		StoragePoolID: testPoolID,
		PoolPath:      poolPath,
		SnapshotID:    testSnapshot,
		PauseVM:       true,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &snapshot}); err != nil {
		t.Fatalf("firecracker volume snapshot: %v", err)
	}
	joined := strings.Join(rt.calls, "\n")
	if !strings.Contains(joined, "PATCH /vm {\"state\":\"Paused\"}") || !strings.Contains(joined, "PATCH /vm {\"state\":\"Resumed\"}") {
		t.Fatalf("firecracker pause/resume calls = %v", rt.calls)
	}

	rt.calls = nil
	attach := catalog.HostStorageTask{
		Kind:          "volume_attach",
		ProjectID:     testProjectID,
		VMID:          testVMID,
		Runtime:       "firecracker",
		VolumeID:      testVolume2ID,
		DeviceName:    "vdb",
		Format:        "raw",
		SizeBytes:     1024,
		StoragePoolID: testPoolID,
		PoolPath:      poolPath,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &attach}); err != nil {
		t.Fatalf("firecracker volume attach: %v", err)
	}
	if len(rt.calls) != 1 || !strings.HasPrefix(rt.calls[0], "PUT /drives/vdb ") || !strings.Contains(rt.calls[0], "data.raw") {
		t.Fatalf("firecracker add drive calls = %v", rt.calls)
	}

	executor.Firecracker.JailerPath = "/usr/bin/jailer"
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &attach}); err == nil || !strings.Contains(err.Error(), "jailer") {
		t.Fatalf("jailed firecracker attach error = %v, want jailer unsupported", err)
	}
}

func TestStorageExecutorRejectsPoolPathMismatch(t *testing.T) {
	executor, _, _ := newStorageTestExecutor(t, "running")
	err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &catalog.HostStorageTask{
		Kind:          "volume_snapshot_delete",
		ProjectID:     testProjectID,
		SnapshotID:    testSnapshot,
		StoragePoolID: testPoolID,
		PoolPath:      "/tmp/not-the-pool",
	}})
	if err == nil || !strings.Contains(err.Error(), "not mounted") {
		t.Fatalf("pool path mismatch error = %v", err)
	}
}

func TestStorageExecutorVMSnapshotClone(t *testing.T) {
	executor, _, poolPath := newStorageTestExecutor(t, "shut off")
	testDiskID := testRootDisk
	rootKey, err := storageDiskKey(catalog.HostStorageDisk{Kind: "root", DiskID: testDiskID})
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := storageDiskKey(catalog.HostStorageDisk{Kind: "data", VolumeID: testVolumeID})
	if err != nil {
		t.Fatal(err)
	}
	srcRootSnap, err := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	srcDataSnap, err := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, dataKey)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, srcRootSnap, "cloned-root-image")
	writeTestFile(t, srcDataSnap, "cloned-data-volume")

	newVMID := "99999999-9999-4999-8999-999999999999"
	newDiskID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	newVolID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	err = executor.Execute(context.Background(), catalog.HostVMTask{Storage: &catalog.HostStorageTask{
		Kind:             "vm_snapshot_clone",
		ProjectID:        testProjectID,
		VMID:             newVMID,
		Runtime:          "firecracker",
		SourceSnapshotID: testSnapshot,
		Disks: []catalog.HostStorageDisk{
			{Kind: "root", DiskID: testDiskID, Format: "raw", SizeBytes: 4096, StoragePoolID: testPoolID, PoolPath: poolPath},
			{Kind: "data", VolumeID: testVolumeID, DeviceName: "vdb", Format: "raw", SizeBytes: 2048, StoragePoolID: testPoolID, PoolPath: poolPath},
		},
		TargetDisks: []catalog.HostStorageDisk{
			{Kind: "root", DiskID: newDiskID, Format: "raw", SizeBytes: 4096, StoragePoolID: testPoolID, PoolPath: poolPath},
			{Kind: "data", VolumeID: newVolID, DeviceName: "vdb", Format: "raw", SizeBytes: 2048, StoragePoolID: testPoolID, PoolPath: poolPath},
		},
	}})
	if err != nil {
		t.Fatalf("vm_snapshot_clone error = %v", err)
	}

	clonedRoot := filepath.Join(poolPath, "projects", testProjectID, newDiskID, "rootfs.ext4")
	if got := readTestFile(t, clonedRoot); !strings.HasPrefix(got, "cloned-root-image") {
		t.Fatalf("cloned root = %q, want prefix cloned-root-image", got)
	}
	projRoot, err := os.OpenRoot(filepath.Join(poolPath, "projects", testProjectID))
	if err != nil {
		t.Fatal(err)
	}
	defer projRoot.Close()
	diskState, err := InspectExt4RootDisk(projRoot, DiskIdentity{
		DiskID:       newDiskID,
		VMID:         newVMID,
		HostID:       executor.HostID,
		PoolID:       testPoolID,
		ProjectID:    testProjectID,
		VMGeneration: 1,
		SizeBytes:    4096,
	})
	if err != nil || diskState != DiskPresent {
		t.Fatalf("InspectExt4RootDisk = (%q, %v), want (%q, nil)", diskState, err, DiskPresent)
	}
	ownerPath := filepath.Join(poolPath, "projects", testProjectID, newDiskID, "owner.json")
	if got := readTestFile(t, ownerPath); !strings.Contains(got, newVMID) || !strings.Contains(got, newDiskID) {
		t.Fatalf("owner.json = %q, missing new VM/disk IDs", got)
	}
	clonedVol, err := volumeArtifactPath(poolPath, testProjectID, newVolID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, clonedVol); got != "cloned-data-volume" {
		t.Fatalf("cloned data volume = %q, want cloned-data-volume", got)
	}
}

func TestStorageExecutorVMSnapshotRevertUsesActualRuntimeState(t *testing.T) {
	executor, runner, poolPath := newStorageTestExecutor(t, "running")
	rootPath, err := executor.resolveRootArtifactPath(executor.Pools[strings.ToLower(testPoolID)], poolPath, testProjectID, testRootDisk, "libvirt")
	if err != nil {
		t.Fatal(err)
	}
	dataPath, err := volumeArtifactPath(poolPath, testProjectID, testVolumeID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	rootKey, _ := storageDiskKey(catalog.HostStorageDisk{Kind: "root", DiskID: testRootDisk})
	dataKey, _ := storageDiskKey(catalog.HostStorageDisk{Kind: "data", VolumeID: testVolumeID})
	rootSnap, err := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	dataSnap, err := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, dataKey)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, rootSnap, "snap-root")
	writeTestFile(t, dataSnap, "snap-data")
	writeTestFile(t, rootPath, "current-root")
	writeTestFile(t, dataPath, "current-data")
	disks := []catalog.HostStorageDisk{
		{Kind: "root", DiskID: testRootDisk, Format: "qcow2", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
		{Kind: "data", VolumeID: testVolumeID, DeviceName: "vdb", Format: "raw", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
	}
	revert := catalog.HostStorageTask{
		Kind:       "vm_snapshot_revert",
		ProjectID:  testProjectID,
		VMID:       testVMID,
		Runtime:    "libvirt",
		SnapshotID: testSnapshot,
		WasRunning: false,
		Disks:      disks,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &revert}); err != nil {
		t.Fatalf("revert with actual running VM: %v", err)
	}
	if got := readTestFile(t, rootPath); got != "snap-root" {
		t.Fatalf("root after revert = %q, want snap-root", got)
	}
	if got := readTestFile(t, dataPath); got != "snap-data" {
		t.Fatalf("data after revert = %q, want snap-data", got)
	}
	if !runner.hasCall("shutdown") || !runner.hasCall("start") || runner.state != "running" {
		t.Fatalf("running VM was not restarted based on actual state: state=%q calls=%v", runner.state, runner.calls)
	}

	writer, err := executor.resolveRootArtifactPath(executor.Pools[strings.ToLower(testPoolID)], poolPath, testProjectID, testRootDisk, "firecracker")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, writer, "current-fc-root")
	fcRunner := &fcLifecycleRunner{active: true}
	executor.Firecracker = &FirecrackerManager{RunDir: t.TempDir(), Runner: fcRunner}
	fcRevert := catalog.HostStorageTask{
		Kind:       "vm_snapshot_revert",
		ProjectID:  testProjectID,
		VMID:       testVMID,
		Runtime:    "firecracker",
		SnapshotID: testSnapshot,
		WasRunning: false,
		Disks:      disks[:1],
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &fcRevert}); err == nil || !strings.Contains(err.Error(), "must be stopped") {
		t.Fatalf("firecracker running revert error = %v", err)
	}
	if got := readTestFile(t, writer); got != "current-fc-root" {
		t.Fatalf("running firecracker rootfs overwritten: %q", got)
	}
	fcRunner.active = false
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &fcRevert}); err != nil {
		t.Fatalf("stopped firecracker revert: %v", err)
	}
	if got := readTestFile(t, writer); got != "snap-root" {
		t.Fatalf("stopped firecracker rootfs after revert = %q, want snap-root", got)
	}

	runner.calls = nil
	runner.state = "shut off"
	writeTestFile(t, rootPath, "current-root-2")
	writeTestFile(t, dataPath, "current-data-2")
	revert.WasRunning = true
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &revert}); err != nil {
		t.Fatalf("revert stopped VM with stale WasRunning: %v", err)
	}
	if got := readTestFile(t, rootPath); got != "snap-root" {
		t.Fatalf("root after stale WasRunning revert = %q", got)
	}
	if runner.hasCall("start") || runner.state != "shut off" {
		t.Fatalf("shut off VM was started based on stale WasRunning: state=%q calls=%v", runner.state, runner.calls)
	}
}

func TestStorageExecutorVMSnapshotRevertAtomicOnStageFailure(t *testing.T) {
	executor, _, poolPath := newStorageTestExecutor(t, "shut off")
	rootPath, err := executor.resolveRootArtifactPath(executor.Pools[strings.ToLower(testPoolID)], poolPath, testProjectID, testRootDisk, "libvirt")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, rootPath, "current-root")
	rootSnap, _ := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, "root")
	writeTestFile(t, rootSnap, "snap-root")
	dataSnap, _ := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, "volume-"+testVolume2ID)
	writeTestFile(t, dataSnap, "snap-data")
	blockedParent := filepath.Join(poolPath, "projects", testProjectID, "volumes", testVolume2ID)
	writeTestFile(t, blockedParent, "not-a-directory")

	revert := catalog.HostStorageTask{
		Kind:       "vm_snapshot_revert",
		ProjectID:  testProjectID,
		VMID:       testVMID,
		Runtime:    "libvirt",
		SnapshotID: testSnapshot,
		Disks: []catalog.HostStorageDisk{
			{Kind: "root", DiskID: testRootDisk, Format: "qcow2", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
			{Kind: "data", VolumeID: testVolume2ID, DeviceName: "vdb", Format: "raw", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
		},
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &revert}); err == nil {
		t.Fatal("expected revert staging failure")
	}
	if got := readTestFile(t, rootPath); got != "current-root" {
		t.Fatalf("root disk changed despite staging failure: %q", got)
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(rootPath), ".latticeve-copy-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("staging temp files left behind: %v err=%v", leftovers, err)
	}
}

func TestCommitStagedFileReplacementsRollsBackRenameFailure(t *testing.T) {
	dir := t.TempDir()
	src1 := filepath.Join(dir, "src1")
	dst1 := filepath.Join(dir, "dst1")
	writeTestFile(t, src1, "new-root")
	writeTestFile(t, dst1, "old-root")
	tmp1, err := stageFileCopy(context.Background(), src1, dst1)
	if err != nil {
		t.Fatal(err)
	}
	staged := []stagedFileReplacement{
		{dst: dst1, tmp: tmp1},
		{dst: filepath.Join(dir, "dst2"), tmp: filepath.Join(dir, "missing-tmp")},
	}
	err = commitStagedFileReplacements(staged)
	if err == nil || !strings.Contains(err.Error(), "replace") {
		t.Fatalf("commit error = %v, want rename failure", err)
	}
	if got := readTestFile(t, dst1); got != "old-root" {
		t.Fatalf("dst1 after rollback = %q, want old-root", got)
	}
	backups, err := filepath.Glob(filepath.Join(dir, "*.bak"))
	if err != nil || len(backups) != 0 {
		t.Fatalf("backup files left behind after rollback: %v err=%v", backups, err)
	}
}

func TestStorageExecutorVolumeDeleteAndPostRevertState(t *testing.T) {
	// #17: volume_delete removes host artifact and is idempotent when missing.
	executor, _, poolPath := newStorageTestExecutor(t, "shut off")
	volPath, err := volumeArtifactPath(poolPath, testProjectID, testVolumeID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, volPath, "volume-data")
	delTask := catalog.HostStorageTask{
		Kind:          "volume_delete",
		ProjectID:     testProjectID,
		VolumeID:      testVolumeID,
		Format:        "raw",
		StoragePoolID: testPoolID,
		PoolPath:      poolPath,
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &delTask}); err != nil {
		t.Fatalf("volume_delete first call: %v", err)
	}
	if _, err := os.Stat(volPath); !os.IsNotExist(err) {
		t.Fatalf("expected volume file removed, stat err=%v", err)
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &delTask}); err != nil {
		t.Fatalf("volume_delete idempotent call: %v", err)
	}

	// #27: ExecuteWithResult reports actual post-revert runtime state ("stopped").
	rootSnap, err := vmSnapshotArtifactPath(poolPath, testProjectID, testSnapshot, "root")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, rootSnap, "snap-root")
	rootDst := filepath.Join(poolPath, testRootDisk, "disk.qcow2")
	writeTestFile(t, rootDst, "old-root")
	revert := catalog.HostStorageTask{
		Kind:       "vm_snapshot_revert",
		ProjectID:  testProjectID,
		VMID:       testVMID,
		Runtime:    "libvirt",
		SnapshotID: testSnapshot,
		WasRunning: true, // stale DB state says running, actual domain is shut off
		Disks: []catalog.HostStorageDisk{{
			Kind: "root", DiskID: testRootDisk, Format: "qcow2", StoragePoolID: testPoolID, PoolPath: poolPath,
		}},
	}
	vmState, err := executor.ExecuteWithResult(context.Background(), catalog.HostVMTask{Storage: &revert})
	if err != nil {
		t.Fatalf("ExecuteWithResult(vm_snapshot_revert): %v", err)
	}
	if vmState != "stopped" {
		t.Fatalf("ExecuteWithResult returned vmState=%q, want stopped", vmState)
	}
}

func TestStorageExecutorVMCloneRollbackOnPartialFailure(t *testing.T) {
	executor, _, poolPath := newStorageTestExecutor(t, "shut off")
	srcRootDisk := "11111111-1111-4111-8111-111111111112"
	dstRootDisk := "22222222-2222-4222-8222-222222222223"
	srcVolID := "33333333-3333-4333-8333-333333333334"
	dstVolID := "44444444-4444-4444-8444-444444444445"
	srcVMID := "55555555-5555-4555-8555-555555555556"
	dstVMID := "66666666-6666-4666-8666-666666666667"

	srcRootPath := filepath.Join(poolPath, "projects", strings.ToLower(testProjectID), srcRootDisk, "root.qcow2")
	writeTestFile(t, srcRootPath, "source-root-data")
	srcVolPath, err := volumeArtifactPath(poolPath, testProjectID, srcVolID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, srcVolPath, "source-vol-data")

	// Pre-create destination volume file as a directory so copying the second disk fails
	// after the target root disk directory has already been created.
	dstVolPath, err := volumeArtifactPath(poolPath, testProjectID, dstVolID, "raw")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dstVolPath, 0o750); err != nil {
		t.Fatal(err)
	}

	cloneTask := catalog.HostStorageTask{
		Kind:       "vm_clone",
		ProjectID:  testProjectID,
		SourceVMID: srcVMID,
		VMID:       dstVMID,
		Runtime:    "libvirt",
		Disks: []catalog.HostStorageDisk{
			{Kind: "root", DiskID: srcRootDisk, Format: "qcow2", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
			{Kind: "data", VolumeID: srcVolID, Format: "raw", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
		},
		TargetDisks: []catalog.HostStorageDisk{
			{Kind: "root", DiskID: dstRootDisk, Format: "qcow2", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
			{Kind: "data", VolumeID: dstVolID, Format: "raw", SizeBytes: 1024, StoragePoolID: testPoolID, PoolPath: poolPath},
		},
	}
	if err := executor.Execute(context.Background(), catalog.HostVMTask{Storage: &cloneTask}); err == nil {
		t.Fatal("expected partial vm_clone failure")
	}
	dstRootDir := filepath.Join(poolPath, "projects", strings.ToLower(testProjectID), dstRootDisk)
	if _, err := os.Stat(dstRootDir); !os.IsNotExist(err) {
		t.Fatalf("expected target root dir %s rolled back, stat err=%v", dstRootDir, err)
	}
}
