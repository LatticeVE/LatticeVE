package csi

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/latticeve/latticeve/internal/catalog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type fakeCSIAPI struct {
	mu           sync.Mutex
	volumes      map[string]catalog.Volume
	snaps        map[string]catalog.VolumeSnapshot
	nodeVM       map[string]string
	lastSrc      string
	lastZoneID   string
	resolvedZone string
}

func newFakeCSIAPI() *fakeCSIAPI {
	return &fakeCSIAPI{
		volumes: map[string]catalog.Volume{},
		snaps:   map[string]catalog.VolumeSnapshot{},
		nodeVM:  map[string]string{"k3s-prod-agent-0": "11111111-1111-4111-8111-111111111111"},
	}
}

func (f *fakeCSIAPI) ListVolumes(context.Context) ([]catalog.Volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]catalog.Volume, 0, len(f.volumes))
	for _, v := range f.volumes {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeCSIAPI) CreateVolume(_ context.Context, req CreateVolumeRequest) (catalog.Volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastSrc = req.SourceSnapshotID
	f.lastZoneID = req.ZoneID
	v := catalog.Volume{
		ID:            "vol-" + req.Name,
		Name:          req.Name,
		SizeBytes:     req.SizeBytes,
		StoragePoolID: req.StoragePoolID,
		Format:        "raw",
		State:         "available",
	}
	f.volumes[v.ID] = v
	return v, nil
}

func (f *fakeCSIAPI) ResolveZoneID(_ context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resolvedZone, nil
}

func (f *fakeCSIAPI) DeleteVolume(_ context.Context, volumeID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.volumes[volumeID]; !ok {
		return ErrNotFound
	}
	delete(f.volumes, volumeID)
	return nil
}

func (f *fakeCSIAPI) AttachVolume(_ context.Context, volumeID, vmID, _ string) (catalog.Volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.volumes[volumeID]
	if !ok {
		return catalog.Volume{}, ErrNotFound
	}
	v.AttachedVMID = vmID
	v.DeviceName = "vdb"
	v.State = "attached"
	f.volumes[volumeID] = v
	return v, nil
}

func (f *fakeCSIAPI) DetachVolume(_ context.Context, volumeID string) (catalog.Volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.volumes[volumeID]
	if !ok {
		return catalog.Volume{}, ErrNotFound
	}
	v.AttachedVMID = ""
	v.DeviceName = ""
	v.State = "available"
	f.volumes[volumeID] = v
	return v, nil
}

func (f *fakeCSIAPI) ResizeVolume(_ context.Context, volumeID string, sizeBytes int64) (catalog.Volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.volumes[volumeID]
	if !ok {
		return catalog.Volume{}, ErrNotFound
	}
	v.SizeBytes = sizeBytes
	f.volumes[volumeID] = v
	return v, nil
}

func (f *fakeCSIAPI) ListVolumeSnapshots(context.Context) ([]catalog.VolumeSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]catalog.VolumeSnapshot, 0, len(f.snaps))
	for _, s := range f.snaps {
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeCSIAPI) CreateVolumeSnapshot(_ context.Context, volumeID, name string) (catalog.VolumeSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := catalog.VolumeSnapshot{
		ID:        "snap-" + name,
		VolumeID:  volumeID,
		Name:      name,
		SizeBytes: 1 << 30,
		State:     "ready",
		CreatedAt: time.Now().UTC(),
	}
	f.snaps[s.ID] = s
	return s, nil
}

func (f *fakeCSIAPI) DeleteVolumeSnapshot(_ context.Context, snapshotID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.snaps[snapshotID]; !ok {
		return ErrNotFound
	}
	delete(f.snaps, snapshotID)
	return nil
}

func (f *fakeCSIAPI) ResolveNodeVMID(_ context.Context, nodeID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id, ok := f.nodeVM[nodeID]; ok {
		return id, nil
	}
	return "", ErrNotFound
}

type fakeMounter struct {
	mu      sync.Mutex
	staged  map[string]string
	mounted map[string]string
	resized []string
}

func newFakeMounter() *fakeMounter {
	return &fakeMounter{
		staged:  map[string]string{},
		mounted: map[string]string{},
	}
}

func (m *fakeMounter) FindBlockDevice(_ context.Context, _, dev string) (string, error) {
	if dev == "" {
		dev = "vdb"
	}
	return "/dev/" + dev, nil
}

func (m *fakeMounter) FormatAndMount(_ context.Context, src, dst, _ string, _ []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.staged[dst] = src
	return nil
}

func (m *fakeMounter) BindMount(_ context.Context, src, dst string, _ bool, _ []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mounted[dst] = src
	return nil
}

func (m *fakeMounter) Unmount(_ context.Context, dst string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.staged, dst)
	delete(m.mounted, dst)
	return nil
}

func (m *fakeMounter) IsMountPoint(dst string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok1 := m.staged[dst]
	_, ok2 := m.mounted[dst]
	return ok1 || ok2, nil
}

func (m *fakeMounter) ResizeFS(_ context.Context, dev, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resized = append(m.resized, dev)
	return nil
}

func (m *fakeMounter) VolumeStats(string) (VolumeStats, error) {
	return VolumeStats{TotalBytes: 2 << 30, UsedBytes: 512 << 20, AvailableBytes: (2 << 30) - (512 << 20)}, nil
}

func TestCSIDriverFullLifecycleOverUnixSocket(t *testing.T) {
	tmp, err := os.MkdirTemp("", "lve-csi-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	sockPath := filepath.Join(tmp, "csi.sock")

	api := newFakeCSIAPI()
	mounter := newFakeMounter()
	drv, err := NewDriver(Config{
		Endpoint:             "unix://" + sockPath,
		Mode:                 "all",
		NodeID:               "k3s-prod-agent-0",
		DefaultStoragePoolID: "pool-1",
		PollInterval:         10 * time.Millisecond,
		OperationTimeout:     2 * time.Second,
	}, api, mounter)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- drv.Serve(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CSI socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := grpc.NewClient("unix://"+sockPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	idClient := csipb.NewIdentityClient(conn)
	ctrlClient := csipb.NewControllerClient(conn)
	nodeClient := csipb.NewNodeClient(conn)

	// Identity
	info, err := idClient.GetPluginInfo(ctx, &csipb.GetPluginInfoRequest{})
	if err != nil || info.GetName() != DriverName {
		t.Fatalf("GetPluginInfo = %v err=%v", info, err)
	}
	if _, err := idClient.Probe(ctx, &csipb.ProbeRequest{}); err != nil {
		t.Fatalf("Probe: %v", err)
	}

	rwoCap := &csipb.VolumeCapability{
		AccessType: &csipb.VolumeCapability_Mount{Mount: &csipb.VolumeCapability_MountVolume{FsType: "ext4"}},
		AccessMode: &csipb.VolumeCapability_AccessMode{Mode: csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
	}
	rwxCap := &csipb.VolumeCapability{
		AccessType: &csipb.VolumeCapability_Mount{Mount: &csipb.VolumeCapability_MountVolume{FsType: "ext4"}},
		AccessMode: &csipb.VolumeCapability_AccessMode{Mode: csipb.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
	}

	// RWX must be rejected.
	if _, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "bad-rwx",
		VolumeCapabilities: []*csipb.VolumeCapability{rwxCap},
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for RWX, got %v", err)
	}

	// Create + idempotency.
	created, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-data",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csipb.VolumeCapability{rwoCap},
	})
	if err != nil || created.GetVolume().GetVolumeId() != "vol-pvc-data" {
		t.Fatalf("CreateVolume = %v err=%v", created, err)
	}
	createdAgain, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-data",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csipb.VolumeCapability{rwoCap},
	})
	if err != nil || createdAgain.GetVolume().GetVolumeId() != created.GetVolume().GetVolumeId() {
		t.Fatalf("idempotent CreateVolume mismatch: %v err=%v", createdAgain, err)
	}
	volID := created.GetVolume().GetVolumeId()

	// Snapshot + clone volume from snapshot.
	snap, err := ctrlClient.CreateSnapshot(ctx, &csipb.CreateSnapshotRequest{
		SourceVolumeId: volID,
		Name:           "snap-1",
	})
	if err != nil || !snap.GetSnapshot().GetReadyToUse() {
		t.Fatalf("CreateSnapshot = %v err=%v", snap, err)
	}
	if _, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-clone",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csipb.VolumeCapability{rwoCap},
		VolumeContentSource: &csipb.VolumeContentSource{
			Type: &csipb.VolumeContentSource_Snapshot{
				Snapshot: &csipb.VolumeContentSource_SnapshotSource{SnapshotId: snap.GetSnapshot().GetSnapshotId()},
			},
		},
	}); err != nil || api.lastSrc != "snap-snap-1" {
		t.Fatalf("snapshot clone failed: src=%q err=%v", api.lastSrc, err)
	}

	// Publish -> NodeStage -> NodePublish -> Expand -> Stats -> Unpublish -> Unstage -> Delete.
	pub, err := ctrlClient.ControllerPublishVolume(ctx, &csipb.ControllerPublishVolumeRequest{
		VolumeId:         volID,
		NodeId:           "k3s-prod-agent-0",
		VolumeCapability: rwoCap,
	})
	if err != nil || pub.GetPublishContext()["device_name"] != "vdb" {
		t.Fatalf("ControllerPublishVolume = %v err=%v", pub, err)
	}
	if _, err := nodeClient.NodeStageVolume(ctx, &csipb.NodeStageVolumeRequest{
		VolumeId:          volID,
		StagingTargetPath: "/stage/pvc-data",
		VolumeCapability:  rwoCap,
		PublishContext:    pub.GetPublishContext(),
	}); err != nil {
		t.Fatalf("NodeStageVolume: %v", err)
	}
	if _, err := nodeClient.NodePublishVolume(ctx, &csipb.NodePublishVolumeRequest{
		VolumeId:          volID,
		StagingTargetPath: "/stage/pvc-data",
		TargetPath:        "/target/pvc-data",
		VolumeCapability:  rwoCap,
	}); err != nil {
		t.Fatalf("NodePublishVolume: %v", err)
	}
	exp, err := ctrlClient.ControllerExpandVolume(ctx, &csipb.ControllerExpandVolumeRequest{
		VolumeId:         volID,
		CapacityRange:    &csipb.CapacityRange{RequiredBytes: 2 << 30},
		VolumeCapability: rwoCap,
	})
	if err != nil || !exp.GetNodeExpansionRequired() || exp.GetCapacityBytes() != 2<<30 {
		t.Fatalf("ControllerExpandVolume = %v err=%v", exp, err)
	}
	if _, err := nodeClient.NodeExpandVolume(ctx, &csipb.NodeExpandVolumeRequest{
		VolumeId:   volID,
		VolumePath: "/target/pvc-data",
	}); err != nil || len(mounter.resized) != 1 {
		t.Fatalf("NodeExpandVolume: resized=%v err=%v", mounter.resized, err)
	}
	stats, err := nodeClient.NodeGetVolumeStats(ctx, &csipb.NodeGetVolumeStatsRequest{
		VolumeId:   volID,
		VolumePath: "/target/pvc-data",
	})
	if err != nil || len(stats.GetUsage()) != 2 {
		t.Fatalf("NodeGetVolumeStats = %v err=%v", stats, err)
	}
	if _, err := nodeClient.NodeUnpublishVolume(ctx, &csipb.NodeUnpublishVolumeRequest{VolumeId: volID, TargetPath: "/target/pvc-data"}); err != nil {
		t.Fatalf("NodeUnpublishVolume: %v", err)
	}
	if _, err := nodeClient.NodeUnstageVolume(ctx, &csipb.NodeUnstageVolumeRequest{VolumeId: volID, StagingTargetPath: "/stage/pvc-data"}); err != nil {
		t.Fatalf("NodeUnstageVolume: %v", err)
	}
	if _, err := ctrlClient.ControllerUnpublishVolume(ctx, &csipb.ControllerUnpublishVolumeRequest{VolumeId: volID, NodeId: "k3s-prod-agent-0"}); err != nil {
		t.Fatalf("ControllerUnpublishVolume: %v", err)
	}
	if _, err := ctrlClient.DeleteSnapshot(ctx, &csipb.DeleteSnapshotRequest{SnapshotId: snap.GetSnapshot().GetSnapshotId()}); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	if _, err := ctrlClient.DeleteVolume(ctx, &csipb.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatalf("DeleteVolume: %v", err)
	}
	// Idempotent delete of already deleted volume.
	if _, err := ctrlClient.DeleteVolume(ctx, &csipb.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatalf("idempotent DeleteVolume: %v", err)
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}

func TestParseEndpointSecurityGuard(t *testing.T) {
	t.Setenv("LATTICEVE_CSI_ALLOW_INSECURE_TCP", "")
	if netw, addr, err := parseEndpoint("unix:///tmp/csi.sock"); err != nil || netw != "unix" || addr != "/tmp/csi.sock" {
		t.Fatalf("unix endpoint = (%q, %q, %v)", netw, addr, err)
	}
	if netw, addr, err := parseEndpoint("tcp://127.0.0.1:9000"); err != nil || netw != "tcp" || addr != "127.0.0.1:9000" {
		t.Fatalf("loopback tcp endpoint = (%q, %q, %v)", netw, addr, err)
	}
	if _, _, err := parseEndpoint("tcp://localhost:9000"); err != nil {
		t.Fatalf("localhost tcp endpoint unexpectedly rejected: %v", err)
	}
	if _, _, err := parseEndpoint("tcp://0.0.0.0:9000"); err == nil {
		t.Fatal("expected non-loopback tcp endpoint 0.0.0.0:9000 to be refused by default")
	}
	t.Setenv("LATTICEVE_CSI_ALLOW_INSECURE_TCP", "true")
	if netw, addr, err := parseEndpoint("tcp://0.0.0.0:9000"); err != nil || netw != "tcp" || addr != "0.0.0.0:9000" {
		t.Fatalf("non-loopback tcp endpoint with opt-in = (%q, %q, %v)", netw, addr, err)
	}
}

func TestCreateVolumeResolvesZoneIDFallback(t *testing.T) {
	api := newFakeCSIAPI()
	api.resolvedZone = "44444444-4444-4444-8444-444444444444"
	drv, err := NewDriver(Config{
		Endpoint:         "unix:///tmp/unused-csi-zone-test.sock",
		Mode:             "controller",
		PollInterval:     time.Millisecond,
		OperationTimeout: time.Second,
	}, api, newFakeMounter())
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	_, err = drv.CreateVolume(context.Background(), &csipb.CreateVolumeRequest{
		Name: "pvc-zone-fallback",
		CapacityRange: &csipb.CapacityRange{
			RequiredBytes: 1 << 30,
		},
		VolumeCapabilities: []*csipb.VolumeCapability{
			{
				AccessType: &csipb.VolumeCapability_Mount{Mount: &csipb.VolumeCapability_MountVolume{FsType: "ext4"}},
				AccessMode: &csipb.VolumeCapability_AccessMode{Mode: csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	if api.lastZoneID != api.resolvedZone {
		t.Fatalf("CreateVolume zone_id = %q, want %q", api.lastZoneID, api.resolvedZone)
	}
}
