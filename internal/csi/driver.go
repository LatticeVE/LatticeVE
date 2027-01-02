package csi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/version"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// DriverName is the CSI provisioner and driver name registered in Kubernetes.
	DriverName = "csi.latticeve.io"

	defaultVolumeSizeBytes = int64(1 << 30) // 1 GiB
	maxVolumesPerNode      = int64(24)
)

// Config configures the CSI driver gRPC server.
type Config struct {
	Endpoint             string
	Mode                 string // "all", "controller", or "node"
	NodeID               string
	DefaultZoneID        string
	DefaultStoragePoolID string
	PollInterval         time.Duration
	OperationTimeout     time.Duration
}

// Driver implements the CSI Identity, Controller, and Node services.
type Driver struct {
	csipb.UnimplementedIdentityServer
	csipb.UnimplementedControllerServer
	csipb.UnimplementedNodeServer

	cfg     Config
	api     API
	mounter Mounter
}

// NewDriver constructs a CSI Driver. api may be nil in node-only mode.
func NewDriver(cfg Config, api API, mounter Mounter) (*Driver, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("CSI endpoint is required")
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "all"
	}
	if mode != "all" && mode != "controller" && mode != "node" {
		return nil, fmt.Errorf("invalid CSI mode %q (expected all, controller, or node)", mode)
	}
	cfg.Mode = mode
	if (mode == "all" || mode == "controller") && api == nil {
		return nil, errors.New("controller mode requires a LatticeVE API client")
	}
	if mode == "all" || mode == "node" {
		if strings.TrimSpace(cfg.NodeID) == "" {
			return nil, errors.New("node mode requires a node ID")
		}
		if mounter == nil {
			mounter = NewMounter()
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = time.Second
	}
	if cfg.OperationTimeout <= 0 {
		cfg.OperationTimeout = 3 * time.Minute
	}
	return &Driver{cfg: cfg, api: api, mounter: mounter}, nil
}

// Serve listens on cfg.Endpoint (unix:// or tcp://) and serves CSI RPCs until ctx is canceled.
func (d *Driver) Serve(ctx context.Context) error {
	network, addr, err := parseEndpoint(d.cfg.Endpoint)
	if err != nil {
		return err
	}
	if network == "unix" {
		if err := os.Remove(addr); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale socket %s: %w", addr, err)
		}
	}
	lis, err := net.Listen(network, addr)
	if err != nil {
		return fmt.Errorf("listen %s %s: %w", network, addr, err)
	}
	if network == "unix" {
		_ = os.Chmod(addr, 0o600)
	}
	srv := grpc.NewServer()
	csipb.RegisterIdentityServer(srv, d)
	if d.cfg.Mode == "all" || d.cfg.Mode == "controller" {
		csipb.RegisterControllerServer(srv, d)
	}
	if d.cfg.Mode == "all" || d.cfg.Mode == "node" {
		csipb.RegisterNodeServer(srv, d)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(lis)
	}()
	select {
	case <-ctx.Done():
		srv.GracefulStop()
		if network == "unix" {
			_ = os.Remove(addr)
		}
		return nil
	case err := <-errCh:
		return err
	}
}

func parseEndpoint(ep string) (string, string, error) {
	ep = strings.TrimSpace(ep)
	switch {
	case strings.HasPrefix(ep, "unix://"):
		p := strings.TrimPrefix(ep, "unix://")
		if p == "" {
			return "", "", errors.New("unix endpoint path is empty")
		}
		return "unix", p, nil
	case strings.HasPrefix(ep, "tcp://"):
		h := strings.TrimPrefix(ep, "tcp://")
		if h == "" {
			return "", "", errors.New("tcp endpoint address is empty")
		}
		host, _, err := net.SplitHostPort(h)
		if err != nil {
			return "", "", fmt.Errorf("invalid tcp endpoint %q: %w", ep, err)
		}
		isLoopback := strings.EqualFold(host, "localhost")
		if !isLoopback {
			if addr, parseErr := netip.ParseAddr(host); parseErr == nil && addr.Unmap().IsLoopback() {
				isLoopback = true
			}
		}
		if !isLoopback && !strings.EqualFold(strings.TrimSpace(os.Getenv("LATTICEVE_CSI_ALLOW_INSECURE_TCP")), "true") {
			return "", "", fmt.Errorf("non-loopback tcp CSI endpoint %q refused (set LATTICEVE_CSI_ALLOW_INSECURE_TCP=true to override)", ep)
		}
		return "tcp", h, nil
	default:
		return "", "", fmt.Errorf("unsupported endpoint %q (expected unix:// or tcp://)", ep)
	}
}

// Identity service

func (d *Driver) GetPluginInfo(context.Context, *csipb.GetPluginInfoRequest) (*csipb.GetPluginInfoResponse, error) {
	return &csipb.GetPluginInfoResponse{
		Name:          DriverName,
		VendorVersion: version.Version,
	}, nil
}

func (d *Driver) GetPluginCapabilities(context.Context, *csipb.GetPluginCapabilitiesRequest) (*csipb.GetPluginCapabilitiesResponse, error) {
	caps := []*csipb.PluginCapability{
		{
			Type: &csipb.PluginCapability_VolumeExpansion_{
				VolumeExpansion: &csipb.PluginCapability_VolumeExpansion{
					Type: csipb.PluginCapability_VolumeExpansion_ONLINE,
				},
			},
		},
	}
	if d.cfg.Mode == "all" || d.cfg.Mode == "controller" {
		caps = append(caps, &csipb.PluginCapability{
			Type: &csipb.PluginCapability_Service_{
				Service: &csipb.PluginCapability_Service{
					Type: csipb.PluginCapability_Service_CONTROLLER_SERVICE,
				},
			},
		})
	}
	return &csipb.GetPluginCapabilitiesResponse{Capabilities: caps}, nil
}

func (d *Driver) Probe(context.Context, *csipb.ProbeRequest) (*csipb.ProbeResponse, error) {
	return &csipb.ProbeResponse{}, nil
}

// Controller service

func (d *Driver) ControllerGetCapabilities(context.Context, *csipb.ControllerGetCapabilitiesRequest) (*csipb.ControllerGetCapabilitiesResponse, error) {
	types := []csipb.ControllerServiceCapability_RPC_Type{
		csipb.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
		csipb.ControllerServiceCapability_RPC_PUBLISH_UNPUBLISH_VOLUME,
		csipb.ControllerServiceCapability_RPC_LIST_VOLUMES,
		csipb.ControllerServiceCapability_RPC_EXPAND_VOLUME,
		csipb.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT,
		csipb.ControllerServiceCapability_RPC_LIST_SNAPSHOTS,
	}
	caps := make([]*csipb.ControllerServiceCapability, 0, len(types))
	for _, t := range types {
		caps = append(caps, &csipb.ControllerServiceCapability{
			Type: &csipb.ControllerServiceCapability_Rpc{
				Rpc: &csipb.ControllerServiceCapability_RPC{Type: t},
			},
		})
	}
	return &csipb.ControllerGetCapabilitiesResponse{Capabilities: caps}, nil
}

func validateVolumeCaps(caps []*csipb.VolumeCapability) error {
	if len(caps) == 0 {
		return status.Error(codes.InvalidArgument, "volume_capabilities is required")
	}
	for _, c := range caps {
		if c.GetAccessMode() == nil {
			continue
		}
		switch c.GetAccessMode().GetMode() {
		case csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_SINGLE_WRITER,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_MULTI_WRITER:
		default:
			return status.Errorf(codes.InvalidArgument, "unsupported access mode %s (only ReadWriteOnce/single-node modes are supported)", c.GetAccessMode().GetMode())
		}
	}
	return nil
}

func roundUpBytes(n int64) int64 {
	if n <= 0 {
		return defaultVolumeSizeBytes
	}
	const mib = int64(1 << 20)
	if rem := n % mib; rem != 0 {
		return n + (mib - rem)
	}
	return n
}

func (d *Driver) waitForVolume(ctx context.Context, volumeID string, match func(catalog.Volume) bool) (catalog.Volume, error) {
	wctx, cancel := context.WithTimeout(ctx, d.cfg.OperationTimeout)
	defer cancel()
	for {
		vols, err := d.api.ListVolumes(wctx)
		if err != nil {
			return catalog.Volume{}, err
		}
		for _, v := range vols {
			if v.ID == volumeID {
				if v.State == "error" {
					return v, fmt.Errorf("volume %s entered error state", volumeID)
				}
				if match(v) {
					return v, nil
				}
				break
			}
		}
		select {
		case <-wctx.Done():
			return catalog.Volume{}, fmt.Errorf("timed out waiting for volume %s: %w", volumeID, wctx.Err())
		case <-time.After(d.cfg.PollInterval):
		}
	}
}

func (d *Driver) findVolumeByID(ctx context.Context, volumeID string) (catalog.Volume, bool, error) {
	vols, err := d.api.ListVolumes(ctx)
	if err != nil {
		return catalog.Volume{}, false, err
	}
	for _, v := range vols {
		if v.ID == volumeID {
			return v, true, nil
		}
	}
	return catalog.Volume{}, false, nil
}

type zoneResolver interface {
	ResolveZoneID(ctx context.Context) (string, error)
}

func (d *Driver) CreateVolume(ctx context.Context, req *csipb.CreateVolumeRequest) (*csipb.CreateVolumeResponse, error) {
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "volume name is required")
	}
	if len(name) > 128 {
		name = name[:128]
	}
	if err := validateVolumeCaps(req.GetVolumeCapabilities()); err != nil {
		return nil, err
	}
	sizeBytes := roundUpBytes(req.GetCapacityRange().GetRequiredBytes())
	if limit := req.GetCapacityRange().GetLimitBytes(); limit > 0 && sizeBytes > limit {
		return nil, status.Errorf(codes.InvalidArgument, "rounded capacity %d exceeds limit %d", sizeBytes, limit)
	}

	// Idempotency check by volume name.
	existing, err := d.api.ListVolumes(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list volumes: %v", err)
	}
	for _, v := range existing {
		if v.Name == name && v.State != "deleting" && v.State != "deleted" {
			if v.SizeBytes < req.GetCapacityRange().GetRequiredBytes() {
				return nil, status.Errorf(codes.AlreadyExists, "volume %q already exists with smaller size %d", name, v.SizeBytes)
			}
			return buildCreateVolumeResp(v, req.GetVolumeContentSource()), nil
		}
	}

	params := req.GetParameters()
	createReq := CreateVolumeRequest{
		ZoneID:        firstNonEmpty(params["zoneId"], d.cfg.DefaultZoneID),
		StoragePoolID: firstNonEmpty(params["storagePoolId"], d.cfg.DefaultStoragePoolID),
		Name:          name,
		SizeBytes:     sizeBytes,
		Format:        params["format"],
	}
	if createReq.ZoneID == "" {
		if resolver, ok := d.api.(zoneResolver); ok {
			if resolved, err := resolver.ResolveZoneID(ctx); err == nil && strings.TrimSpace(resolved) != "" {
				createReq.ZoneID = strings.TrimSpace(resolved)
			}
		}
	}
	if src := req.GetVolumeContentSource(); src != nil && src.GetSnapshot() != nil {
		createReq.SourceSnapshotID = strings.TrimSpace(src.GetSnapshot().GetSnapshotId())
	}
	vol, err := d.api.CreateVolume(ctx, createReq)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "create volume: %v", err)
	}
	if vol.State != "available" && vol.State != "attached" {
		vol, err = d.waitForVolume(ctx, vol.ID, func(v catalog.Volume) bool {
			return v.State == "available" || v.State == "attached"
		})
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
	}
	return buildCreateVolumeResp(vol, req.GetVolumeContentSource()), nil
}

func buildCreateVolumeResp(v catalog.Volume, src *csipb.VolumeContentSource) *csipb.CreateVolumeResponse {
	return &csipb.CreateVolumeResponse{
		Volume: &csipb.Volume{
			VolumeId:      v.ID,
			CapacityBytes: v.SizeBytes,
			ContentSource: src,
			VolumeContext: map[string]string{
				"volume_id":       v.ID,
				"storage_pool_id": v.StoragePoolID,
				"format":          v.Format,
			},
		},
	}
}

func (d *Driver) DeleteVolume(ctx context.Context, req *csipb.DeleteVolumeRequest) (*csipb.DeleteVolumeResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if err := d.api.DeleteVolume(ctx, volID); err != nil && !errors.Is(err, ErrNotFound) {
		return nil, status.Errorf(codes.Internal, "delete volume %s: %v", volID, err)
	}
	return &csipb.DeleteVolumeResponse{}, nil
}

func (d *Driver) ControllerPublishVolume(ctx context.Context, req *csipb.ControllerPublishVolumeRequest) (*csipb.ControllerPublishVolumeResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	nodeID := strings.TrimSpace(req.GetNodeId())
	if volID == "" || nodeID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and node_id are required")
	}
	if req.GetVolumeCapability() != nil {
		if err := validateVolumeCaps([]*csipb.VolumeCapability{req.GetVolumeCapability()}); err != nil {
			return nil, err
		}
	}
	vmID, err := d.api.ResolveNodeVMID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, status.Errorf(codes.NotFound, "node %q not found", nodeID)
		}
		return nil, status.Errorf(codes.Internal, "resolve node %q: %v", nodeID, err)
	}
	vol, found, err := d.findVolumeByID(ctx, volID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list volumes: %v", err)
	}
	if !found {
		return nil, status.Errorf(codes.NotFound, "volume %s not found", volID)
	}
	if vol.State == "attached" {
		if vol.AttachedVMID == vmID {
			return &csipb.ControllerPublishVolumeResponse{
				PublishContext: map[string]string{
					"device_name": vol.DeviceName,
					"volume_id":   vol.ID,
					"vm_id":       vmID,
				},
			}, nil
		}
		return nil, status.Errorf(codes.FailedPrecondition, "volume %s is already attached to VM %s", volID, vol.AttachedVMID)
	}
	attached, err := d.api.AttachVolume(ctx, volID, vmID, "")
	if err != nil {
		return nil, status.Errorf(codes.Internal, "attach volume %s to %s: %v", volID, vmID, err)
	}
	if attached.State != "attached" {
		attached, err = d.waitForVolume(ctx, volID, func(v catalog.Volume) bool {
			return v.State == "attached" && v.AttachedVMID == vmID
		})
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
	}
	return &csipb.ControllerPublishVolumeResponse{
		PublishContext: map[string]string{
			"device_name": attached.DeviceName,
			"volume_id":   attached.ID,
			"vm_id":       vmID,
		},
	}, nil
}

func (d *Driver) ControllerUnpublishVolume(ctx context.Context, req *csipb.ControllerUnpublishVolumeRequest) (*csipb.ControllerUnpublishVolumeResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	vol, found, err := d.findVolumeByID(ctx, volID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list volumes: %v", err)
	}
	if !found || vol.State == "available" || vol.State == "deleted" || vol.AttachedVMID == "" {
		return &csipb.ControllerUnpublishVolumeResponse{}, nil
	}
	detached, err := d.api.DetachVolume(ctx, volID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, status.Errorf(codes.Internal, "detach volume %s: %v", volID, err)
	}
	if err == nil && detached.State != "available" {
		if _, err := d.waitForVolume(ctx, volID, func(v catalog.Volume) bool {
			return v.State == "available" || v.AttachedVMID == ""
		}); err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
	}
	return &csipb.ControllerUnpublishVolumeResponse{}, nil
}

func (d *Driver) ValidateVolumeCapabilities(ctx context.Context, req *csipb.ValidateVolumeCapabilitiesRequest) (*csipb.ValidateVolumeCapabilitiesResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	_, found, err := d.findVolumeByID(ctx, volID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list volumes: %v", err)
	}
	if !found {
		return nil, status.Errorf(codes.NotFound, "volume %s not found", volID)
	}
	if err := validateVolumeCaps(req.GetVolumeCapabilities()); err != nil {
		return &csipb.ValidateVolumeCapabilitiesResponse{Message: err.Error()}, nil
	}
	return &csipb.ValidateVolumeCapabilitiesResponse{
		Confirmed: &csipb.ValidateVolumeCapabilitiesResponse_Confirmed{
			VolumeCapabilities: req.GetVolumeCapabilities(),
		},
	}, nil
}

func (d *Driver) ListVolumes(ctx context.Context, _ *csipb.ListVolumesRequest) (*csipb.ListVolumesResponse, error) {
	vols, err := d.api.ListVolumes(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list volumes: %v", err)
	}
	entries := make([]*csipb.ListVolumesResponse_Entry, 0, len(vols))
	for _, v := range vols {
		if v.State == "deleted" {
			continue
		}
		var nodeIDs []string
		if v.AttachedVMID != "" {
			nodeIDs = []string{v.AttachedVMID}
		}
		entries = append(entries, &csipb.ListVolumesResponse_Entry{
			Volume: &csipb.Volume{
				VolumeId:      v.ID,
				CapacityBytes: v.SizeBytes,
			},
			Status: &csipb.ListVolumesResponse_VolumeStatus{
				PublishedNodeIds: nodeIDs,
			},
		})
	}
	return &csipb.ListVolumesResponse{Entries: entries}, nil
}

func (d *Driver) ControllerExpandVolume(ctx context.Context, req *csipb.ControllerExpandVolumeRequest) (*csipb.ControllerExpandVolumeResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	wantBytes := roundUpBytes(req.GetCapacityRange().GetRequiredBytes())
	vol, found, err := d.findVolumeByID(ctx, volID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list volumes: %v", err)
	}
	if !found {
		return nil, status.Errorf(codes.NotFound, "volume %s not found", volID)
	}
	isBlock := req.GetVolumeCapability() != nil && req.GetVolumeCapability().GetBlock() != nil
	if vol.SizeBytes >= wantBytes {
		return &csipb.ControllerExpandVolumeResponse{
			CapacityBytes:         vol.SizeBytes,
			NodeExpansionRequired: !isBlock,
		}, nil
	}
	resized, err := d.api.ResizeVolume(ctx, volID, wantBytes)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "resize volume %s: %v", volID, err)
	}
	if resized.State == "resizing" {
		resized, err = d.waitForVolume(ctx, volID, func(v catalog.Volume) bool {
			return v.State == "available" || v.State == "attached"
		})
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
	}
	return &csipb.ControllerExpandVolumeResponse{
		CapacityBytes:         resized.SizeBytes,
		NodeExpansionRequired: !isBlock,
	}, nil
}

func (d *Driver) CreateSnapshot(ctx context.Context, req *csipb.CreateSnapshotRequest) (*csipb.CreateSnapshotResponse, error) {
	volID := strings.TrimSpace(req.GetSourceVolumeId())
	name := strings.TrimSpace(req.GetName())
	if volID == "" || name == "" {
		return nil, status.Error(codes.InvalidArgument, "source_volume_id and name are required")
	}
	existing, err := d.api.ListVolumeSnapshots(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list snapshots: %v", err)
	}
	for _, s := range existing {
		if s.Name == name && s.State != "deleted" {
			if s.VolumeID != volID {
				return nil, status.Errorf(codes.AlreadyExists, "snapshot %q already exists for a different volume", name)
			}
			return buildSnapshotResp(s), nil
		}
	}
	snap, err := d.api.CreateVolumeSnapshot(ctx, volID, name)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "create snapshot: %v", err)
	}
	return buildSnapshotResp(snap), nil
}

func buildSnapshotResp(s catalog.VolumeSnapshot) *csipb.CreateSnapshotResponse {
	return &csipb.CreateSnapshotResponse{
		Snapshot: &csipb.Snapshot{
			SnapshotId:     s.ID,
			SourceVolumeId: s.VolumeID,
			SizeBytes:      s.SizeBytes,
			CreationTime:   timestamppb.New(s.CreatedAt),
			ReadyToUse:     s.State == "ready",
		},
	}
}

func (d *Driver) DeleteSnapshot(ctx context.Context, req *csipb.DeleteSnapshotRequest) (*csipb.DeleteSnapshotResponse, error) {
	snapID := strings.TrimSpace(req.GetSnapshotId())
	if snapID == "" {
		return nil, status.Error(codes.InvalidArgument, "snapshot_id is required")
	}
	if err := d.api.DeleteVolumeSnapshot(ctx, snapID); err != nil && !errors.Is(err, ErrNotFound) {
		return nil, status.Errorf(codes.Internal, "delete snapshot %s: %v", snapID, err)
	}
	return &csipb.DeleteSnapshotResponse{}, nil
}

func (d *Driver) ListSnapshots(ctx context.Context, req *csipb.ListSnapshotsRequest) (*csipb.ListSnapshotsResponse, error) {
	snaps, err := d.api.ListVolumeSnapshots(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list snapshots: %v", err)
	}
	entries := make([]*csipb.ListSnapshotsResponse_Entry, 0, len(snaps))
	for _, s := range snaps {
		if s.State == "deleted" {
			continue
		}
		if req.GetSnapshotId() != "" && s.ID != req.GetSnapshotId() {
			continue
		}
		if req.GetSourceVolumeId() != "" && s.VolumeID != req.GetSourceVolumeId() {
			continue
		}
		entries = append(entries, &csipb.ListSnapshotsResponse_Entry{
			Snapshot: buildSnapshotResp(s).GetSnapshot(),
		})
	}
	return &csipb.ListSnapshotsResponse{Entries: entries}, nil
}

// Node service

func (d *Driver) NodeGetInfo(context.Context, *csipb.NodeGetInfoRequest) (*csipb.NodeGetInfoResponse, error) {
	return &csipb.NodeGetInfoResponse{
		NodeId:            d.cfg.NodeID,
		MaxVolumesPerNode: maxVolumesPerNode,
	}, nil
}

func (d *Driver) NodeGetCapabilities(context.Context, *csipb.NodeGetCapabilitiesRequest) (*csipb.NodeGetCapabilitiesResponse, error) {
	types := []csipb.NodeServiceCapability_RPC_Type{
		csipb.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME,
		csipb.NodeServiceCapability_RPC_EXPAND_VOLUME,
		csipb.NodeServiceCapability_RPC_GET_VOLUME_STATS,
	}
	caps := make([]*csipb.NodeServiceCapability, 0, len(types))
	for _, t := range types {
		caps = append(caps, &csipb.NodeServiceCapability{
			Type: &csipb.NodeServiceCapability_Rpc{
				Rpc: &csipb.NodeServiceCapability_RPC{Type: t},
			},
		})
	}
	return &csipb.NodeGetCapabilitiesResponse{Capabilities: caps}, nil
}

func (d *Driver) NodeStageVolume(ctx context.Context, req *csipb.NodeStageVolumeRequest) (*csipb.NodeStageVolumeResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	if volID == "" || stagingPath == "" || req.GetVolumeCapability() == nil {
		return nil, status.Error(codes.InvalidArgument, "volume_id, staging_target_path, and volume_capability are required")
	}
	if req.GetVolumeCapability().GetBlock() != nil {
		return &csipb.NodeStageVolumeResponse{}, nil
	}
	devPath, err := d.mounter.FindBlockDevice(ctx, volID, req.GetPublishContext()["device_name"])
	if err != nil {
		return nil, status.Errorf(codes.Internal, "find block device: %v", err)
	}
	mnt := req.GetVolumeCapability().GetMount()
	fsType := "ext4"
	var flags []string
	if mnt != nil {
		if strings.TrimSpace(mnt.GetFsType()) != "" {
			fsType = strings.TrimSpace(mnt.GetFsType())
		}
		flags = mnt.GetMountFlags()
	}
	if err := d.mounter.FormatAndMount(ctx, devPath, stagingPath, fsType, flags); err != nil {
		return nil, status.Errorf(codes.Internal, "format and mount %s -> %s: %v", devPath, stagingPath, err)
	}
	return &csipb.NodeStageVolumeResponse{}, nil
}

func (d *Driver) NodeUnstageVolume(ctx context.Context, req *csipb.NodeUnstageVolumeRequest) (*csipb.NodeUnstageVolumeResponse, error) {
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	if req.GetVolumeId() == "" || stagingPath == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and staging_target_path are required")
	}
	if err := d.mounter.Unmount(ctx, stagingPath); err != nil {
		return nil, status.Errorf(codes.Internal, "unmount staging path %s: %v", stagingPath, err)
	}
	return &csipb.NodeUnstageVolumeResponse{}, nil
}

func (d *Driver) NodePublishVolume(ctx context.Context, req *csipb.NodePublishVolumeRequest) (*csipb.NodePublishVolumeResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	targetPath := strings.TrimSpace(req.GetTargetPath())
	if volID == "" || targetPath == "" || req.GetVolumeCapability() == nil {
		return nil, status.Error(codes.InvalidArgument, "volume_id, target_path, and volume_capability are required")
	}
	if req.GetVolumeCapability().GetBlock() != nil {
		devPath, err := d.mounter.FindBlockDevice(ctx, volID, req.GetPublishContext()["device_name"])
		if err != nil {
			return nil, status.Errorf(codes.Internal, "find block device: %v", err)
		}
		if err := d.mounter.BindMount(ctx, devPath, targetPath, req.GetReadonly(), nil); err != nil {
			return nil, status.Errorf(codes.Internal, "bind mount block device: %v", err)
		}
		return &csipb.NodePublishVolumeResponse{}, nil
	}
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	if stagingPath == "" {
		return nil, status.Error(codes.InvalidArgument, "staging_target_path is required for mount volumes")
	}
	var flags []string
	if mnt := req.GetVolumeCapability().GetMount(); mnt != nil {
		flags = mnt.GetMountFlags()
	}
	if err := d.mounter.BindMount(ctx, stagingPath, targetPath, req.GetReadonly(), flags); err != nil {
		return nil, status.Errorf(codes.Internal, "bind mount %s -> %s: %v", stagingPath, targetPath, err)
	}
	return &csipb.NodePublishVolumeResponse{}, nil
}

func (d *Driver) NodeUnpublishVolume(ctx context.Context, req *csipb.NodeUnpublishVolumeRequest) (*csipb.NodeUnpublishVolumeResponse, error) {
	targetPath := strings.TrimSpace(req.GetTargetPath())
	if req.GetVolumeId() == "" || targetPath == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and target_path are required")
	}
	if err := d.mounter.Unmount(ctx, targetPath); err != nil {
		return nil, status.Errorf(codes.Internal, "unmount target path %s: %v", targetPath, err)
	}
	return &csipb.NodeUnpublishVolumeResponse{}, nil
}

func (d *Driver) NodeExpandVolume(ctx context.Context, req *csipb.NodeExpandVolumeRequest) (*csipb.NodeExpandVolumeResponse, error) {
	volID := strings.TrimSpace(req.GetVolumeId())
	volPath := strings.TrimSpace(req.GetVolumePath())
	if volID == "" || volPath == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and volume_path are required")
	}
	devPath, err := d.mounter.FindBlockDevice(ctx, volID, "")
	if err != nil {
		return nil, status.Errorf(codes.Internal, "find block device: %v", err)
	}
	if err := d.mounter.ResizeFS(ctx, devPath, volPath); err != nil {
		return nil, status.Errorf(codes.Internal, "resize filesystem: %v", err)
	}
	return &csipb.NodeExpandVolumeResponse{
		CapacityBytes: req.GetCapacityRange().GetRequiredBytes(),
	}, nil
}

func (d *Driver) NodeGetVolumeStats(_ context.Context, req *csipb.NodeGetVolumeStatsRequest) (*csipb.NodeGetVolumeStatsResponse, error) {
	volPath := strings.TrimSpace(req.GetVolumePath())
	if req.GetVolumeId() == "" || volPath == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and volume_path are required")
	}
	stats, err := d.mounter.VolumeStats(volPath)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "stat volume path %s: %v", volPath, err)
	}
	return &csipb.NodeGetVolumeStatsResponse{
		Usage: []*csipb.VolumeUsage{
			{
				Unit:      csipb.VolumeUsage_BYTES,
				Total:     stats.TotalBytes,
				Used:      stats.UsedBytes,
				Available: stats.AvailableBytes,
			},
			{
				Unit:      csipb.VolumeUsage_INODES,
				Total:     stats.TotalInodes,
				Used:      stats.UsedInodes,
				Available: stats.AvailableInodes,
			},
		},
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
