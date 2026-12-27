package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeStorageStore struct {
	volumes   map[string]catalog.Volume
	volSnaps  map[string]catalog.VolumeSnapshot
	vmSnaps   map[string]catalog.VMSnapshot
}

func (f *fakeStorageStore) ListVolumes(_ context.Context, _ string) ([]catalog.Volume, error) {
	out := make([]catalog.Volume, 0, len(f.volumes))
	for _, v := range f.volumes {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeStorageStore) CreateVolume(_ context.Context, spec catalog.VolumeSpec) (catalog.Volume, error) {
	v := catalog.Volume{
		ID:        "00000000-0000-4000-8000-000000000701",
		ProjectID: spec.ProjectID,
		ZoneID:    spec.ZoneID,
		Name:      spec.Name,
		SizeBytes: spec.SizeBytes,
		Format:    "raw",
		State:     "available",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	f.volumes[v.ID] = v
	return v, nil
}

func (f *fakeStorageStore) AttachVolume(_ context.Context, _, volumeID, vmID, deviceName string) (catalog.Volume, error) {
	v, ok := f.volumes[volumeID]
	if !ok {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	if deviceName == "" {
		deviceName = "vdb"
	}
	v.State = "attached"
	v.AttachedVMID = vmID
	v.DeviceName = deviceName
	f.volumes[volumeID] = v
	return v, nil
}

func (f *fakeStorageStore) DetachVolume(_ context.Context, _, volumeID string) (catalog.Volume, error) {
	v, ok := f.volumes[volumeID]
	if !ok {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	v.State = "available"
	v.AttachedVMID = ""
	v.DeviceName = ""
	f.volumes[volumeID] = v
	return v, nil
}

func (f *fakeStorageStore) ResizeVolume(_ context.Context, _, volumeID string, sizeBytes int64) (catalog.Volume, error) {
	v, ok := f.volumes[volumeID]
	if !ok {
		return catalog.Volume{}, catalog.ErrNotFound
	}
	v.SizeBytes = sizeBytes
	f.volumes[volumeID] = v
	return v, nil
}

func (f *fakeStorageStore) DeleteVolume(_ context.Context, _, volumeID string) error {
	if _, ok := f.volumes[volumeID]; !ok {
		return catalog.ErrNotFound
	}
	delete(f.volumes, volumeID)
	return nil
}

func (f *fakeStorageStore) ListVolumeSnapshots(_ context.Context, _ string) ([]catalog.VolumeSnapshot, error) {
	out := make([]catalog.VolumeSnapshot, 0, len(f.volSnaps))
	for _, s := range f.volSnaps {
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeStorageStore) CreateVolumeSnapshot(_ context.Context, spec catalog.VolumeSnapshotSpec) (catalog.VolumeSnapshot, error) {
	v, ok := f.volumes[spec.VolumeID]
	if !ok {
		return catalog.VolumeSnapshot{}, catalog.ErrNotFound
	}
	s := catalog.VolumeSnapshot{
		ID:        "00000000-0000-4000-8000-000000000702",
		ProjectID: spec.ProjectID,
		VolumeID:  spec.VolumeID,
		Name:      spec.Name,
		SizeBytes: v.SizeBytes,
		State:     "ready",
		CreatedAt: time.Now().UTC(),
	}
	f.volSnaps[s.ID] = s
	return s, nil
}

func (f *fakeStorageStore) DeleteVolumeSnapshot(_ context.Context, _, snapshotID string) error {
	if _, ok := f.volSnaps[snapshotID]; !ok {
		return catalog.ErrNotFound
	}
	delete(f.volSnaps, snapshotID)
	return nil
}

func (f *fakeStorageStore) ListVMSnapshots(_ context.Context, _ string) ([]catalog.VMSnapshot, error) {
	out := make([]catalog.VMSnapshot, 0, len(f.vmSnaps))
	for _, s := range f.vmSnaps {
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeStorageStore) CreateVMSnapshot(_ context.Context, spec catalog.VMSnapshotSpec) (catalog.VMSnapshot, error) {
	s := catalog.VMSnapshot{
		ID:            "00000000-0000-4000-8000-000000000703",
		ProjectID:     spec.ProjectID,
		VMID:          spec.VMID,
		Name:          spec.Name,
		IncludeMemory: spec.IncludeMemory,
		Quiesce:       spec.Quiesce,
		SizeBytes:     20 * 1024 * 1024 * 1024,
		State:         "ready",
		CreatedAt:     time.Now().UTC(),
	}
	f.vmSnaps[s.ID] = s
	return s, nil
}

func (f *fakeStorageStore) RevertVMSnapshot(_ context.Context, _, snapshotID string) (catalog.VMSnapshot, error) {
	s, ok := f.vmSnaps[snapshotID]
	if !ok {
		return catalog.VMSnapshot{}, catalog.ErrNotFound
	}
	return s, nil
}

func (f *fakeStorageStore) DeleteVMSnapshot(_ context.Context, _, snapshotID string) error {
	if _, ok := f.vmSnaps[snapshotID]; !ok {
		return catalog.ErrNotFound
	}
	delete(f.vmSnaps, snapshotID)
	return nil
}

type unimplementedSnapshotStore struct {
	*fakeStorageStore
}

func (unimplementedSnapshotStore) CreateVolumeSnapshot(context.Context, catalog.VolumeSnapshotSpec) (catalog.VolumeSnapshot, error) {
	return catalog.VolumeSnapshot{}, catalog.ErrNotImplemented
}

func (unimplementedSnapshotStore) CreateVMSnapshot(context.Context, catalog.VMSnapshotSpec) (catalog.VMSnapshot, error) {
	return catalog.VMSnapshot{}, catalog.ErrNotImplemented
}

func (unimplementedSnapshotStore) RevertVMSnapshot(context.Context, string, string) (catalog.VMSnapshot, error) {
	return catalog.VMSnapshot{}, catalog.ErrNotImplemented
}

func TestStorageRoutesReportUnimplementedSnapshots(t *testing.T) {
	auth := allowAllProjectsAuth{}
	h := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		Storage:           unimplementedSnapshotStore{&fakeStorageStore{}},
	})
	projID := "00000000-0000-4000-8000-000000000101"
	snapshotID := "00000000-0000-4000-8000-000000000703"
	for _, tc := range []struct {
		method string
		path   string
		body   map[string]any
	}{
		{http.MethodPost, "/api/v1/projects/" + projID + "/volume-snapshots", map[string]any{"volume_id": "00000000-0000-4000-8000-000000000701", "name": "snap-1"}},
		{http.MethodPost, "/api/v1/projects/" + projID + "/vm-snapshots", map[string]any{"vm_id": "00000000-0000-4000-8000-000000000103", "name": "vm-snap-1"}},
		{http.MethodPost, "/api/v1/projects/" + projID + "/vm-snapshots/" + snapshotID + "/revert", nil},
	} {
		var buf bytes.Buffer
		if tc.body != nil {
			_ = json.NewEncoder(&buf).Encode(tc.body)
		}
		req := httptest.NewRequest(tc.method, tc.path, &buf)
		req.Header.Set("Authorization", "Bearer tok")
		if tc.body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s %s = %d, want %d; body=%s", tc.method, tc.path, rec.Code, http.StatusNotImplemented, rec.Body.String())
		}
	}
}

func TestStorageRoutesLifecycle(t *testing.T) {
	store := &fakeStorageStore{
		volumes:  make(map[string]catalog.Volume),
		volSnaps: make(map[string]catalog.VolumeSnapshot),
		vmSnaps:  make(map[string]catalog.VMSnapshot),
	}
	auth := allowAllProjectsAuth{}
	h := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		Storage:           store,
	})
	projID := "00000000-0000-4000-8000-000000000101"
	zoneID := "00000000-0000-4000-8000-000000000102"
	vmID := "00000000-0000-4000-8000-000000000103"

	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer tok")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/volumes", map[string]any{
		"name": "data-1", "zone_id": zoneID, "size_bytes": 10737418240,
	}); w.Code != http.StatusCreated {
		t.Fatalf("create volume = %d %s", w.Code, w.Body.String())
	}
	volID := "00000000-0000-4000-8000-000000000701"
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/volumes/"+volID+"/attach", map[string]any{"vm_id": vmID}); w.Code != http.StatusOK {
		t.Fatalf("attach volume = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/volumes/"+volID+"/resize", map[string]any{"size_bytes": 21474836480}); w.Code != http.StatusOK {
		t.Fatalf("resize volume = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/volumes/"+volID+"/detach", nil); w.Code != http.StatusOK {
		t.Fatalf("detach volume = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/volume-snapshots", map[string]any{"volume_id": volID, "name": "snap-1"}); w.Code != http.StatusCreated {
		t.Fatalf("create vol snap = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, "/api/v1/projects/"+projID+"/volume-snapshots/00000000-0000-4000-8000-000000000702", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete vol snap = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, "/api/v1/projects/"+projID+"/volumes/"+volID, nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete volume = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/vm-snapshots", map[string]any{"vm_id": vmID, "name": "vm-snap-1"}); w.Code != http.StatusCreated {
		t.Fatalf("create vm snap = %d %s", w.Code, w.Body.String())
	}
	vmSnapID := "00000000-0000-4000-8000-000000000703"
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/vm-snapshots/"+vmSnapID+"/revert", nil); w.Code != http.StatusOK {
		t.Fatalf("revert vm snap = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, "/api/v1/projects/"+projID+"/vm-snapshots/"+vmSnapID, nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete vm snap = %d %s", w.Code, w.Body.String())
	}
}
