package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakePCIDeviceStore struct {
	catalog.Zones
	catalog.Projects
	devices map[string]catalog.HostPCIDevice
}

func (f *fakePCIDeviceStore) ListHostPCIDevices(_ context.Context, zoneID, hostID string) ([]catalog.HostPCIDevice, error) {
	out := make([]catalog.HostPCIDevice, 0)
	for _, d := range f.devices {
		if d.ZoneID == zoneID && d.HostID == hostID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakePCIDeviceStore) SetHostPCIDevicePassthrough(_ context.Context, _ catalog.Principal, zoneID, hostID, deviceID string, enabled bool) (catalog.HostPCIDevice, error) {
	d, ok := f.devices[deviceID]
	if !ok || d.ZoneID != zoneID || d.HostID != hostID {
		return catalog.HostPCIDevice{}, catalog.ErrNotFound
	}
	if !enabled && d.InUse {
		return catalog.HostPCIDevice{}, catalog.ErrConflict
	}
	d.PassthroughEnabled = enabled
	f.devices[deviceID] = d
	return d, nil
}

func (f *fakePCIDeviceStore) ListProjectPCIDevices(_ context.Context, _ string, zoneID, hostID, deviceType string, availableOnly bool) ([]catalog.HostPCIDevice, error) {
	out := make([]catalog.HostPCIDevice, 0)
	for _, d := range f.devices {
		if !d.PassthroughEnabled || !d.Present {
			continue
		}
		if zoneID != "" && d.ZoneID != zoneID {
			continue
		}
		if hostID != "" && d.HostID != hostID {
			continue
		}
		if deviceType != "" && d.DeviceType != deviceType {
			continue
		}
		if availableOnly && d.InUse {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func (f *fakePCIDeviceStore) ListVMPCIDevices(_ context.Context, projectID, vmID string) ([]catalog.HostPCIDevice, error) {
	out := make([]catalog.HostPCIDevice, 0)
	for _, d := range f.devices {
		if d.AttachedProjectID == projectID && d.AttachedVMID == vmID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakePCIDeviceStore) AttachVMPCIDevice(_ context.Context, _ catalog.Principal, projectID, vmID, pciDeviceID string) (catalog.HostPCIDevice, error) {
	d, ok := f.devices[pciDeviceID]
	if !ok {
		return catalog.HostPCIDevice{}, catalog.ErrNotFound
	}
	if !d.PassthroughEnabled || d.InUse {
		return catalog.HostPCIDevice{}, catalog.ErrConflict
	}
	d.InUse = true
	d.AttachedProjectID = projectID
	d.AttachedVMID = vmID
	f.devices[pciDeviceID] = d
	return d, nil
}

func (f *fakePCIDeviceStore) DetachVMPCIDevice(_ context.Context, _ catalog.Principal, projectID, vmID, pciDeviceID string) error {
	d, ok := f.devices[pciDeviceID]
	if !ok || d.AttachedProjectID != projectID || d.AttachedVMID != vmID {
		return catalog.ErrNotFound
	}
	d.InUse = false
	d.AttachedProjectID = ""
	d.AttachedVMID = ""
	f.devices[pciDeviceID] = d
	return nil
}

func TestPCIDeviceRoutes(t *testing.T) {
	const (
		zoneID = "00000000-0000-4000-8000-000000000101"
		hostID = "00000000-0000-4000-8000-000000000102"
		projID = "00000000-0000-4000-8000-000000000103"
		vmID   = "00000000-0000-4000-8000-000000000104"
		devID  = "00000000-0000-4000-8000-000000000105"
	)
	store := &fakePCIDeviceStore{
		devices: map[string]catalog.HostPCIDevice{
			devID: {
				ID: devID, ZoneID: zoneID, HostID: hostID,
				PCIAddress: "0000:01:00.0", VendorID: "10de", DeviceID: "2684",
				PCIClass: "030000", DeviceType: "gpu", DeviceName: "GeForce RTX 4090",
				IOMMUGroup: 12, VFIOBound: true, Present: true,
			},
		},
	}

	// Host list
	rList := httptest.NewRequest(http.MethodGet, "/api/v1/zones/"+zoneID+"/hosts/"+hostID+"/pci-devices", nil)
	rList.SetPathValue("zoneID", zoneID)
	rList.SetPathValue("hostID", hostID)
	wList := httptest.NewRecorder()
	listHostPCIDevices(store)(wList, rList)
	if wList.Code != http.StatusOK {
		t.Fatalf("list host pci status = %d, body=%s", wList.Code, wList.Body.String())
	}

	// Enable passthrough
	body, _ := json.Marshal(map[string]any{"passthrough_enabled": true})
	rPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/zones/"+zoneID+"/hosts/"+hostID+"/pci-devices/"+devID, bytes.NewReader(body))
	rPatch.Header.Set("Content-Type", "application/json")
	rPatch.SetPathValue("zoneID", zoneID)
	rPatch.SetPathValue("hostID", hostID)
	rPatch.SetPathValue("deviceID", devID)
	wPatch := httptest.NewRecorder()
	updateHostPCIDevice(store)(wPatch, rPatch, authn.Principal{})
	if wPatch.Code != http.StatusOK {
		t.Fatalf("patch host pci status = %d, body=%s", wPatch.Code, wPatch.Body.String())
	}

	// Project discovery returns enabled device
	rProj := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projID+"/pci-devices?device_type=gpu&available_only=true", nil)
	rProj.SetPathValue("projectID", projID)
	wProj := httptest.NewRecorder()
	listProjectPCIDevices(store)(wProj, rProj)
	if wProj.Code != http.StatusOK {
		t.Fatalf("list project pci status = %d, body=%s", wProj.Code, wProj.Body.String())
	}
	var projResp struct {
		PCIDevices []catalog.HostPCIDevice `json:"pci_devices"`
	}
	_ = json.Unmarshal(wProj.Body.Bytes(), &projResp)
	if len(projResp.PCIDevices) != 1 {
		t.Fatalf("expected 1 available GPU, got %+v", projResp)
	}

	// Attach to VM
	attBody, _ := json.Marshal(map[string]any{"pci_device_id": devID})
	rAtt := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projID+"/vms/"+vmID+"/pci-devices", bytes.NewReader(attBody))
	rAtt.Header.Set("Content-Type", "application/json")
	rAtt.SetPathValue("projectID", projID)
	rAtt.SetPathValue("vmID", vmID)
	wAtt := httptest.NewRecorder()
	attachVMPCIDevice(store)(wAtt, rAtt, authn.Principal{})
	if wAtt.Code != http.StatusCreated {
		t.Fatalf("attach pci status = %d, body=%s", wAtt.Code, wAtt.Body.String())
	}

	// Disabling passthrough while attached returns 409 Conflict
	disBody, _ := json.Marshal(map[string]any{"passthrough_enabled": false})
	rDis := httptest.NewRequest(http.MethodPatch, "/api/v1/zones/"+zoneID+"/hosts/"+hostID+"/pci-devices/"+devID, bytes.NewReader(disBody))
	rDis.Header.Set("Content-Type", "application/json")
	rDis.SetPathValue("zoneID", zoneID)
	rDis.SetPathValue("hostID", hostID)
	rDis.SetPathValue("deviceID", devID)
	wDis := httptest.NewRecorder()
	updateHostPCIDevice(store)(wDis, rDis, authn.Principal{})
	if wDis.Code != http.StatusConflict {
		t.Fatalf("disable attached pci status = %d, want 409", wDis.Code)
	}

	// Bad UUID on attach returns 400
	badBody, _ := json.Marshal(map[string]any{"pci_device_id": "bad"})
	rBad := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projID+"/vms/"+vmID+"/pci-devices", bytes.NewReader(badBody))
	rBad.Header.Set("Content-Type", "application/json")
	rBad.SetPathValue("projectID", projID)
	rBad.SetPathValue("vmID", vmID)
	wBad := httptest.NewRecorder()
	attachVMPCIDevice(store)(wBad, rBad, authn.Principal{})
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("bad pci_device_id status = %d, want 400", wBad.Code)
	}

	// Detach returns 204
	rDet := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projID+"/vms/"+vmID+"/pci-devices/"+devID, nil)
	rDet.SetPathValue("projectID", projID)
	rDet.SetPathValue("vmID", vmID)
	rDet.SetPathValue("deviceID", devID)
	wDet := httptest.NewRecorder()
	detachVMPCIDevice(store)(wDet, rDet, authn.Principal{})
	if wDet.Code != http.StatusNoContent {
		t.Fatalf("detach pci status = %d, want 204", wDet.Code)
	}
}
