package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeVMDay2Projects struct {
	catalog.Projects
	resizedVM      catalog.VM
	resizeOffering string
	resizeErr     error
	nics          []catalog.Port
	attachNIC     catalog.Port
	attachErr     error
	attachedNetID string
	detachedPort  string
	detachErr     error
}

func (f *fakeVMDay2Projects) ResizeVM(_ context.Context, _ catalog.Principal, _, vmID string, spec catalog.VMResizeSpec) (catalog.VM, error) {
	f.resizeOffering = spec.OfferingID
	if f.resizeErr != nil {
		return catalog.VM{}, f.resizeErr
	}
	vm := f.resizedVM
	vm.ID = vmID
	vm.OfferingID = spec.OfferingID
	return vm, nil
}

func (f *fakeVMDay2Projects) ListVMNICs(_ context.Context, _, _ string) ([]catalog.Port, error) {
	return f.nics, nil
}

func (f *fakeVMDay2Projects) AttachVMNIC(_ context.Context, _ catalog.Principal, _, _ string, spec catalog.VMNICAttachSpec) (catalog.Port, error) {
	f.attachedNetID = spec.NetworkID
	if f.attachErr != nil {
		return catalog.Port{}, f.attachErr
	}
	return f.attachNIC, nil
}

func (f *fakeVMDay2Projects) DetachVMNIC(_ context.Context, _ catalog.Principal, _, _, portID string) error {
	f.detachedPort = portID
	return f.detachErr
}

func TestVMDay2Routes(t *testing.T) {
	const (
		projectID  = "00000000-0000-4000-8000-000000000010"
		vmID       = "00000000-0000-4000-8000-000000000020"
		offeringID = "00000000-0000-4000-8000-000000000030"
		networkID  = "00000000-0000-4000-8000-000000000040"
		portID     = "00000000-0000-4000-8000-000000000050"
	)
	store := &fakeVMDay2Projects{
		resizedVM: catalog.VM{ID: vmID, ProjectID: projectID, Name: "web-1", State: "stopped", CPUs: 4, MemoryBytes: 8 << 30},
		nics: []catalog.Port{{
			ID: portID, ProjectID: projectID, NetworkID: networkID, OwnerType: "vm", OwnerID: vmID,
			MAC: "02:aa:bb:cc:dd:ee", IPAddresses: []string{"10.10.0.10"}, State: "ready",
		}},
		attachNIC: catalog.Port{
			ID: "00000000-0000-4000-8000-000000000051", ProjectID: projectID, NetworkID: networkID,
			OwnerType: "vm", OwnerID: vmID, MAC: "02:aa:bb:cc:dd:ef", IPAddresses: []string{"10.20.0.11"}, State: "pending",
		},
	}
	actor := authn.Principal{Issuer: "iss", Subject: "admin", Type: "user"}

	// Resize success.
	req := httptest.NewRequest(http.MethodPost, "/vms/"+vmID+"/resize", strings.NewReader(`{"offering_id":"`+offeringID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("projectID", projectID)
	req.SetPathValue("vmID", vmID)
	rec := httptest.NewRecorder()
	resizeVM(store)(rec, req, actor)
	if rec.Code != http.StatusOK || store.resizeOffering != offeringID {
		t.Fatalf("resizeVM status=%d body=%s offering=%q", rec.Code, rec.Body.String(), store.resizeOffering)
	}

	// Resize while running -> informative 409.
	store.resizeErr = fmt.Errorf("%w: stop the VM before resizing its instance type", catalog.ErrInvalidState)
	req = httptest.NewRequest(http.MethodPost, "/vms/"+vmID+"/resize", strings.NewReader(`{"offering_id":"`+offeringID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("projectID", projectID)
	req.SetPathValue("vmID", vmID)
	rec = httptest.NewRecorder()
	resizeVM(store)(rec, req, actor)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "stop the VM before resizing") {
		t.Fatalf("resizeVM running status=%d body=%s", rec.Code, rec.Body.String())
	}

	// List NICs.
	req = httptest.NewRequest(http.MethodGet, "/vms/"+vmID+"/nics", nil)
	req.SetPathValue("projectID", projectID)
	req.SetPathValue("vmID", vmID)
	rec = httptest.NewRecorder()
	listVMNICs(store)(rec, req)
	var listResp struct {
		NICs []catalog.Port `json:"nics"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &listResp) != nil || len(listResp.NICs) != 1 {
		t.Fatalf("listVMNICs status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Attach NIC.
	req = httptest.NewRequest(http.MethodPost, "/vms/"+vmID+"/nics", strings.NewReader(`{"network_id":"`+networkID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("projectID", projectID)
	req.SetPathValue("vmID", vmID)
	rec = httptest.NewRecorder()
	attachVMNIC(store)(rec, req, actor)
	if rec.Code != http.StatusCreated || store.attachedNetID != networkID {
		t.Fatalf("attachVMNIC status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Detach NIC.
	req = httptest.NewRequest(http.MethodDelete, "/vms/"+vmID+"/nics/"+portID, nil)
	req.SetPathValue("projectID", projectID)
	req.SetPathValue("vmID", vmID)
	req.SetPathValue("portID", portID)
	rec = httptest.NewRecorder()
	detachVMNIC(store)(rec, req, actor)
	if rec.Code != http.StatusNoContent || store.detachedPort != portID {
		t.Fatalf("detachVMNIC status=%d body=%s", rec.Code, rec.Body.String())
	}
}
