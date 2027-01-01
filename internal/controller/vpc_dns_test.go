package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeVPCDNSStore struct {
	*fakeVPCStore
	records map[string]catalog.VPCDNSRecord
	auto    []catalog.AutoDNSRecord
}

func (f *fakeVPCDNSStore) ListVPCDNSRecords(_ context.Context, projectID, vpcID string) ([]catalog.VPCDNSRecord, []catalog.AutoDNSRecord, error) {
	v, ok := f.vpcs[vpcID]
	if !ok || v.ProjectID != projectID {
		return nil, nil, catalog.ErrNotFound
	}
	out := make([]catalog.VPCDNSRecord, 0, len(f.records))
	overridden := make(map[string]bool)
	for _, r := range f.records {
		if r.VPCID == vpcID && r.ProjectID == projectID {
			out = append(out, r)
			overridden[strings.ToLower(r.Hostname)] = true
		}
	}
	autoOut := make([]catalog.AutoDNSRecord, len(f.auto))
	for i, a := range f.auto {
		cp := a
		cp.Overridden = overridden[strings.ToLower(a.Hostname)]
		autoOut[i] = cp
	}
	return out, autoOut, nil
}

func (f *fakeVPCDNSStore) CreateVPCDNSRecord(_ context.Context, spec catalog.VPCDNSRecordSpec) (catalog.VPCDNSRecord, error) {
	v, ok := f.vpcs[spec.VPCID]
	if !ok || v.ProjectID != spec.ProjectID {
		return catalog.VPCDNSRecord{}, catalog.ErrNotFound
	}
	if strings.TrimSpace(spec.Hostname) == "" || len(spec.IPAddresses) == 0 {
		return catalog.VPCDNSRecord{}, catalog.ErrInvalidSpecification
	}
	for _, r := range f.records {
		if r.VPCID == spec.VPCID && strings.EqualFold(r.Hostname, spec.Hostname) {
			return catalog.VPCDNSRecord{}, catalog.ErrConflict
		}
	}
	now := time.Now().UTC()
	rec := catalog.VPCDNSRecord{
		ID:          "00000000-0000-4000-8000-000000000901",
		VPCID:       spec.VPCID,
		ProjectID:   spec.ProjectID,
		Hostname:    strings.ToLower(strings.TrimSpace(spec.Hostname)),
		IPAddresses: spec.IPAddresses,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	f.records[rec.ID] = rec
	return rec, nil
}

func (f *fakeVPCDNSStore) DeleteVPCDNSRecord(_ context.Context, projectID, vpcID, recordID string) error {
	r, ok := f.records[recordID]
	if !ok || r.ProjectID != projectID || r.VPCID != vpcID {
		return catalog.ErrNotFound
	}
	delete(f.records, recordID)
	return nil
}

func TestVPCDNSRoutes(t *testing.T) {
	projID := "00000000-0000-4000-8000-000000000010"
	vpcID := "00000000-0000-4000-8000-000000000020"
	store := &fakeVPCDNSStore{
		fakeVPCStore: &fakeVPCStore{
			vpcs: map[string]catalog.VPC{
				vpcID: {ID: vpcID, ProjectID: projID, Name: "app", CIDR: "10.20.0.0/16", State: "ready"},
			},
			routes:   map[string]catalog.VPCRoute{},
			peerings: map[string]catalog.VPCPeering{},
			lbs:      map[string]catalog.LoadBalancer{},
		},
		records: map[string]catalog.VPCDNSRecord{},
		auto: []catalog.AutoDNSRecord{
			{
				Hostname:    "web.app.internal",
				IPAddresses: []string{"10.20.1.5"},
				SourceType:  "vm",
				SourceID:    "00000000-0000-4000-8000-000000000030",
				SourceName:  "web",
			},
		},
	}

	// Create custom record overriding auto entry.
	body, _ := json.Marshal(map[string]any{
		"hostname":     "web.app.internal",
		"ip_addresses": []string{"10.20.9.9"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/dns-records", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("projectID", projID)
	req.SetPathValue("vpcID", vpcID)
	rec := httptest.NewRecorder()
	createVPCDNSRecord(store)(rec, req, authn.Principal{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST dns-records status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Record catalog.VPCDNSRecord `json:"record"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Record.Hostname != "web.app.internal" {
		t.Fatalf("unexpected hostname: %+v", created.Record)
	}

	// Duplicate returns 409 Conflict.
	reqDup := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/dns-records", bytes.NewReader(body))
	reqDup.Header.Set("Content-Type", "application/json")
	reqDup.SetPathValue("projectID", projID)
	reqDup.SetPathValue("vpcID", vpcID)
	recDup := httptest.NewRecorder()
	createVPCDNSRecord(store)(recDup, reqDup, authn.Principal{})
	if recDup.Code != http.StatusConflict {
		t.Fatalf("duplicate POST status = %d, want 409", recDup.Code)
	}

	// List returns custom + auto with overridden=true.
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/dns-records", nil)
	reqList.SetPathValue("projectID", projID)
	reqList.SetPathValue("vpcID", vpcID)
	recList := httptest.NewRecorder()
	listVPCDNSRecords(store)(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET dns-records status = %d, body=%s", recList.Code, recList.Body.String())
	}
	var listed struct {
		Records     []catalog.VPCDNSRecord  `json:"records"`
		AutoRecords []catalog.AutoDNSRecord `json:"auto_records"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Records) != 1 || len(listed.AutoRecords) != 1 || !listed.AutoRecords[0].Overridden {
		t.Fatalf("unexpected list response: %+v", listed)
	}

	// Delete returns 204.
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/dns-records/"+created.Record.ID, nil)
	reqDel.SetPathValue("projectID", projID)
	reqDel.SetPathValue("vpcID", vpcID)
	reqDel.SetPathValue("recordID", created.Record.ID)
	recDel := httptest.NewRecorder()
	deleteVPCDNSRecord(store)(recDel, reqDel, authn.Principal{})
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("DELETE dns-records status = %d, want 204", recDel.Code)
	}
}
