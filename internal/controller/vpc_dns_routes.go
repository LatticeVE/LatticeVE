package controller

import (
	"errors"
	"net/http"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func resolveVPCDNS(vpcs catalog.VPCs) catalog.VPCDNS {
	if vpcs == nil {
		return nil
	}
	dns, _ := vpcs.(catalog.VPCDNS)
	return dns
}

func listVPCDNSRecords(vpcs catalog.VPCs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dns := resolveVPCDNS(vpcs)
		if dns == nil {
			writeProblem(w, "VPC DNS is not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID := r.PathValue("vpcID")
		if !catalog.ValidUUID(vpcID) {
			writeProblem(w, "vpcID must be a UUID", http.StatusBadRequest)
			return
		}
		records, autoRecords, err := dns.ListVPCDNSRecords(r.Context(), r.PathValue("projectID"), vpcID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "VPC DNS records unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Records     []catalog.VPCDNSRecord  `json:"records"`
			AutoRecords []catalog.AutoDNSRecord `json:"auto_records"`
		}{records, autoRecords})
	}
}

func createVPCDNSRecord(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		dns := resolveVPCDNS(vpcs)
		if dns == nil {
			writeProblem(w, "VPC DNS is not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID := r.PathValue("vpcID")
		if !catalog.ValidUUID(vpcID) {
			writeProblem(w, "vpcID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			Hostname    string   `json:"hostname"`
			IPAddresses []string `json:"ip_addresses"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		rec, err := dns.CreateVPCDNSRecord(r.Context(), catalog.VPCDNSRecordSpec{
			ProjectID:   r.PathValue("projectID"),
			VPCID:       vpcID,
			Hostname:    input.Hostname,
			IPAddresses: input.IPAddresses,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "valid hostname and ip_addresses are required"), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "VPC not found"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "a DNS record for this hostname already exists in the VPC"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VPC DNS record could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+rec.ProjectID+"/vpcs/"+rec.VPCID+"/dns-records/"+rec.ID)
		writeJSON(w, http.StatusCreated, struct {
			Record catalog.VPCDNSRecord `json:"record"`
		}{rec})
	}
}

func deleteVPCDNSRecord(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		dns := resolveVPCDNS(vpcs)
		if dns == nil {
			writeProblem(w, "VPC DNS is not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID, recordID := r.PathValue("vpcID"), r.PathValue("recordID")
		if !catalog.ValidUUID(vpcID) || !catalog.ValidUUID(recordID) {
			writeProblem(w, "vpcID and recordID must be UUIDs", http.StatusBadRequest)
			return
		}
		err := dns.DeleteVPCDNSRecord(r.Context(), r.PathValue("projectID"), vpcID, recordID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC DNS record not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "VPC DNS record could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
