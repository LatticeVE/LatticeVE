package controller

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/templates"
)

func listSecurityGroups(sgs catalog.SecurityGroups) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := sgs.ListSecurityGroups(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "security group catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.SecurityGroup) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			SecurityGroups []catalog.SecurityGroup `json:"security_groups"`
			NextCursor     string                  `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func getSecurityGroup(sgs catalog.SecurityGroups) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		sgID := r.PathValue("securityGroupID")
		if !catalog.ValidUUID(sgID) {
			writeProblem(w, "securityGroupID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := sgs.GetSecurityGroup(r.Context(), r.PathValue("projectID"), sgID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "security group not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "security group catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			SecurityGroup catalog.SecurityGroup `json:"security_group"`
		}{item})
	}
}

func createSecurityGroup(sgs catalog.SecurityGroups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok || !utf8.ValidString(input.Description) || strings.ContainsRune(input.Description, '\x00') || len([]rune(strings.TrimSpace(input.Description))) > 512 {
			writeProblem(w, "valid security group name and description are required", http.StatusBadRequest)
			return
		}
		item, err := sgs.CreateSecurityGroup(r.Context(), catalog.SecurityGroupSpec{
			ProjectID:   r.PathValue("projectID"),
			Name:        name,
			Description: strings.TrimSpace(input.Description),
		})
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "security group name already exists", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid security group specification", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "security group could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/security-groups/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			SecurityGroup catalog.SecurityGroup `json:"security_group"`
		}{item})
	}
}

func deleteSecurityGroup(sgs catalog.SecurityGroups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		sgID := r.PathValue("securityGroupID")
		if !catalog.ValidUUID(sgID) {
			writeProblem(w, "securityGroupID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := sgs.DeleteSecurityGroup(r.Context(), r.PathValue("projectID"), sgID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "security group not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "security group cannot be deleted"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "security group could not be deleted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			SecurityGroup catalog.SecurityGroup `json:"security_group"`
		}{item})
	}
}

func addSecurityGroupRule(sgs catalog.SecurityGroups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		sgID := r.PathValue("securityGroupID")
		if !catalog.ValidUUID(sgID) {
			writeProblem(w, "securityGroupID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			Direction  string `json:"direction"`
			Priority   int    `json:"priority"`
			Action     string `json:"action"`
			Protocol   string `json:"protocol"`
			RemoteCIDR string `json:"remote_cidr"`
			PortStart  *int   `json:"port_start"`
			PortEnd    *int   `json:"port_end"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		rule, err := sgs.AddSecurityGroupRule(r.Context(), catalog.SecurityGroupRuleSpec{
			ProjectID:       r.PathValue("projectID"),
			SecurityGroupID: sgID,
			Direction:       input.Direction,
			Priority:        input.Priority,
			Action:          input.Action,
			Protocol:        input.Protocol,
			RemoteCIDR:      input.RemoteCIDR,
			PortStart:       input.PortStart,
			PortEnd:         input.PortEnd,
		})
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "security group not found"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "rule priority conflicts or security group is deleting"), http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid security group rule"), http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "security group rule could not be persisted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Rule catalog.SecurityGroupRule `json:"rule"`
		}{rule})
	}
}

func deleteSecurityGroupRule(sgs catalog.SecurityGroups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		sgID := r.PathValue("securityGroupID")
		ruleID := r.PathValue("ruleID")
		if !catalog.ValidUUID(sgID) || !catalog.ValidUUID(ruleID) {
			writeProblem(w, "securityGroupID and ruleID must be UUIDs", http.StatusBadRequest)
			return
		}
		err := sgs.DeleteSecurityGroupRule(r.Context(), r.PathValue("projectID"), sgID, ruleID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "security group rule not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "security group rule cannot be deleted"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "security group rule could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func attachPortSecurityGroup(sgs catalog.SecurityGroups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		portID := r.PathValue("portID")
		if !catalog.ValidUUID(portID) {
			writeProblem(w, "portID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			SecurityGroupID string `json:"security_group_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if !catalog.ValidUUID(input.SecurityGroupID) {
			writeProblem(w, "security_group_id must be a UUID", http.StatusBadRequest)
			return
		}
		err := sgs.AttachPortSecurityGroup(r.Context(), r.PathValue("projectID"), portID, input.SecurityGroupID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "port or security group not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "port or security group is deleting", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "security group could not be attached", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func detachPortSecurityGroup(sgs catalog.SecurityGroups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if sgs == nil {
			writeProblem(w, "security groups are not configured", http.StatusServiceUnavailable)
			return
		}
		portID := r.PathValue("portID")
		sgID := r.PathValue("securityGroupID")
		if !catalog.ValidUUID(portID) || !catalog.ValidUUID(sgID) {
			writeProblem(w, "portID and securityGroupID must be UUIDs", http.StatusBadRequest)
			return
		}
		err := sgs.DetachPortSecurityGroup(r.Context(), r.PathValue("projectID"), portID, sgID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "port security group attachment not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "security group cannot be detached from port"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "security group could not be detached", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listFloatingIPs(fips catalog.FloatingIPs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fips == nil {
			writeProblem(w, "floating IPs are not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := fips.ListFloatingIPs(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "floating IP catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.FloatingIP) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			FloatingIPs []catalog.FloatingIP `json:"floating_ips"`
			NextCursor  string               `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createFloatingIP(fips catalog.FloatingIPs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if fips == nil {
			writeProblem(w, "floating IPs are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			ZoneID            string `json:"zone_id"`
			ProviderNetworkID string `json:"provider_network_id"`
			Address           string `json:"address"`
			PortID            string `json:"port_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if !catalog.ValidUUID(input.ZoneID) || !catalog.ValidUUID(input.ProviderNetworkID) || (input.PortID != "" && !catalog.ValidUUID(input.PortID)) {
			writeProblem(w, "valid zone_id, provider_network_id, and optional port_id are required", http.StatusBadRequest)
			return
		}
		item, err := fips.CreateFloatingIP(r.Context(), catalog.FloatingIPCreateSpec{
			ProjectID:         r.PathValue("projectID"),
			ZoneID:            input.ZoneID,
			ProviderNetworkID: input.ProviderNetworkID,
			Address:           strings.TrimSpace(input.Address),
			PortID:            input.PortID,
		})
		if mapFloatingIPError(w, err) {
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/floating-ips/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			FloatingIP catalog.FloatingIP `json:"floating_ip"`
		}{item})
	}
}

func associateFloatingIP(fips catalog.FloatingIPs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if fips == nil {
			writeProblem(w, "floating IPs are not configured", http.StatusServiceUnavailable)
			return
		}
		fipID := r.PathValue("floatingIPID")
		if !catalog.ValidUUID(fipID) {
			writeProblem(w, "floatingIPID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			PortID string `json:"port_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if !catalog.ValidUUID(input.PortID) {
			writeProblem(w, "port_id must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := fips.AssociateFloatingIP(r.Context(), r.PathValue("projectID"), fipID, input.PortID)
		if mapFloatingIPError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			FloatingIP catalog.FloatingIP `json:"floating_ip"`
		}{item})
	}
}

func disassociateFloatingIP(fips catalog.FloatingIPs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if fips == nil {
			writeProblem(w, "floating IPs are not configured", http.StatusServiceUnavailable)
			return
		}
		fipID := r.PathValue("floatingIPID")
		if !catalog.ValidUUID(fipID) {
			writeProblem(w, "floatingIPID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := fips.DisassociateFloatingIP(r.Context(), r.PathValue("projectID"), fipID)
		if mapFloatingIPError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			FloatingIP catalog.FloatingIP `json:"floating_ip"`
		}{item})
	}
}

func deleteFloatingIP(fips catalog.FloatingIPs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if fips == nil {
			writeProblem(w, "floating IPs are not configured", http.StatusServiceUnavailable)
			return
		}
		fipID := r.PathValue("floatingIPID")
		if !catalog.ValidUUID(fipID) {
			writeProblem(w, "floatingIPID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := fips.DeleteFloatingIP(r.Context(), r.PathValue("projectID"), fipID)
		if mapFloatingIPError(w, err) {
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			FloatingIP catalog.FloatingIP `json:"floating_ip"`
		}{item})
	}
}

func mapFloatingIPError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "floating IP, provider network, or port not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid floating IP specification"), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrOfferingUnavailable):
		writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "provider network or routed VPC configuration is incompatible"), http.StatusUnprocessableEntity)
	case errors.Is(err, catalog.ErrQuotaExceeded):
		writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project public_ipv4 quota would be exceeded"), http.StatusConflict)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, "floating IP address or port conflicts with existing state"), http.StatusConflict)
	default:
		writeProblem(w, "floating IP operation failed", http.StatusInternalServerError)
	}
	return true
}

func listProjectTemplates(pc catalog.ProjectCatalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := pc.ListProjectTemplates(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "template catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.Template) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Templates  []catalog.Template `json:"templates"`
			NextCursor string             `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createProjectTemplate(pc catalog.ProjectCatalog, importAvailable bool) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name               string `json:"name"`
			ImageRef           string `json:"image_ref"`
			OSType             string `json:"os_type"`
			Format             string `json:"format"`
			Architecture       string `json:"architecture"`
			Firmware           string `json:"firmware"`
			TPMEnabled         bool   `json:"tpm_enabled"`
			K3sVersion         string `json:"k3s_version"`
			MinimumCPUs        int    `json:"minimum_cpus"`
			MinimumMemoryBytes int64  `json:"minimum_memory_bytes"`
			SourceURL          string `json:"source_url"`
			SourceSHA256       string `json:"source_sha256"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name, input.ImageRef, input.OSType = strings.TrimSpace(input.Name), strings.TrimSpace(input.ImageRef), strings.TrimSpace(input.OSType)
		input.Format = strings.TrimSpace(input.Format)
		if input.Format == "" {
			input.Format = "raw"
		}
		input.Architecture = strings.TrimSpace(input.Architecture)
		if input.Architecture == "" {
			input.Architecture = "amd64"
		}
		input.Firmware = strings.ToLower(strings.TrimSpace(input.Firmware))
		if input.Firmware == "" {
			input.Firmware = "bios"
		}
		if input.Firmware != "bios" && input.Firmware != "uefi" && input.Firmware != "uefi_secure" {
			writeProblem(w, "firmware must be bios, uefi, or uefi_secure", http.StatusBadRequest)
			return
		}
		if input.Format == "firecracker_ext4" && (input.Firmware != "bios" || input.TPMEnabled) {
			writeProblem(w, "UEFI firmware and vTPM are only supported for KVM (raw) templates, not Firecracker", http.StatusBadRequest)
			return
		}
		if !validText(input.Name, 128, true) || !utf8.ValidString(input.ImageRef) || strings.ContainsRune(input.ImageRef, '\x00') || len(input.ImageRef) < 1 || len(input.ImageRef) > 2048 || !validText(input.OSType, 128, true) || (input.Format != "raw" && input.Format != "firecracker_ext4") || (input.Architecture != "amd64" && input.Architecture != "arm64") || input.MinimumCPUs <= 0 || input.MinimumMemoryBytes <= 0 {
			writeProblem(w, "valid name, image_ref, os_type, format, architecture, minimum_cpus, and minimum_memory_bytes are required", http.StatusBadRequest)
			return
		}
		input.K3sVersion = strings.TrimSpace(input.K3sVersion)
		if input.K3sVersion != "" && !k3s.ValidK3sVersion(input.K3sVersion) {
			writeProblem(w, "k3s_version is invalid (expected e.g. v1.32.1+k3s1)", http.StatusBadRequest)
			return
		}
		input.SourceURL = strings.TrimSpace(input.SourceURL)
		sourceSHA, shaOK := templates.ValidSourceSHA256(input.SourceSHA256)
		if !shaOK {
			writeProblem(w, "source_sha256 must be a 64-character hex string", http.StatusBadRequest)
			return
		}
		if input.SourceURL != "" {
			if _, err := templates.ValidateSourceURL(input.SourceURL); err != nil {
				writeProblem(w, "source_url must be a public HTTPS URL", http.StatusBadRequest)
				return
			}
			if !importAvailable {
				writeProblem(w, "template URL import is not configured", http.StatusServiceUnavailable)
				return
			}
		}
		item, err := pc.CreateProjectTemplate(r.Context(), catalog.TemplateSpec{
			ProjectID:          r.PathValue("projectID"),
			Name:               input.Name,
			ImageRef:           input.ImageRef,
			OSType:             input.OSType,
			Format:             input.Format,
			Architecture:       input.Architecture,
			Firmware:           input.Firmware,
			TPMEnabled:         input.TPMEnabled,
			K3sVersion:         input.K3sVersion,
			MinimumCPUs:        input.MinimumCPUs,
			MinimumMemoryBytes: input.MinimumMemoryBytes,
			SourceURL:          input.SourceURL,
			SourceSHA256:       sourceSHA,
		})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "template name already exists in project", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrQuotaExceeded) {
			writeProblem(w, "project template limit reached", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "template catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/templates/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Template catalog.Template `json:"template"`
		}{item})
	}
}

func importProjectTemplate(pc catalog.ProjectCatalog, store TemplateContentStore, recorder catalog.RawTemplateRecorder, maxBytes int64) func(http.ResponseWriter, *http.Request, authn.Principal) {
	inner := importRawTemplate(store, recorder, maxBytes)
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		templateID := r.PathValue("templateID")
		if !catalog.ValidUUID(templateID) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
			return
		}
		owned, err := pc.TemplateOwnedByProject(r.Context(), r.PathValue("projectID"), templateID)
		if err != nil {
			writeProblem(w, "template ownership check failed", http.StatusInternalServerError)
			return
		}
		if !owned {
			writeProblem(w, "project-owned template not found", http.StatusNotFound)
			return
		}
		inner(w, r)
	}
}

func listProjectInstanceTypes(pc catalog.ProjectCatalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := pc.ListProjectVMOfferings(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "instance type catalog unavailable", http.StatusInternalServerError)
			return
		}
		if items == nil {
			items = []catalog.VMOffering{}
		}
		writeJSON(w, http.StatusOK, struct {
			InstanceTypes []catalog.VMOffering `json:"instance_types"`
		}{items})
	}
}

func createProjectInstanceType(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name          string `json:"name"`
			CPUs          int    `json:"cpus"`
			MemoryBytes   int64  `json:"memory_bytes"`
			RootDiskBytes int64  `json:"root_disk_bytes"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.CPUs <= 0 || input.MemoryBytes <= 0 || input.RootDiskBytes <= 0 {
			writeProblem(w, "valid name, cpus, memory_bytes, and root_disk_bytes are required", http.StatusBadRequest)
			return
		}
		item, err := pc.CreateProjectVMOffering(r.Context(), catalog.VMOfferingSpec{
			ProjectID:     r.PathValue("projectID"),
			Name:          input.Name,
			CPUs:          input.CPUs,
			MemoryBytes:   input.MemoryBytes,
			RootDiskBytes: input.RootDiskBytes,
		})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "instance type name already exists in project", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "instance type catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/instance-types/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			InstanceType catalog.VMOffering `json:"instance_type"`
		}{item})
	}
}

func listProjectVMOfferings(pc catalog.ProjectCatalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		projectID := r.PathValue("projectID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/instance-types")
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := pc.ListProjectVMOfferings(r.Context(), projectID)
		if err != nil {
			writeProblem(w, "VM offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Offerings []catalog.VMOffering `json:"offerings"`
		}{items})
	}
}

func createProjectVMOffering(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/instance-types")
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name          string `json:"name"`
			CPUs          int    `json:"cpus"`
			MemoryBytes   int64  `json:"memory_bytes"`
			RootDiskBytes int64  `json:"root_disk_bytes"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.CPUs <= 0 || input.MemoryBytes <= 0 || input.RootDiskBytes <= 0 {
			writeProblem(w, "valid name, cpus, memory_bytes, and root_disk_bytes are required", http.StatusBadRequest)
			return
		}
		item, err := pc.CreateProjectVMOffering(r.Context(), catalog.VMOfferingSpec{
			ProjectID:     projectID,
			Name:          input.Name,
			CPUs:          input.CPUs,
			MemoryBytes:   input.MemoryBytes,
			RootDiskBytes: input.RootDiskBytes,
		})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "VM offering name already exists in project", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VM offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/vm-offerings/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Offering catalog.VMOffering `json:"offering"`
		}{item})
	}
}

func listProjectNetworkProfiles(pc catalog.ProjectCatalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		projectID := r.PathValue("projectID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/networks")
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := pc.ListProjectNetworkOfferings(r.Context(), projectID)
		if err != nil {
			writeProblem(w, "network profile catalog unavailable", http.StatusInternalServerError)
			return
		}
		if items == nil {
			items = []catalog.NetworkOffering{}
		}
		writeJSON(w, http.StatusOK, struct {
			NetworkProfiles []catalog.NetworkOffering `json:"network_profiles"`
		}{items})
	}
}

func createProjectNetworkProfile(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/networks")
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name         string `json:"name"`
			Topology     string `json:"topology"`
			IPv4Enabled  bool   `json:"ipv4_enabled"`
			IPv6Enabled  bool   `json:"ipv6_enabled"`
			DHCP4Enabled bool   `json:"dhcp4_enabled"`
			DHCP6Enabled bool   `json:"dhcp6_enabled"`
			RAEnabled    bool   `json:"ra_enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.Topology != "l2" && input.Topology != "routed" || !input.IPv4Enabled && !input.IPv6Enabled || input.DHCP4Enabled && !input.IPv4Enabled || input.DHCP6Enabled && !input.IPv6Enabled || input.RAEnabled && !input.IPv6Enabled {
			writeProblem(w, "name, topology, and compatible IP-family and DHCP/RA settings are required", http.StatusBadRequest)
			return
		}
		item, err := pc.CreateProjectNetworkOffering(r.Context(), catalog.NetworkOfferingSpec{
			ProjectID:    projectID,
			Name:         input.Name,
			Topology:     input.Topology,
			IPv4Enabled:  input.IPv4Enabled,
			IPv6Enabled:  input.IPv6Enabled,
			DHCP4Enabled: input.DHCP4Enabled,
			DHCP6Enabled: input.DHCP6Enabled,
			RAEnabled:    input.RAEnabled,
		})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "network profile name already exists in project", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "network profile catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/network-profiles/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			NetworkProfile catalog.NetworkOffering `json:"network_profile"`
		}{item})
	}
}

func listProjectNetworkOfferings(pc catalog.ProjectCatalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		projectID := r.PathValue("projectID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/networks")
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := pc.ListProjectNetworkOfferings(r.Context(), projectID)
		if err != nil {
			writeProblem(w, "network offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Offerings []catalog.NetworkOffering `json:"offerings"`
		}{items})
	}
}

func createProjectNetworkOffering(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/networks")
		if pc == nil {
			writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name         string `json:"name"`
			Topology     string `json:"topology"`
			IPv4Enabled  bool   `json:"ipv4_enabled"`
			IPv6Enabled  bool   `json:"ipv6_enabled"`
			DHCP4Enabled bool   `json:"dhcp4_enabled"`
			DHCP6Enabled bool   `json:"dhcp6_enabled"`
			RAEnabled    bool   `json:"ra_enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.Topology != "l2" && input.Topology != "routed" || !input.IPv4Enabled && !input.IPv6Enabled || input.DHCP4Enabled && !input.IPv4Enabled || input.DHCP6Enabled && !input.IPv6Enabled || input.RAEnabled && !input.IPv6Enabled {
			writeProblem(w, "name, topology, and compatible IP-family and DHCP/RA settings are required", http.StatusBadRequest)
			return
		}
		item, err := pc.CreateProjectNetworkOffering(r.Context(), catalog.NetworkOfferingSpec{
			ProjectID:    projectID,
			Name:         input.Name,
			Topology:     input.Topology,
			IPv4Enabled:  input.IPv4Enabled,
			IPv6Enabled:  input.IPv6Enabled,
			DHCP4Enabled: input.DHCP4Enabled,
			DHCP6Enabled: input.DHCP6Enabled,
			RAEnabled:    input.RAEnabled,
		})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "network offering name already exists in project", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "network offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/network-offerings/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Offering catalog.NetworkOffering `json:"offering"`
		}{item})
	}
}

type projectOfferingDeleter interface {
	DeleteProjectVMOffering(context.Context, string, string) error
	DeleteProjectNetworkOffering(context.Context, string, string) error
}

func deleteProjectInstanceType(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		deleter, ok := pc.(projectOfferingDeleter)
		if !ok || deleter == nil {
			writeProblem(w, "project instance type deletion is not configured", http.StatusServiceUnavailable)
			return
		}
		instanceTypeID := r.PathValue("instanceTypeID")
		if !catalog.ValidUUID(instanceTypeID) {
			writeProblem(w, "instanceTypeID must be a UUID", http.StatusBadRequest)
			return
		}
		err := deleter.DeleteProjectVMOffering(r.Context(), r.PathValue("projectID"), instanceTypeID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project instance type not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "project instance type is still referenced by active resources", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid project instance type ID", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "project instance type could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func deleteProjectVMOffering(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		offeringID := r.PathValue("offeringID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/instance-types/"+offeringID)
		deleter, ok := pc.(projectOfferingDeleter)
		if !ok || deleter == nil {
			writeProblem(w, "project offering deletion is not configured", http.StatusServiceUnavailable)
			return
		}
		if !catalog.ValidUUID(offeringID) {
			writeProblem(w, "offeringID must be a UUID", http.StatusBadRequest)
			return
		}
		err := deleter.DeleteProjectVMOffering(r.Context(), projectID, offeringID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project VM offering not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "project VM offering is still referenced by active resources", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid project VM offering ID", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "project VM offering could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func deleteProjectNetworkProfile(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/networks")
		deleter, ok := pc.(projectOfferingDeleter)
		if !ok || deleter == nil {
			writeProblem(w, "project network profile deletion is not configured", http.StatusServiceUnavailable)
			return
		}
		networkProfileID := r.PathValue("networkProfileID")
		if !catalog.ValidUUID(networkProfileID) {
			writeProblem(w, "networkProfileID must be a UUID", http.StatusBadRequest)
			return
		}
		err := deleter.DeleteProjectNetworkOffering(r.Context(), r.PathValue("projectID"), networkProfileID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project network profile not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "project network profile is still referenced by active networks", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid project network profile ID", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "project network profile could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func deleteProjectNetworkOffering(pc catalog.ProjectCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		offeringID := r.PathValue("offeringID")
		writeDeprecatedHeaders(w, "/api/v1/projects/"+projectID+"/networks")
		deleter, ok := pc.(projectOfferingDeleter)
		if !ok || deleter == nil {
			writeProblem(w, "project offering deletion is not configured", http.StatusServiceUnavailable)
			return
		}
		if !catalog.ValidUUID(offeringID) {
			writeProblem(w, "offeringID must be a UUID", http.StatusBadRequest)
			return
		}
		err := deleter.DeleteProjectNetworkOffering(r.Context(), projectID, offeringID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project network offering not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "project network offering is still referenced by active networks", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid project network offering ID", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "project network offering could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
