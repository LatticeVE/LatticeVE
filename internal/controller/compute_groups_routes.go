package controller

import (
	"errors"
	"net/http"
	"strings"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/templates"
)

func writeComputeGroupErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid compute group specification"), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "compute group or target resource not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrOfferingUnavailable):
		writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "instance type does not meet template requirements"), http.StatusUnprocessableEntity)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, "compute group conflicts with existing state"), http.StatusConflict)
	default:
		writeProblem(w, fallback, http.StatusInternalServerError)
	}
}

func listInstanceGroups(store catalog.ComputeGroupsStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListInstanceGroups(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeComputeGroupErr(w, err, "instance groups unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			InstanceGroups []catalog.InstanceGroup `json:"instance_groups"`
		}{items})
	}
}

func createInstanceGroup(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid instance group name is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateInstanceGroup(r.Context(), catalog.InstanceGroupSpec{
			ProjectID:   r.PathValue("projectID"),
			Name:        name,
			Description: input.Description,
		})
		if err != nil {
			writeComputeGroupErr(w, err, "instance group could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/instance-groups/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			InstanceGroup catalog.InstanceGroup `json:"instance_group"`
		}{item})
	}
}

func addInstanceGroupVM(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			VMID string `json:"vm_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if err := store.AddInstanceGroupVM(r.Context(), r.PathValue("projectID"), r.PathValue("groupID"), input.VMID); err != nil {
			writeComputeGroupErr(w, err, "instance could not be added to group")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func removeInstanceGroupVM(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.RemoveInstanceGroupVM(r.Context(), r.PathValue("projectID"), r.PathValue("groupID"), r.PathValue("vmID")); err != nil {
			writeComputeGroupErr(w, err, "instance could not be removed from group")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func deleteInstanceGroup(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeleteInstanceGroup(r.Context(), r.PathValue("projectID"), r.PathValue("groupID")); err != nil {
			writeComputeGroupErr(w, err, "instance group could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listAffinityGroups(store catalog.ComputeGroupsStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListAffinityGroups(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeComputeGroupErr(w, err, "affinity groups unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			AffinityGroups []catalog.AffinityGroup `json:"affinity_groups"`
		}{items})
	}
}

func createAffinityGroup(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			Description string `json:"description"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid affinity group name is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateAffinityGroup(r.Context(), catalog.AffinityGroupSpec{
			ProjectID:   r.PathValue("projectID"),
			Name:        name,
			Type:        input.Type,
			Description: input.Description,
		})
		if err != nil {
			writeComputeGroupErr(w, err, "affinity group could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/affinity-groups/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			AffinityGroup catalog.AffinityGroup `json:"affinity_group"`
		}{item})
	}
}

func addAffinityGroupVM(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			VMID string `json:"vm_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if err := store.AddAffinityGroupVM(r.Context(), r.PathValue("projectID"), r.PathValue("groupID"), input.VMID); err != nil {
			writeComputeGroupErr(w, err, "instance could not be added to affinity group")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func removeAffinityGroupVM(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.RemoveAffinityGroupVM(r.Context(), r.PathValue("projectID"), r.PathValue("groupID"), r.PathValue("vmID")); err != nil {
			writeComputeGroupErr(w, err, "instance could not be removed from affinity group")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func deleteAffinityGroup(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeleteAffinityGroup(r.Context(), r.PathValue("projectID"), r.PathValue("groupID")); err != nil {
			writeComputeGroupErr(w, err, "affinity group could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listAutoScaleGroups(store catalog.ComputeGroupsStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListAutoScaleGroups(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeComputeGroupErr(w, err, "autoscale groups unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			AutoScaleGroups []catalog.AutoScaleGroup `json:"autoscale_groups"`
		}{items})
	}
}

func createAutoScaleGroup(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			Name                string `json:"name"`
			TemplateID          string `json:"template_id"`
			OfferingID          string `json:"offering_id"`
			InstanceTypeID      string `json:"instance_type_id"`
			NetworkID           string `json:"network_id"`
			StoragePoolID       string `json:"storage_pool_id"`
			MinMembers          int    `json:"min_members"`
			MaxMembers          int    `json:"max_members"`
			DesiredMembers      int    `json:"desired_members"`
			CooldownSeconds     int    `json:"cooldown_seconds"`
			ScaleUpCPUPercent   int    `json:"scale_up_cpu_percent"`
			ScaleDownCPUPercent int    `json:"scale_down_cpu_percent"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		resolvedOffering, err := resolveOfferingIDAlias(input.OfferingID, input.InstanceTypeID, "offering_id", "instance_type_id")
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		input.OfferingID = resolvedOffering
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid autoscale group name is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateAutoScaleGroup(r.Context(), catalog.AutoScaleGroupSpec{
			ProjectID:           r.PathValue("projectID"),
			Name:                name,
			TemplateID:          input.TemplateID,
			OfferingID:          input.OfferingID,
			NetworkID:           input.NetworkID,
			StoragePoolID:       input.StoragePoolID,
			MinMembers:          input.MinMembers,
			MaxMembers:          input.MaxMembers,
			DesiredMembers:      input.DesiredMembers,
			CooldownSeconds:     input.CooldownSeconds,
			ScaleUpCPUPercent:   input.ScaleUpCPUPercent,
			ScaleDownCPUPercent: input.ScaleDownCPUPercent,
		})
		if err != nil {
			writeComputeGroupErr(w, err, "autoscale group could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/autoscale-groups/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			AutoScaleGroup catalog.AutoScaleGroup `json:"autoscale_group"`
		}{item})
	}
}

func scaleAutoScaleGroup(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			MinMembers     *int   `json:"min_members"`
			MaxMembers     *int   `json:"max_members"`
			DesiredMembers *int   `json:"desired_members"`
			State          string `json:"state"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := store.ScaleAutoScaleGroup(r.Context(), r.PathValue("projectID"), r.PathValue("groupID"), catalog.AutoScaleUpdateSpec{
			MinMembers:     input.MinMembers,
			MaxMembers:     input.MaxMembers,
			DesiredMembers: input.DesiredMembers,
			State:          input.State,
		})
		if err != nil {
			writeComputeGroupErr(w, err, "autoscale group could not be scaled")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			AutoScaleGroup catalog.AutoScaleGroup `json:"autoscale_group"`
		}{item})
	}
}

func deleteAutoScaleGroup(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeleteAutoScaleGroup(r.Context(), r.PathValue("projectID"), r.PathValue("groupID")); err != nil {
			writeComputeGroupErr(w, err, "autoscale group could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listISOs(store catalog.ComputeGroupsStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := store.ListISOs(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeComputeGroupErr(w, err, "ISO catalog unavailable")
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.ISO) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			ISOs       []catalog.ISO `json:"isos"`
			NextCursor string        `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createISO(store catalog.ComputeGroupsStore, contentStoreConfigured bool) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			Name          string `json:"name"`
			URL           string `json:"url"`
			SourceURL     string `json:"source_url"`
			SourceSHA256  string `json:"source_sha256"`
			OSType        string `json:"os_type"`
			Architecture  string `json:"architecture"`
			Firmware      string `json:"firmware"`
			TPMEnabled    bool   `json:"tpm_enabled"`
			Bootable      *bool  `json:"bootable"`
			SizeBytes     int64  `json:"size_bytes"`
			UploadPending bool   `json:"upload_pending"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid ISO name is required", http.StatusBadRequest)
			return
		}
		input.URL = strings.TrimSpace(input.URL)
		input.SourceURL = strings.TrimSpace(input.SourceURL)
		input.SourceSHA256 = strings.TrimSpace(input.SourceSHA256)
		if input.SourceURL != "" {
			if !contentStoreConfigured {
				writeProblem(w, "secondary storage is not configured for ISO imports", http.StatusServiceUnavailable)
				return
			}
			if _, err := templates.ValidateSourceURL(input.SourceURL); err != nil {
				writeProblem(w, "source_url must be a public HTTPS URL", http.StatusBadRequest)
				return
			}
		}
		sha, okSHA := templates.ValidSourceSHA256(input.SourceSHA256)
		if !okSHA {
			writeProblem(w, "source_sha256 must be a 64-character hex string", http.StatusBadRequest)
			return
		}
		uploadPending := input.UploadPending || (input.URL == "" && input.SourceURL == "")
		if uploadPending && !contentStoreConfigured {
			writeProblem(w, "secondary storage is not configured for ISO uploads", http.StatusServiceUnavailable)
			return
		}
		item, err := store.CreateISO(r.Context(), catalog.ISOSpec{
			ProjectID:     r.PathValue("projectID"),
			Name:          name,
			URL:           input.URL,
			SourceURL:     input.SourceURL,
			SourceSHA256:  sha,
			OSType:        input.OSType,
			Architecture:  input.Architecture,
			Firmware:      strings.ToLower(strings.TrimSpace(input.Firmware)),
			TPMEnabled:    input.TPMEnabled,
			Bootable:      input.Bootable,
			SizeBytes:     input.SizeBytes,
			UploadPending: uploadPending,
		})
		if err != nil {
			writeComputeGroupErr(w, err, "ISO could not be registered")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/isos/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			ISO catalog.ISO `json:"iso"`
		}{item})
	}
}

func attachISO(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			VMID string `json:"vm_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := store.AttachISO(r.Context(), r.PathValue("projectID"), r.PathValue("isoID"), input.VMID)
		if err != nil {
			writeComputeGroupErr(w, err, "ISO could not be attached")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			ISO catalog.ISO `json:"iso"`
		}{item})
	}
}

func detachISO(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		item, err := store.DetachISO(r.Context(), r.PathValue("projectID"), r.PathValue("isoID"))
		if err != nil {
			writeComputeGroupErr(w, err, "ISO could not be detached")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			ISO catalog.ISO `json:"iso"`
		}{item})
	}
}

func deleteISO(store catalog.ComputeGroupsStore, contentStore TemplateContentStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		isoID := r.PathValue("isoID")
		if err := store.DeleteISO(r.Context(), r.PathValue("projectID"), isoID); err != nil {
			writeComputeGroupErr(w, err, "ISO could not be deleted")
			return
		}
		if isoStore, ok := contentStore.(templates.ISOStore); ok && isoStore != nil {
			_ = isoStore.DeleteISO(isoID)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
