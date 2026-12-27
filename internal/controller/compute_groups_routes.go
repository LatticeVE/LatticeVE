package controller

import (
	"errors"
	"net/http"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func writeComputeGroupErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, "invalid compute group specification", http.StatusBadRequest)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, "compute group or target resource not found", http.StatusNotFound)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, "compute group conflicts with existing state", http.StatusConflict)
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
		items, err := store.ListISOs(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeComputeGroupErr(w, err, "ISO catalog unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			ISOs []catalog.ISO `json:"isos"`
		}{items})
	}
}

func createISO(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			Name      string `json:"name"`
			URL       string `json:"url"`
			OSType    string `json:"os_type"`
			Bootable  *bool  `json:"bootable"`
			SizeBytes int64  `json:"size_bytes"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid ISO name is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateISO(r.Context(), catalog.ISOSpec{
			ProjectID: r.PathValue("projectID"),
			Name:      name,
			URL:       input.URL,
			OSType:    input.OSType,
			Bootable:  input.Bootable,
			SizeBytes: input.SizeBytes,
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

func deleteISO(store catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeleteISO(r.Context(), r.PathValue("projectID"), r.PathValue("isoID")); err != nil {
			writeComputeGroupErr(w, err, "ISO could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
