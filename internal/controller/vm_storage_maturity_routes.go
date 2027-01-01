package controller

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type vmCloner interface {
	CloneVM(ctx context.Context, actor catalog.Principal, spec catalog.VMCloneSpec) (catalog.VM, error)
}

func writeMaturityErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid request specification"), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrForbidden):
		writeProblem(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "resource not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrQuotaExceeded):
		writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project quota exceeded"), http.StatusConflict)
	case errors.Is(err, catalog.ErrOfferingUnavailable):
		writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "instance type does not meet snapshot requirements"), http.StatusUnprocessableEntity)
	case errors.Is(err, catalog.ErrUnsupportedFeature):
		writeProblem(w, problemDetail(err, catalog.ErrUnsupportedFeature, "operation is not supported for this VM runtime or state"), http.StatusConflict)
	case errors.Is(err, catalog.ErrInvalidState):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidState, "resource state does not permit this operation"), http.StatusConflict)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, "resource state or placement conflicts with this operation"), http.StatusConflict)
	default:
		writeProblem(w, fallback, http.StatusInternalServerError)
	}
}

func migrateVM(store catalog.VMStorageMaturityStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if store == nil {
			writeProblem(w, "VM migration is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
			writeProblem(w, "projectID and vmID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			TargetHostID string `json:"target_host_id"`
			Mode         string `json:"mode"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.TargetHostID = strings.TrimSpace(input.TargetHostID)
		input.Mode = strings.ToLower(strings.TrimSpace(input.Mode))
		if !catalog.ValidUUID(input.TargetHostID) {
			writeProblem(w, "target_host_id must be a valid UUID", http.StatusBadRequest)
			return
		}
		if input.Mode != "" && input.Mode != "auto" && input.Mode != "cold" && input.Mode != "live" {
			writeProblem(w, "mode must be auto, cold, or live", http.StatusBadRequest)
			return
		}
		vm, mig, err := store.MigrateVM(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			catalog.VMMigrateSpec{
				ProjectID:    projectID,
				VMID:         vmID,
				TargetHostID: input.TargetHostID,
				Mode:         input.Mode,
			})
		if err != nil {
			writeMaturityErr(w, err, "VM migration failed")
			return
		}
		status := http.StatusOK
		if mig.State == "migrating" {
			status = http.StatusAccepted
		}
		writeJSON(w, status, struct {
			VM        catalog.VM          `json:"vm"`
			Migration catalog.VMMigration `json:"migration"`
		}{vm, mig})
	}
}

func listVMMigrations(store catalog.VMStorageMaturityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "VM migration is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
			writeProblem(w, "projectID and vmID must be UUIDs", http.StatusBadRequest)
			return
		}
		items, err := store.ListVMMigrations(r.Context(), projectID, vmID)
		if err != nil {
			writeMaturityErr(w, err, "failed to list VM migrations")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Migrations []catalog.VMMigration `json:"migrations"`
		}{items})
	}
}

func cloneVMFromSnapshot(store catalog.VMStorageMaturityStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if store == nil {
			writeProblem(w, "VM snapshot clone is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		snapshotID := r.PathValue("snapshotID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
			writeProblem(w, "projectID and snapshotID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			Name              string   `json:"name"`
			OfferingID        string   `json:"offering_id"`
			InstanceTypeID    string   `json:"instance_type_id"`
			NetworkID         string   `json:"network_id"`
			SSHAuthorizedKeys []string `json:"ssh_authorized_keys"`
			SSHKeyIDs         []string `json:"ssh_key_ids"`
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
		switch {
		case !ok:
			writeProblem(w, "name must be 1-128 non-control characters", http.StatusBadRequest)
			return
		case input.OfferingID != "" && !catalog.ValidUUID(input.OfferingID):
			writeProblem(w, "offering_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.NetworkID != "" && !catalog.ValidUUID(input.NetworkID):
			writeProblem(w, "network_id must be a valid UUID", http.StatusBadRequest)
			return
		case len(input.SSHAuthorizedKeys) > 16:
			writeProblem(w, "ssh_authorized_keys cannot exceed 16 entries", http.StatusBadRequest)
			return
		case len(input.SSHKeyIDs) > 16:
			writeProblem(w, "ssh_key_ids cannot exceed 16 entries", http.StatusBadRequest)
			return
		}
		for _, id := range input.SSHKeyIDs {
			if !catalog.ValidUUID(id) {
				writeProblem(w, "ssh_key_ids must contain valid UUIDs", http.StatusBadRequest)
				return
			}
		}
		for _, key := range input.SSHAuthorizedKeys {
			if strings.TrimSpace(key) == "" || len(key) > 2048 || !utf8.ValidString(key) || strings.ContainsAny(key, "\r\n\x00") {
				writeProblem(w, "invalid SSH authorized key", http.StatusBadRequest)
				return
			}
		}
		vm, err := store.CloneVMFromSnapshot(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			catalog.VMCloneFromSnapshotSpec{
				ProjectID:         projectID,
				SnapshotID:        snapshotID,
				Name:              name,
				OfferingID:        strings.TrimSpace(input.OfferingID),
				NetworkID:         strings.TrimSpace(input.NetworkID),
				SSHAuthorizedKeys: input.SSHAuthorizedKeys,
				SSHKeyIDs:         input.SSHKeyIDs,
			})
		if err != nil {
			writeMaturityErr(w, err, "VM clone from snapshot failed")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+vm.ProjectID+"/vms/"+vm.ID)
		writeJSON(w, http.StatusCreated, struct {
			VM catalog.VM `json:"vm"`
		}{vm})
	}
}

func cloneVM(store any) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		cloner, ok := store.(vmCloner)
		if !ok || cloner == nil {
			writeProblem(w, "VM cloning is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(vmID) {
			writeProblem(w, "projectID and vmID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			Name              string   `json:"name"`
			OfferingID        string   `json:"offering_id"`
			InstanceTypeID    string   `json:"instance_type_id"`
			NetworkID         string   `json:"network_id"`
			SSHAuthorizedKeys []string `json:"ssh_authorized_keys"`
			SSHKeyIDs         []string `json:"ssh_key_ids"`
			IncludeVolumes    bool     `json:"include_volumes"`
			Quiesce           bool     `json:"quiesce"`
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
		switch {
		case !ok:
			writeProblem(w, "name must be 1-128 non-control characters", http.StatusBadRequest)
			return
		case input.OfferingID != "" && !catalog.ValidUUID(input.OfferingID):
			writeProblem(w, "offering_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.NetworkID != "" && !catalog.ValidUUID(input.NetworkID):
			writeProblem(w, "network_id must be a valid UUID", http.StatusBadRequest)
			return
		case len(input.SSHAuthorizedKeys) > 16:
			writeProblem(w, "ssh_authorized_keys cannot exceed 16 entries", http.StatusBadRequest)
			return
		case len(input.SSHKeyIDs) > 16:
			writeProblem(w, "ssh_key_ids cannot exceed 16 entries", http.StatusBadRequest)
			return
		}
		for _, id := range input.SSHKeyIDs {
			if !catalog.ValidUUID(id) {
				writeProblem(w, "ssh_key_ids must contain valid UUIDs", http.StatusBadRequest)
				return
			}
		}
		for _, key := range input.SSHAuthorizedKeys {
			if strings.TrimSpace(key) == "" || len(key) > 2048 || !utf8.ValidString(key) || strings.ContainsAny(key, "\r\n\x00") {
				writeProblem(w, "invalid SSH authorized key", http.StatusBadRequest)
				return
			}
		}
		vm, err := cloner.CloneVM(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			catalog.VMCloneSpec{
				ProjectID:         projectID,
				SourceVMID:        vmID,
				Name:              name,
				OfferingID:        strings.TrimSpace(input.OfferingID),
				NetworkID:         strings.TrimSpace(input.NetworkID),
				SSHAuthorizedKeys: input.SSHAuthorizedKeys,
				SSHKeyIDs:         input.SSHKeyIDs,
				IncludeVolumes:    input.IncludeVolumes,
				Quiesce:           input.Quiesce,
			})
		if err != nil {
			writeMaturityErr(w, err, "VM clone failed")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+vm.ProjectID+"/vms/"+vm.ID)
		writeJSON(w, http.StatusCreated, struct {
			VM catalog.VM `json:"vm"`
		}{vm})
	}
}

func listSnapshotPolicies(store catalog.VMStorageMaturityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "snapshot policies are not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		projectID := r.PathValue("projectID")
		if !catalog.ValidUUID(projectID) {
			writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
			return
		}
		items, err := store.ListSnapshotPolicies(r.Context(), projectID)
		if err != nil {
			writeMaturityErr(w, err, "failed to list snapshot policies")
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.SnapshotPolicy) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Policies   []catalog.SnapshotPolicy `json:"policies"`
			NextCursor string                   `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createSnapshotPolicy(store catalog.VMStorageMaturityStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if store == nil {
			writeProblem(w, "snapshot policies are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		if !catalog.ValidUUID(projectID) {
			writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			Name            string `json:"name"`
			TargetType      string `json:"target_type"`
			TargetID        string `json:"target_id"`
			IntervalMinutes int    `json:"interval_minutes"`
			RetentionCount  int    `json:"retention_count"`
			RetentionDays   int    `json:"retention_days"`
			Quiesce         bool   `json:"quiesce"`
			Enabled         *bool  `json:"enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		targetType := strings.ToLower(strings.TrimSpace(input.TargetType))
		switch {
		case !ok:
			writeProblem(w, "name must be 1-128 non-control characters", http.StatusBadRequest)
			return
		case targetType != "vm" && targetType != "volume":
			writeProblem(w, "target_type must be vm or volume", http.StatusBadRequest)
			return
		case !catalog.ValidUUID(input.TargetID):
			writeProblem(w, "target_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.IntervalMinutes < 15 || input.IntervalMinutes > 43200:
			writeProblem(w, "interval_minutes must be between 15 and 43200", http.StatusBadRequest)
			return
		case input.RetentionCount < 1 || input.RetentionCount > 100:
			writeProblem(w, "retention_count must be between 1 and 100", http.StatusBadRequest)
			return
		case input.RetentionDays < 0 || input.RetentionDays > 3650:
			writeProblem(w, "retention_days must be between 0 and 3650", http.StatusBadRequest)
			return
		}
		item, err := store.CreateSnapshotPolicy(r.Context(), catalog.SnapshotPolicySpec{
			ProjectID:       projectID,
			Name:            name,
			TargetType:      targetType,
			TargetID:        input.TargetID,
			IntervalMinutes: input.IntervalMinutes,
			RetentionCount:  input.RetentionCount,
			RetentionDays:   input.RetentionDays,
			Quiesce:         input.Quiesce,
			Enabled:         input.Enabled,
		})
		if err != nil {
			writeMaturityErr(w, err, "failed to create snapshot policy")
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Policy catalog.SnapshotPolicy `json:"policy"`
		}{item})
	}
}

func updateSnapshotPolicy(store catalog.VMStorageMaturityStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if store == nil {
			writeProblem(w, "snapshot policies are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		policyID := r.PathValue("policyID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
			writeProblem(w, "projectID and policyID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			Name            *string `json:"name"`
			IntervalMinutes *int    `json:"interval_minutes"`
			RetentionCount  *int    `json:"retention_count"`
			RetentionDays   *int    `json:"retention_days"`
			Quiesce         *bool   `json:"quiesce"`
			Enabled         *bool   `json:"enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := store.UpdateSnapshotPolicy(r.Context(), projectID, policyID, catalog.SnapshotPolicyUpdateSpec{
			Name:            input.Name,
			IntervalMinutes: input.IntervalMinutes,
			RetentionCount:  input.RetentionCount,
			RetentionDays:   input.RetentionDays,
			Quiesce:         input.Quiesce,
			Enabled:         input.Enabled,
		})
		if err != nil {
			writeMaturityErr(w, err, "failed to update snapshot policy")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Policy catalog.SnapshotPolicy `json:"policy"`
		}{item})
	}
}

func deleteSnapshotPolicy(store catalog.VMStorageMaturityStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if store == nil {
			writeProblem(w, "snapshot policies are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		policyID := r.PathValue("policyID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
			writeProblem(w, "projectID and policyID must be UUIDs", http.StatusBadRequest)
			return
		}
		if err := store.DeleteSnapshotPolicy(r.Context(), projectID, policyID); err != nil {
			writeMaturityErr(w, err, "failed to delete snapshot policy")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func runSnapshotPolicyNow(store catalog.VMStorageMaturityStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if store == nil {
			writeProblem(w, "snapshot policies are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		policyID := r.PathValue("policyID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(policyID) {
			writeProblem(w, "projectID and policyID must be UUIDs", http.StatusBadRequest)
			return
		}
		item, err := store.RunSnapshotPolicyNow(r.Context(), projectID, policyID)
		if err != nil {
			writeMaturityErr(w, err, "failed to execute snapshot policy")
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			Policy catalog.SnapshotPolicy `json:"policy"`
		}{item})
	}
}
