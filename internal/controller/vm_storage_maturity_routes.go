package controller

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func writeMaturityErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, "invalid request specification", http.StatusBadRequest)
	case errors.Is(err, catalog.ErrForbidden):
		writeProblem(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, "resource not found", http.StatusNotFound)
	case errors.Is(err, catalog.ErrQuotaExceeded):
		writeProblem(w, "project quota exceeded", http.StatusConflict)
	case errors.Is(err, catalog.ErrOfferingUnavailable):
		writeProblem(w, "VM offering does not meet snapshot requirements", http.StatusUnprocessableEntity)
	case errors.Is(err, catalog.ErrUnsupportedFeature):
		writeProblem(w, "operation is not supported for this VM runtime or state", http.StatusConflict)
	case errors.Is(err, catalog.ErrInvalidState), errors.Is(err, catalog.ErrConflict):
		writeProblem(w, "resource state or placement conflicts with this operation", http.StatusConflict)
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
		if !catalog.ValidUUID(input.TargetHostID) || (input.Mode != "" && input.Mode != "auto" && input.Mode != "cold" && input.Mode != "live") {
			writeProblem(w, "invalid target_host_id or migration mode", http.StatusBadRequest)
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
			NetworkID         string   `json:"network_id"`
			SSHAuthorizedKeys []string `json:"ssh_authorized_keys"`
			SSHKeyIDs         []string `json:"ssh_key_ids"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok || (input.OfferingID != "" && !catalog.ValidUUID(input.OfferingID)) ||
			(input.NetworkID != "" && !catalog.ValidUUID(input.NetworkID)) ||
			len(input.SSHAuthorizedKeys) > 16 || len(input.SSHKeyIDs) > 16 {
			writeProblem(w, "invalid clone VM specification", http.StatusBadRequest)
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

func listSnapshotPolicies(store catalog.VMStorageMaturityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "snapshot policies are not configured", http.StatusServiceUnavailable)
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
		writeJSON(w, http.StatusOK, struct {
			Policies []catalog.SnapshotPolicy `json:"policies"`
		}{items})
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
		if !ok || (targetType != "vm" && targetType != "volume") || !catalog.ValidUUID(input.TargetID) ||
			input.IntervalMinutes < 15 || input.IntervalMinutes > 43200 ||
			input.RetentionCount < 1 || input.RetentionCount > 100 ||
			input.RetentionDays < 0 || input.RetentionDays > 3650 {
			writeProblem(w, "invalid snapshot policy specification", http.StatusBadRequest)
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
