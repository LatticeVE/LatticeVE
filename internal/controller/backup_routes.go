package controller

import (
	"errors"
	"net/http"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func writeBackupErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid backup specification"), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "backup resource not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrForbidden):
		writeProblem(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, catalog.ErrQuotaExceeded):
		writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project quota exceeded"), http.StatusConflict)
	case errors.Is(err, catalog.ErrUnsupportedFeature):
		writeProblem(w, problemDetail(err, catalog.ErrUnsupportedFeature, "unsupported backup operation"), http.StatusConflict)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, "backup state conflicts with this operation"), http.StatusConflict)
	default:
		writeProblem(w, fallback, http.StatusInternalServerError)
	}
}

func listBackupPolicies(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		projectID := r.PathValue("projectID")
		items, err := store.ListBackupPolicies(r.Context(), projectID)
		if err != nil {
			writeBackupErr(w, err, "failed to list backup policies")
			return
		}
		if items == nil {
			items = []catalog.BackupPolicy{}
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.BackupPolicy) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			BackupPolicies []catalog.BackupPolicy `json:"backup_policies"`
			NextCursor     string                 `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func getBackupPolicy(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		item, err := store.GetBackupPolicy(r.Context(), r.PathValue("projectID"), r.PathValue("policyID"))
		if err != nil {
			writeBackupErr(w, err, "failed to load backup policy")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			BackupPolicy catalog.BackupPolicy `json:"backup_policy"`
		}{item})
	}
}

func createBackupPolicy(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var in struct {
			Name            string `json:"name"`
			SourceType      string `json:"source_type"`
			SourceID        string `json:"source_id"`
			BackupTargetID  string `json:"backup_target_id"`
			IntervalMinutes int    `json:"interval_minutes"`
			RetentionCount  int    `json:"retention_count"`
			RetentionDays   int    `json:"retention_days"`
			Quiesce         bool   `json:"quiesce"`
			Enabled         *bool  `json:"enabled"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		if in.RetentionCount == 0 {
			in.RetentionCount = 7
		}
		item, err := store.CreateBackupPolicy(r.Context(), catalog.BackupPolicySpec{
			ProjectID:       r.PathValue("projectID"),
			Name:            in.Name,
			SourceType:      in.SourceType,
			SourceID:        in.SourceID,
			BackupTargetID:  in.BackupTargetID,
			IntervalMinutes: in.IntervalMinutes,
			RetentionCount:  in.RetentionCount,
			RetentionDays:   in.RetentionDays,
			Quiesce:         in.Quiesce,
			Enabled:         in.Enabled,
		})
		if err != nil {
			writeBackupErr(w, err, "failed to create backup policy")
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			BackupPolicy catalog.BackupPolicy `json:"backup_policy"`
		}{item})
	}
}

func updateBackupPolicy(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var in struct {
			Name            *string `json:"name"`
			BackupTargetID  *string `json:"backup_target_id"`
			IntervalMinutes *int    `json:"interval_minutes"`
			RetentionCount  *int    `json:"retention_count"`
			RetentionDays   *int    `json:"retention_days"`
			Quiesce         *bool   `json:"quiesce"`
			Enabled         *bool   `json:"enabled"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		item, err := store.UpdateBackupPolicy(r.Context(), r.PathValue("projectID"), r.PathValue("policyID"), catalog.BackupPolicyUpdateSpec{
			Name:            in.Name,
			BackupTargetID:  in.BackupTargetID,
			IntervalMinutes: in.IntervalMinutes,
			RetentionCount:  in.RetentionCount,
			RetentionDays:   in.RetentionDays,
			Quiesce:         in.Quiesce,
			Enabled:         in.Enabled,
		})
		if err != nil {
			writeBackupErr(w, err, "failed to update backup policy")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			BackupPolicy catalog.BackupPolicy `json:"backup_policy"`
		}{item})
	}
}

func deleteBackupPolicy(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeleteBackupPolicy(r.Context(), r.PathValue("projectID"), r.PathValue("policyID")); err != nil {
			writeBackupErr(w, err, "failed to delete backup policy")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func runBackupPolicyNow(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		item, err := store.RunBackupPolicyNow(r.Context(), catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type}, r.PathValue("projectID"), r.PathValue("policyID"))
		if err != nil {
			writeBackupErr(w, err, "failed to run backup policy")
			return
		}
		status := http.StatusAccepted
		if item.State == "ready" {
			status = http.StatusCreated
		}
		writeJSON(w, status, struct {
			Backup catalog.Backup `json:"backup"`
		}{item})
	}
}

func listBackups(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := store.ListBackups(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeBackupErr(w, err, "failed to list backups")
			return
		}
		if items == nil {
			items = []catalog.Backup{}
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.Backup) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Backups    []catalog.Backup `json:"backups"`
			NextCursor string           `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func getBackup(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		item, err := store.GetBackup(r.Context(), r.PathValue("projectID"), r.PathValue("backupID"))
		if err != nil {
			writeBackupErr(w, err, "failed to load backup")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Backup catalog.Backup `json:"backup"`
		}{item})
	}
}

func createBackup(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		var in struct {
			Name           string `json:"name"`
			BackupTargetID string `json:"backup_target_id"`
			SourceType     string `json:"source_type"`
			SourceID       string `json:"source_id"`
			Quiesce        bool   `json:"quiesce"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		item, err := store.CreateBackup(r.Context(), catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type}, catalog.BackupCreateSpec{
			ProjectID:      r.PathValue("projectID"),
			BackupTargetID: in.BackupTargetID,
			SourceType:     in.SourceType,
			SourceID:       in.SourceID,
			Name:           in.Name,
			Quiesce:        in.Quiesce,
		})
		if err != nil {
			writeBackupErr(w, err, "failed to create backup")
			return
		}
		status := http.StatusAccepted
		if item.State == "ready" {
			status = http.StatusCreated
		}
		writeJSON(w, status, struct {
			Backup catalog.Backup `json:"backup"`
		}{item})
	}
}

func restoreBackup(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		var in struct {
			Name           string `json:"name"`
			ZoneID         string `json:"zone_id"`
			HostID         string `json:"host_id"`
			StoragePoolID  string `json:"storage_pool_id"`
			NetworkID      string `json:"network_id"`
			OfferingID     string `json:"offering_id"`
			InstanceTypeID string `json:"instance_type_id"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		resolvedOffering, err := resolveOfferingIDAlias(in.OfferingID, in.InstanceTypeID, "offering_id", "instance_type_id")
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		in.OfferingID = resolvedOffering
		res, err := store.RestoreBackup(r.Context(), catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type}, catalog.BackupRestoreSpec{
			ProjectID:     r.PathValue("projectID"),
			BackupID:      r.PathValue("backupID"),
			Name:          in.Name,
			ZoneID:        in.ZoneID,
			HostID:        in.HostID,
			StoragePoolID: in.StoragePoolID,
			NetworkID:     in.NetworkID,
			OfferingID:    in.OfferingID,
		})
		if err != nil {
			writeBackupErr(w, err, "failed to restore backup")
			return
		}
		writeJSON(w, http.StatusAccepted, res)
	}
}

func deleteBackup(store catalog.Backups) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		item, err := store.DeleteBackup(r.Context(), catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type}, r.PathValue("projectID"), r.PathValue("backupID"))
		if err != nil {
			writeBackupErr(w, err, "failed to delete backup")
			return
		}
		status := http.StatusAccepted
		if item.State == "deleted" {
			status = http.StatusOK
		}
		writeJSON(w, status, struct {
			Backup catalog.Backup `json:"backup"`
		}{item})
	}
}
