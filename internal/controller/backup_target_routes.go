package controller

import (
	"context"
	"errors"
	"net/http"

	"github.com/latticeve/latticeve/internal/catalog"
)

func listBackupTargets(store catalog.BackupTargets) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "backup targets are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := store.ListBackupTargets(r.Context())
		if err != nil {
			writeProblem(w, "failed to list backup targets", http.StatusInternalServerError)
			return
		}
		if items == nil {
			items = []catalog.BackupTarget{}
		}
		writeJSON(w, http.StatusOK, struct {
			BackupTargets []catalog.BackupTarget `json:"backup_targets"`
		}{items})
	}
}

func getBackupTarget(store catalog.BackupTargets) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "backup targets are not configured", http.StatusServiceUnavailable)
			return
		}
		targetID := r.PathValue("targetID")
		if !catalog.ValidUUID(targetID) {
			writeProblem(w, "targetID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := store.GetBackupTarget(r.Context(), targetID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "backup target not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "failed to load backup target", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			BackupTarget catalog.BackupTarget `json:"backup_target"`
		}{item})
	}
}

func createBackupTarget(store catalog.BackupTargets) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "backup targets are not configured", http.StatusServiceUnavailable)
			return
		}
		var in struct {
			Name                 string `json:"name"`
			Description          string `json:"description"`
			Kind                 string `json:"kind"`
			Enabled              *bool  `json:"enabled"`
			IsDefault            bool   `json:"is_default"`
			S3Endpoint           string `json:"s3_endpoint"`
			S3Region             string `json:"s3_region"`
			S3Bucket             string `json:"s3_bucket"`
			S3Prefix             string `json:"s3_prefix"`
			S3AccessKeyID        string `json:"s3_access_key_id"`
			S3SecretAccessKey    string `json:"s3_secret_access_key"`
			S3ForcePathStyle     *bool  `json:"s3_force_path_style"`
			S3InsecureSkipVerify bool   `json:"s3_insecure_skip_verify"`
			S3CACertPEM          string `json:"s3_ca_cert_pem"`
			NFSServer            string `json:"nfs_server"`
			NFSExportPath        string `json:"nfs_export_path"`
			NFSMountOptions      string `json:"nfs_mount_options"`
			NFSLocalPath         string `json:"nfs_local_path"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		item, err := store.CreateBackupTarget(r.Context(), catalog.BackupTargetSpec{
			Name:                 in.Name,
			Description:          in.Description,
			Kind:                 in.Kind,
			Enabled:              in.Enabled,
			IsDefault:            in.IsDefault,
			S3Endpoint:           in.S3Endpoint,
			S3Region:             in.S3Region,
			S3Bucket:             in.S3Bucket,
			S3Prefix:             in.S3Prefix,
			S3AccessKeyID:        in.S3AccessKeyID,
			S3SecretAccessKey:    in.S3SecretAccessKey,
			S3ForcePathStyle:     in.S3ForcePathStyle,
			S3InsecureSkipVerify: in.S3InsecureSkipVerify,
			S3CACertPEM:          in.S3CACertPEM,
			NFSServer:            in.NFSServer,
			NFSExportPath:        in.NFSExportPath,
			NFSMountOptions:      in.NFSMountOptions,
			NFSLocalPath:         in.NFSLocalPath,
		})
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid backup target specification"), http.StatusBadRequest)
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "backup target name already exists"), http.StatusConflict)
		case errors.Is(err, catalog.ErrSecretKeyMissing):
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt backup target secrets", http.StatusServiceUnavailable)
		case err != nil:
			writeProblem(w, "failed to create backup target", http.StatusInternalServerError)
		default:
			writeJSON(w, http.StatusCreated, struct {
				BackupTarget catalog.BackupTarget `json:"backup_target"`
			}{item})
		}
	}
}

func updateBackupTarget(store catalog.BackupTargets) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "backup targets are not configured", http.StatusServiceUnavailable)
			return
		}
		targetID := r.PathValue("targetID")
		if !catalog.ValidUUID(targetID) {
			writeProblem(w, "targetID must be a UUID", http.StatusBadRequest)
			return
		}
		var in struct {
			Name                 *string `json:"name"`
			Description          *string `json:"description"`
			Enabled              *bool   `json:"enabled"`
			IsDefault            *bool   `json:"is_default"`
			S3Endpoint           *string `json:"s3_endpoint"`
			S3Region             *string `json:"s3_region"`
			S3Bucket             *string `json:"s3_bucket"`
			S3Prefix             *string `json:"s3_prefix"`
			S3AccessKeyID        *string `json:"s3_access_key_id"`
			S3SecretAccessKey    *string `json:"s3_secret_access_key"`
			S3ForcePathStyle     *bool   `json:"s3_force_path_style"`
			S3InsecureSkipVerify *bool   `json:"s3_insecure_skip_verify"`
			S3CACertPEM          *string `json:"s3_ca_cert_pem"`
			NFSServer            *string `json:"nfs_server"`
			NFSExportPath        *string `json:"nfs_export_path"`
			NFSMountOptions      *string `json:"nfs_mount_options"`
			NFSLocalPath         *string `json:"nfs_local_path"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		spec := catalog.BackupTargetUpdateSpec{
			Name:                 in.Name,
			Description:          in.Description,
			Enabled:              in.Enabled,
			IsDefault:            in.IsDefault,
			S3Endpoint:           in.S3Endpoint,
			S3Region:             in.S3Region,
			S3Bucket:             in.S3Bucket,
			S3Prefix:             in.S3Prefix,
			S3AccessKeyID:        in.S3AccessKeyID,
			S3SecretAccessKey:    in.S3SecretAccessKey,
			S3ForcePathStyle:     in.S3ForcePathStyle,
			S3InsecureSkipVerify: in.S3InsecureSkipVerify,
			NFSServer:            in.NFSServer,
			NFSExportPath:        in.NFSExportPath,
			NFSMountOptions:      in.NFSMountOptions,
			NFSLocalPath:         in.NFSLocalPath,
		}
		if in.S3CACertPEM != nil {
			spec.S3CACertPEM = in.S3CACertPEM
			spec.S3CACertSet = true
		}
		item, err := store.UpdateBackupTarget(r.Context(), targetID, spec)
		switch {
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "backup target not found", http.StatusNotFound)
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid backup target specification"), http.StatusBadRequest)
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "backup target name already exists"), http.StatusConflict)
		case errors.Is(err, catalog.ErrSecretKeyMissing):
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt backup target secrets", http.StatusServiceUnavailable)
		case err != nil:
			writeProblem(w, "failed to update backup target", http.StatusInternalServerError)
		default:
			writeJSON(w, http.StatusOK, struct {
				BackupTarget catalog.BackupTarget `json:"backup_target"`
			}{item})
		}
	}
}

func deleteBackupTarget(store catalog.BackupTargets) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "backup targets are not configured", http.StatusServiceUnavailable)
			return
		}
		targetID := r.PathValue("targetID")
		if !catalog.ValidUUID(targetID) {
			writeProblem(w, "targetID must be a UUID", http.StatusBadRequest)
			return
		}
		err := store.DeleteBackupTarget(r.Context(), targetID)
		switch {
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "backup target not found", http.StatusNotFound)
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "backup target is in use"), http.StatusConflict)
		case err != nil:
			writeProblem(w, "failed to delete backup target", http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func testBackupTarget(store catalog.BackupTargets, tester func(context.Context, catalog.BackupTargetCredentials) (bool, string, int64)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil || tester == nil {
			writeProblem(w, "backup targets are not configured", http.StatusServiceUnavailable)
			return
		}
		targetID := r.PathValue("targetID")
		if !catalog.ValidUUID(targetID) {
			writeProblem(w, "targetID must be a UUID", http.StatusBadRequest)
			return
		}
		creds, err := store.GetBackupTargetCredentials(r.Context(), targetID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "backup target not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to decrypt backup target secrets", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "failed to load backup target credentials", http.StatusInternalServerError)
			return
		}
		ok, msg, latencyMs := tester(r.Context(), creds)
		updated, err := store.RecordBackupTargetTest(r.Context(), targetID, ok, msg)
		if err != nil {
			writeProblem(w, "failed to record backup target test result", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			OK           bool                 `json:"ok"`
			Message      string               `json:"message"`
			LatencyMs    int64                `json:"latency_ms"`
			BackupTarget catalog.BackupTarget `json:"backup_target"`
		}{ok, msg, latencyMs, updated})
	}
}
