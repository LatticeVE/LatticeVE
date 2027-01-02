package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/templates"
)

type projectISOCatalog interface {
	ISOOwnedByProject(ctx context.Context, projectID, isoID string) (bool, error)
	ISOUploadLimit(ctx context.Context, isoID string) (int64, error)
	RecordVerifiedISO(ctx context.Context, isoID string, sizeBytes int64, digest [sha256.Size]byte, sourceURL, sourceSHA256 string) error
	SetISOImportSource(ctx context.Context, projectID, isoID, sourceURL, sourceSHA256 string) (catalog.ISO, error)
}

type vmISODetacher interface {
	DetachVMISO(ctx context.Context, projectID, vmID string) (catalog.VM, error)
}

type vmTemplateExporter interface {
	CreateTemplateFromVM(ctx context.Context, actor catalog.Principal, spec catalog.CreateTemplateFromVMSpec) (catalog.Template, error)
}

type vmSnapshotTemplateExporter interface {
	CreateTemplateFromSnapshot(ctx context.Context, actor catalog.Principal, spec catalog.CreateTemplateFromSnapshotSpec) (catalog.Template, error)
}

type hostISODownloadAuthorizer interface {
	HostCanDownloadISO(ctx context.Context, hostID string, fingerprint []byte, isoID string) error
}

type hostExportUploadAuthorizer interface {
	HostCanUploadExportTemplate(ctx context.Context, hostID string, fingerprint []byte, jobID string, fence int64, templateID string) error
}

func importProjectISO(groups catalog.ComputeGroupsStore, store TemplateContentStore, maxBytes int64) func(http.ResponseWriter, *http.Request, authn.Principal) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxTemplateBytes
	}
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		isoStore, okStore := store.(templates.ISOStore)
		isoCat, okCat := groups.(projectISOCatalog)
		if !okStore || isoStore == nil || !okCat || isoCat == nil {
			writeProblem(w, "ISO secondary storage is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		isoID := r.PathValue("isoID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(isoID) {
			writeProblem(w, "projectID and isoID must be UUIDs", http.StatusBadRequest)
			return
		}
		owned, err := isoCat.ISOOwnedByProject(r.Context(), projectID, isoID)
		if err != nil {
			writeProblem(w, "ISO ownership check failed", http.StatusInternalServerError)
			return
		}
		if !owned {
			writeProblem(w, "project-owned ISO not found", http.StatusNotFound)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/octet-stream" {
			writeProblem(w, "Content-Type must be application/octet-stream", http.StatusUnsupportedMediaType)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(30 * time.Minute))
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Minute))

		limit := maxBytes
		quotaLimited := false
		limitCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		remaining, limitErr := isoCat.ISOUploadLimit(limitCtx, isoID)
		cancel()
		if errors.Is(limitErr, catalog.ErrQuotaExceeded) {
			writeProblem(w, "project storage quota would be exceeded", http.StatusConflict)
			return
		}
		if errors.Is(limitErr, catalog.ErrNotFound) {
			writeProblem(w, "ISO not found", http.StatusNotFound)
			return
		}
		if limitErr != nil {
			writeProblem(w, "ISO quota check failed", http.StatusInternalServerError)
			return
		}
		if remaining > 0 && remaining < limit {
			limit = remaining
			quotaLimited = true
		}

		sizeBytes, digest, created, err := isoStore.ImportISOVerified(r.Context(), isoID, r.Body, limit, "")
		if quotaLimited && errors.Is(err, catalog.ErrTemplateTooLarge) {
			writeProblem(w, "project storage quota would be exceeded", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "ISO upload must be non-empty and within size limits", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "ISO already has stored content", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "ISO could not be staged into secondary storage", http.StatusInternalServerError)
			return
		}

		dbCtx, dbCancel := context.WithTimeout(r.Context(), 10*time.Second)
		err = isoCat.RecordVerifiedISO(dbCtx, isoID, sizeBytes, digest, "", "")
		dbCancel()
		if err != nil {
			if created {
				_ = isoStore.DeleteISO(isoID)
			}
			if errors.Is(err, catalog.ErrQuotaExceeded) {
				writeProblem(w, "project storage quota would be exceeded", http.StatusConflict)
				return
			}
			if errors.Is(err, catalog.ErrInvalidState) {
				writeProblem(w, "ISO is not in a state that accepts upload", http.StatusConflict)
				return
			}
			writeProblem(w, "ISO metadata could not be updated", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			ISOID     string `json:"iso_id"`
			SizeBytes int64  `json:"size_bytes"`
			RawSHA256 string `json:"raw_sha256"`
			State     string `json:"state"`
		}{isoID, sizeBytes, hex.EncodeToString(digest[:]), "ready"})
	}
}

func setProjectISOImportSource(groups catalog.ComputeGroupsStore, store TemplateContentStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		isoStore, okStore := store.(templates.ISOStore)
		isoCat, okCat := groups.(projectISOCatalog)
		if !okStore || isoStore == nil || !okCat || isoCat == nil {
			writeProblem(w, "ISO secondary storage is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		isoID := r.PathValue("isoID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(isoID) {
			writeProblem(w, "projectID and isoID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.URL = strings.TrimSpace(input.URL)
		if _, err := templates.ValidateSourceURL(input.URL); err != nil {
			writeProblem(w, "url must be a public HTTPS URL", http.StatusBadRequest)
			return
		}
		sha, ok := templates.ValidSourceSHA256(input.SHA256)
		if !ok {
			writeProblem(w, "sha256 must be a 64-character hex string", http.StatusBadRequest)
			return
		}
		item, err := isoCat.SetISOImportSource(r.Context(), projectID, isoID, input.URL, sha)
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid ISO import request", http.StatusBadRequest)
			return
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "ISO not found", http.StatusNotFound)
			return
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "ISO is not in a state that accepts URL import", http.StatusConflict)
			return
		case err != nil:
			writeProblem(w, "ISO import could not be scheduled", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusAccepted, struct {
			ISO catalog.ISO `json:"iso"`
		}{item})
	}
}

func detachVMISO(groups catalog.ComputeGroupsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		detacher, ok := groups.(vmISODetacher)
		if !ok || detacher == nil {
			writeProblem(w, "ISO management is not configured", http.StatusServiceUnavailable)
			return
		}
		vm, err := detacher.DetachVMISO(r.Context(), r.PathValue("projectID"), r.PathValue("vmID"))
		if err != nil {
			writeComputeGroupErr(w, err, "ISO could not be detached from VM")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			VM catalog.VM `json:"vm"`
		}{vm})
	}
}

func createTemplateFromVM(projects catalog.Projects, store TemplateContentStore, authorizer SystemAuthorizer) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		exporter, ok := projects.(vmTemplateExporter)
		if !ok || exporter == nil || store == nil {
			writeProblem(w, "template export requires configured secondary storage", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name               string `json:"name"`
			OSType             string `json:"os_type"`
			Architecture       string `json:"architecture"`
			MinimumCPUs        int    `json:"minimum_cpus"`
			MinimumMemoryBytes int64  `json:"minimum_memory_bytes"`
			Global             bool   `json:"global"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid template name is required", http.StatusBadRequest)
			return
		}
		if input.Global {
			if authorizer == nil {
				writeProblem(w, "global template creation requires system_admin", http.StatusForbidden)
				return
			}
			allowed, err := authorizer.SystemAccess(r.Context(), actor.Issuer, actor.Subject, authz.Admin)
			if err != nil {
				writeProblem(w, "authorization check failed", http.StatusInternalServerError)
				return
			}
			if !allowed {
				writeProblem(w, "global template creation requires system_admin", http.StatusForbidden)
				return
			}
		}
		item, err := exporter.CreateTemplateFromVM(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, catalog.CreateTemplateFromVMSpec{
			ProjectID:          r.PathValue("projectID"),
			VMID:               r.PathValue("vmID"),
			Name:               name,
			OSType:             input.OSType,
			Architecture:       input.Architecture,
			MinimumCPUs:        input.MinimumCPUs,
			MinimumMemoryBytes: input.MinimumMemoryBytes,
			Global:             input.Global,
		})
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid template export specification"), http.StatusBadRequest)
			return
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "VM not found"), http.StatusNotFound)
			return
		case errors.Is(err, catalog.ErrQuotaExceeded):
			writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project template storage quota would be exceeded"), http.StatusConflict)
			return
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "VM must be stopped with no active storage jobs and template name must be unique"), http.StatusConflict)
			return
		case err != nil:
			writeProblem(w, "template export could not be scheduled", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+r.PathValue("projectID")+"/templates/"+item.ID)
		writeJSON(w, http.StatusAccepted, struct {
			Template catalog.Template `json:"template"`
		}{item})
	}
}

func createTemplateFromSnapshot(projects catalog.Projects, store TemplateContentStore, authorizer SystemAuthorizer) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		exporter, ok := projects.(vmSnapshotTemplateExporter)
		if !ok || exporter == nil || store == nil {
			writeProblem(w, "template export requires configured secondary storage", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		snapshotID := r.PathValue("snapshotID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(snapshotID) {
			writeProblem(w, "projectID and snapshotID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			Name               string `json:"name"`
			OSType             string `json:"os_type"`
			Architecture       string `json:"architecture"`
			MinimumCPUs        int    `json:"minimum_cpus"`
			MinimumMemoryBytes int64  `json:"minimum_memory_bytes"`
			Global             bool   `json:"global"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid template name is required", http.StatusBadRequest)
			return
		}
		if input.Global {
			if authorizer == nil {
				writeProblem(w, "global template creation requires system_admin", http.StatusForbidden)
				return
			}
			allowed, err := authorizer.SystemAccess(r.Context(), actor.Issuer, actor.Subject, authz.Admin)
			if err != nil {
				writeProblem(w, "authorization check failed", http.StatusInternalServerError)
				return
			}
			if !allowed {
				writeProblem(w, "global template creation requires system_admin", http.StatusForbidden)
				return
			}
		}
		item, err := exporter.CreateTemplateFromSnapshot(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, catalog.CreateTemplateFromSnapshotSpec{
			ProjectID:          projectID,
			SnapshotID:         snapshotID,
			Name:               name,
			OSType:             input.OSType,
			Architecture:       input.Architecture,
			MinimumCPUs:        input.MinimumCPUs,
			MinimumMemoryBytes: input.MinimumMemoryBytes,
			Global:             input.Global,
		})
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid template export specification"), http.StatusBadRequest)
			return
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "VM snapshot not found"), http.StatusNotFound)
			return
		case errors.Is(err, catalog.ErrQuotaExceeded):
			writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project template storage quota would be exceeded"), http.StatusConflict)
			return
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "snapshot must be ready and template name must be unique"), http.StatusConflict)
			return
		case err != nil:
			writeProblem(w, "template export could not be scheduled", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+projectID+"/templates/"+item.ID)
		writeJSON(w, http.StatusAccepted, struct {
			Template catalog.Template `json:"template"`
		}{item})
	}
}

func downloadRawISO(tasks catalog.HostTasks, store TemplateContentStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth, okAuth := tasks.(hostISODownloadAuthorizer)
		isoStore, okStore := store.(templates.ISOStore)
		if !okAuth || auth == nil || !okStore || isoStore == nil {
			writeProblem(w, "host ISO distribution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		isoID := r.PathValue("isoID")
		if !catalog.ValidUUID(isoID) {
			writeProblem(w, "isoID must be a UUID", http.StatusBadRequest)
			return
		}
		err := auth.HostCanDownloadISO(r.Context(), hostID, fingerprint, isoID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is disabled or in maintenance", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "ISO is not assigned to this host", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "isoID must be a UUID", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "host verification failed", http.StatusInternalServerError)
			return
		}
		file, sizeBytes, err := isoStore.OpenISO(isoID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "ISO image not found in secondary storage", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "ISO image unavailable", http.StatusInternalServerError)
			return
		}
		defer file.Close()
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Minute))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(sizeBytes, 10))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, file)
	}
}

func uploadAgentTemplate(tasks catalog.HostTasks, store TemplateContentStore, recorder catalog.RawTemplateRecorder, maxBytes int64) http.HandlerFunc {
	if maxBytes <= 0 {
		maxBytes = defaultMaxTemplateBytes
	}
	return func(w http.ResponseWriter, r *http.Request) {
		auth, okAuth := tasks.(hostExportUploadAuthorizer)
		if !okAuth || auth == nil || store == nil || recorder == nil {
			writeProblem(w, "agent template upload is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		templateID := r.PathValue("templateID")
		jobID := strings.TrimSpace(r.Header.Get("X-LatticeVE-Job-ID"))
		fence, fenceErr := strconv.ParseInt(strings.TrimSpace(r.Header.Get("X-LatticeVE-Fencing-Token")), 10, 64)
		if !catalog.ValidUUID(templateID) || !catalog.ValidUUID(jobID) || fenceErr != nil || fence <= 0 {
			writeProblem(w, "valid templateID, X-LatticeVE-Job-ID, and X-LatticeVE-Fencing-Token are required", http.StatusBadRequest)
			return
		}
		err := auth.HostCanUploadExportTemplate(r.Context(), hostID, fingerprint, jobID, fence, templateID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "host does not hold an active template export lease", http.StatusForbidden)
			return
		}
		if err != nil {
			writeProblem(w, "host verification failed", http.StatusInternalServerError)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/octet-stream" {
			writeProblem(w, "Content-Type must be application/octet-stream", http.StatusUnsupportedMediaType)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(60 * time.Minute))
		_ = rc.SetWriteDeadline(time.Now().Add(60 * time.Minute))

		limit := maxBytes
		quotaLimited := false
		if provider, ok := recorder.(interface {
			TemplateUploadLimit(context.Context, string) (int64, error)
		}); ok {
			limitCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			remaining, limitErr := provider.TemplateUploadLimit(limitCtx, templateID)
			cancel()
			if errors.Is(limitErr, catalog.ErrQuotaExceeded) {
				writeProblem(w, "project template storage quota would be exceeded", http.StatusConflict)
				return
			}
			if errors.Is(limitErr, catalog.ErrNotFound) {
				writeProblem(w, "template not found", http.StatusNotFound)
				return
			}
			if limitErr != nil {
				writeProblem(w, "template quota check failed", http.StatusInternalServerError)
				return
			}
			if remaining > 0 && remaining < limit {
				limit = remaining
				quotaLimited = true
			}
		}

		var (
			sizeBytes int64
			digest    [sha256.Size]byte
			created   bool
		)
		if validated, okStore := store.(rawValidatedImporter); okStore {
			if provider, okMeta := recorder.(templateMetaProvider); okMeta {
				metaCtx, metaCancel := context.WithTimeout(r.Context(), 5*time.Second)
				meta, metaErr := provider.TemplateValidationMeta(metaCtx, templateID)
				metaCancel()
				if errors.Is(metaErr, catalog.ErrNotFound) {
					writeProblem(w, "template not found", http.StatusNotFound)
					return
				}
				if metaErr != nil {
					writeProblem(w, "template metadata lookup failed", http.StatusInternalServerError)
					return
				}
				if strings.TrimSpace(meta.Format) != "" {
					sizeBytes, digest, created, err = validated.ImportRawValidated(r.Context(), templateID, r.Body, limit, templates.ValidationSpec{
						Format:       meta.Format,
						Architecture: meta.Architecture,
						K3sVersion:   meta.K3sVersion,
					})
				} else {
					sizeBytes, digest, created, err = store.ImportRaw(r.Context(), templateID, r.Body, limit)
				}
			} else {
				sizeBytes, digest, created, err = store.ImportRaw(r.Context(), templateID, r.Body, limit)
			}
		} else {
			sizeBytes, digest, created, err = store.ImportRaw(r.Context(), templateID, r.Body, limit)
		}
		if quotaLimited && errors.Is(err, catalog.ErrTemplateTooLarge) {
			writeProblem(w, "project template storage quota would be exceeded", http.StatusConflict)
			return
		}
		if errors.Is(err, templates.ErrInvalidImageFormat) {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "exported template image must be non-empty, sector-aligned, and within size limits", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "template image already exists with different content", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "exported template could not be stored", http.StatusInternalServerError)
			return
		}

		dbCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		err = recorder.RecordVerifiedRawTemplate(dbCtx, templateID, sizeBytes, digest, "", "")
		cancel()
		if err != nil {
			if created {
				_ = store.Delete(templateID)
			}
			if errors.Is(err, catalog.ErrQuotaExceeded) {
				writeProblem(w, "project template storage quota would be exceeded", http.StatusConflict)
				return
			}
			if errors.Is(err, catalog.ErrInvalidState) {
				writeProblem(w, "template is not in preparing state", http.StatusConflict)
				return
			}
			writeProblem(w, "template metadata could not be updated", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			TemplateID   string `json:"template_id"`
			RawSizeBytes int64  `json:"raw_size_bytes"`
			RawSHA256    string `json:"raw_sha256"`
			State        string `json:"state"`
		}{templateID, sizeBytes, hex.EncodeToString(digest[:]), "ready"})
	}
}
