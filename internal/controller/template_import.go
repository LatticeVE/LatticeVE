package controller

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/templates"
)

const (
	templateImportTimeout = 30 * time.Minute
	maxKernelImportBytes  = 256 << 20
)

type TemplateImportCatalog interface {
	ListPendingTemplateImports(ctx context.Context) ([]catalog.TemplateImport, error)
	RecordTemplateImportError(ctx context.Context, templateID, sourceURL, sourceSHA256, message string) error
	RecordVerifiedRawTemplate(ctx context.Context, templateID string, sizeBytes int64, digest [32]byte, sourceURL, sourceSHA256 string) error
	TemplateUploadLimit(ctx context.Context, templateID string) (int64, error)
}

type readyKernelImportLister interface {
	ListReadyTemplatesWithKernels(ctx context.Context) ([]catalog.TemplateImport, error)
}

type isoImportCatalog interface {
	ListPendingISOImports(ctx context.Context) ([]catalog.ISOImport, error)
	RecordISOImportError(ctx context.Context, isoID, sourceURL, sourceSHA256, message string) error
	RecordVerifiedISO(ctx context.Context, isoID string, sizeBytes int64, digest [32]byte, sourceURL, sourceSHA256 string) error
	ISOUploadLimit(ctx context.Context, isoID string) (int64, error)
}

type TemplateImporter struct {
	Store      TemplateContentStore
	Catalog    TemplateImportCatalog
	MaxBytes   int64
	Downloader *templates.Downloader
	Interval   time.Duration
	Timeout    time.Duration
	Logf       func(string, ...any)
}

func (i *TemplateImporter) Run(ctx context.Context, report func(error)) error {
	if i == nil || i.Store == nil || i.Catalog == nil {
		return errors.New("template importer requires store and catalog")
	}
	interval := i.Interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if report == nil {
		report = func(err error) {
			if i.Logf != nil && err != nil {
				i.Logf("template import loop error: %v", err)
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		err := i.ProcessPending(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if report != nil {
			report(err)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (i *TemplateImporter) ProcessPending(ctx context.Context) error {
	records, err := i.Catalog.ListPendingTemplateImports(ctx)
	if err != nil {
		return err
	}
	for _, record := range records {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := i.importOne(ctx, record); err != nil {
			if recordErr := i.Catalog.RecordTemplateImportError(ctx, record.TemplateID, record.SourceURL, record.SourceSHA256, importErrorText(err)); recordErr != nil && ctx.Err() == nil {
				if i.Logf != nil {
					i.Logf("record template import error: %v", recordErr)
				}
			}
		}
	}
	if ks, ok := i.Store.(templates.KernelStore); ok {
		if lister, ok := i.Catalog.(readyKernelImportLister); ok {
			readyKernels, kErr := lister.ListReadyTemplatesWithKernels(ctx)
			if kErr != nil {
				return kErr
			}
			for _, rec := range readyKernels {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if rec.KernelURL == "" || rec.KernelSHA256 == "" || ks.HasKernel(rec.KernelSHA256) {
					continue
				}
				if err := i.importKernel(ctx, rec.KernelURL, rec.KernelSHA256, rec.Architecture, ks); err != nil && i.Logf != nil {
					i.Logf("backfill kernel for template %s failed: %v", rec.TemplateID, err)
				}
			}
		}
	}
	if isoStore, ok := i.Store.(templates.ISOStore); ok {
		if isoCat, ok := i.Catalog.(isoImportCatalog); ok {
			pendingISOs, isoErr := isoCat.ListPendingISOImports(ctx)
			if isoErr != nil {
				return isoErr
			}
			for _, rec := range pendingISOs {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err := i.importOneISO(ctx, rec, isoStore, isoCat); err != nil {
					if recErr := isoCat.RecordISOImportError(ctx, rec.ISOID, rec.SourceURL, rec.SourceSHA256, importErrorText(err)); recErr != nil && ctx.Err() == nil && i.Logf != nil {
						i.Logf("record ISO import error: %v", recErr)
					}
				}
			}
		}
	}
	return nil
}

func (i *TemplateImporter) importOneISO(ctx context.Context, record catalog.ISOImport, isoStore templates.ISOStore, isoCat isoImportCatalog) error {
	limit := i.MaxBytes
	if limit <= 0 {
		limit = defaultMaxTemplateBytes
	}
	quotaLimited := false
	limitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	remaining, limitErr := isoCat.ISOUploadLimit(limitCtx, record.ISOID)
	cancel()
	if errors.Is(limitErr, catalog.ErrQuotaExceeded) {
		return catalog.ErrQuotaExceeded
	}
	if errors.Is(limitErr, catalog.ErrNotFound) {
		return nil
	}
	if limitErr != nil {
		return limitErr
	}
	if remaining > 0 && remaining < limit {
		limit = remaining
		quotaLimited = true
	}
	timeout := i.Timeout
	if timeout <= 0 {
		timeout = templateImportTimeout
	}
	fetchCtx, fetchCancel := context.WithTimeout(ctx, timeout)
	defer fetchCancel()
	downloader := i.Downloader
	if downloader == nil {
		downloader = &templates.Downloader{}
	}
	sizeBytes, digest, created, err := downloader.ImportISOURL(fetchCtx, record.SourceURL, record.SourceSHA256, record.ISOID, limit, isoStore)
	if err != nil {
		if created {
			_ = isoStore.DeleteISO(record.ISOID)
		}
		if quotaLimited && errors.Is(err, catalog.ErrTemplateTooLarge) {
			return catalog.ErrQuotaExceeded
		}
		return err
	}
	dbCtx, dbCancel := context.WithTimeout(ctx, 10*time.Second)
	err = isoCat.RecordVerifiedISO(dbCtx, record.ISOID, sizeBytes, digest, record.SourceURL, record.SourceSHA256)
	dbCancel()
	if err != nil {
		if created {
			_ = isoStore.DeleteISO(record.ISOID)
		}
		return err
	}
	if i.Logf != nil {
		i.Logf("imported ISO %s (%d bytes, sha256 %s)", record.ISOID, sizeBytes, hex.EncodeToString(digest[:]))
	}
	return nil
}

func (i *TemplateImporter) importKernel(ctx context.Context, kernelURL, kernelSHA256, arch string, ks templates.KernelStore) error {
	timeout := i.Timeout
	if timeout <= 0 {
		timeout = templateImportTimeout
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	downloader := i.Downloader
	if downloader == nil {
		downloader = &templates.Downloader{}
	}
	sizeBytes, created, err := downloader.ImportKernelURLValidated(fetchCtx, kernelURL, kernelSHA256, arch, maxKernelImportBytes, ks)
	if err != nil {
		return err
	}
	if created && i.Logf != nil {
		i.Logf("imported firecracker kernel sha256=%s (%d bytes)", kernelSHA256, sizeBytes)
	}
	return nil
}

func importErrorText(err error) string {
	switch {
	case errors.Is(err, catalog.ErrQuotaExceeded):
		return "project template storage quota would be exceeded"
	case errors.Is(err, catalog.ErrTemplateTooLarge):
		return "template image exceeds the maximum allowed size"
	case errors.Is(err, templates.ErrInvalidImageFormat):
		return err.Error()
	case errors.Is(err, templates.ErrChecksumMismatch):
		return "template image SHA-256 checksum does not match"
	case errors.Is(err, templates.ErrUnsafeURL):
		return "template source URL is not allowed"
	case errors.Is(err, templates.ErrDownloadFailed):
		return "template download failed"
	case errors.Is(err, catalog.ErrConflict):
		return "template image already exists with different content"
	case errors.Is(err, catalog.ErrInvalidSpecification):
		return "raw template must be non-empty, sector-aligned, and within size limits"
	case errors.Is(err, context.DeadlineExceeded):
		return "template download timed out"
	case errors.Is(err, context.Canceled):
		return "template import canceled"
	default:
		return "template import failed"
	}
}

func (i *TemplateImporter) importOne(ctx context.Context, record catalog.TemplateImport) error {
	limit := i.MaxBytes
	if limit <= 0 {
		limit = defaultMaxTemplateBytes
	}
	quotaLimited := false
	limitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	remaining, limitErr := i.Catalog.TemplateUploadLimit(limitCtx, record.TemplateID)
	cancel()
	if errors.Is(limitErr, catalog.ErrQuotaExceeded) {
		return catalog.ErrQuotaExceeded
	}
	if errors.Is(limitErr, catalog.ErrNotFound) {
		return nil
	}
	if limitErr != nil {
		return limitErr
	}
	if remaining > 0 && remaining < limit {
		limit = remaining
		quotaLimited = true
	}
	timeout := i.Timeout
	if timeout <= 0 {
		timeout = templateImportTimeout
	}
	fetchCtx, fetchCancel := context.WithTimeout(ctx, timeout)
	defer fetchCancel()
	downloader := i.Downloader
	if downloader == nil {
		downloader = &templates.Downloader{}
	}
	var (
		sizeBytes int64
		digest    [32]byte
		created   bool
		err       error
	)
	if strings.TrimSpace(record.Format) != "" {
		spec := templates.ValidationSpec{
			Format:       record.Format,
			Architecture: record.Architecture,
			K3sVersion:   record.K3sVersion,
		}
		sizeBytes, digest, created, err = downloader.ImportURLValidated(fetchCtx, record.SourceURL, record.SourceSHA256, record.TemplateID, limit, i.Store, spec)
	} else {
		sizeBytes, digest, created, err = downloader.ImportURL(fetchCtx, record.SourceURL, record.SourceSHA256, record.TemplateID, limit, i.Store)
	}
	if err != nil {
		if created {
			_ = i.Store.Delete(record.TemplateID)
		}
		if quotaLimited && errors.Is(err, catalog.ErrTemplateTooLarge) {
			return catalog.ErrQuotaExceeded
		}
		return err
	}
	if record.KernelURL != "" && record.KernelSHA256 != "" {
		if ks, ok := i.Store.(templates.KernelStore); ok {
			if kErr := i.importKernel(fetchCtx, record.KernelURL, record.KernelSHA256, record.Architecture, ks); kErr != nil {
				if created {
					_ = i.Store.Delete(record.TemplateID)
				}
				return kErr
			}
		}
	}
	dbCtx, dbCancel := context.WithTimeout(ctx, 10*time.Second)
	err = i.Catalog.RecordVerifiedRawTemplate(dbCtx, record.TemplateID, sizeBytes, digest, record.SourceURL, record.SourceSHA256)
	dbCancel()
	if err != nil {
		if created {
			_ = i.Store.Delete(record.TemplateID)
		}
		return err
	}
	if i.Logf != nil {
		i.Logf("imported template %s (%d bytes, sha256 %s)", record.TemplateID, sizeBytes, hex.EncodeToString(digest[:]))
	}
	return nil
}

type TemplateImportSourceStore interface {
	SetTemplateImportSource(ctx context.Context, projectID, templateID, sourceURL, sourceSHA256 string) (catalog.Template, error)
}

func setProjectTemplateImportSource(store TemplateContentStore, pc catalog.ProjectCatalog, record TemplateImportSourceStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	handler := setTemplateImportSource(store, pc, record, true)
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		handler.ServeHTTP(w, r)
	}
}

func setTemplateImportSource(store TemplateContentStore, pc catalog.ProjectCatalog, record TemplateImportSourceStore, projectScoped bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil || record == nil {
			writeProblem(w, "template import is not configured", http.StatusServiceUnavailable)
			return
		}
		templateID := r.PathValue("templateID")
		if !catalog.ValidUUID(templateID) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
			return
		}
		projectID := ""
		if projectScoped {
			projectID = r.PathValue("projectID")
			if !catalog.ValidUUID(projectID) {
				writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
				return
			}
			if pc == nil {
				writeProblem(w, "project catalog is not configured", http.StatusServiceUnavailable)
				return
			}
			owned, err := pc.TemplateOwnedByProject(r.Context(), projectID, templateID)
			if err != nil {
				writeProblem(w, "template ownership check failed", http.StatusInternalServerError)
				return
			}
			if !owned {
				writeProblem(w, "project-owned template not found", http.StatusNotFound)
				return
			}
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
		item, err := record.SetTemplateImportSource(r.Context(), projectID, templateID, input.URL, sha)
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid template import request", http.StatusBadRequest)
			return
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "template not found", http.StatusNotFound)
			return
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "template is not in a state that accepts URL import", http.StatusConflict)
			return
		case err != nil:
			writeProblem(w, "template import could not be scheduled", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusAccepted, struct {
			Template catalog.Template `json:"template"`
		}{item})
	}
}
