package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/cache"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/hostagent"
	"github.com/latticeve/latticeve/internal/jobs"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/telemetry"
	"github.com/latticeve/latticeve/internal/templates"
)

type templateMetaProvider interface {
	TemplateValidationMeta(ctx context.Context, templateID string) (catalog.TemplateValidationMeta, error)
}

type rawValidatedImporter interface {
	ImportRawValidated(ctx context.Context, templateID string, src io.Reader, maxBytes int64, spec templates.ValidationSpec) (int64, [sha256.Size]byte, bool, error)
}

const defaultMaxTemplateBytes int64 = 32 << 30 // 32 GiB

type TemplateContentStore interface {
	ImportRaw(ctx context.Context, templateID string, src io.Reader, maxBytes int64) (int64, [sha256.Size]byte, bool, error)
	OpenRaw(templateID string) (*os.File, int64, error)
	Delete(templateID string) error
}

type HandlerOptions struct {
	Ready              Check
	Zones              catalog.Infrastructure
	Projects           catalog.Projects
	Accounts           catalog.Accounts
	Memberships        catalog.Memberships
	Authenticator      TokenAuthenticator
	PrincipalStates    PrincipalStateChecker
	Authorizer         SystemAuthorizer
	AccountAuthorizer  AccountAuthorizer
	Enrollment         HostEnrollment
	ControllerCAPEM    string
	ControllerCASHA256 string
	AgentCAPEM         string
	SetupReadiness     *SetupReadinessDependencies
	HostTasks          catalog.HostTasks
	TemplateStore      TemplateContentStore
	TemplateRecorder   catalog.RawTemplateRecorder
	TemplateImports    TemplateImportSourceStore
	MaxTemplateBytes   int64
	Sessions           SessionStore
	LocalAccess        LocalAccessStore // Also provides the session store when enabled.
	LocalUsers         catalog.LocalUsers
	OIDC               OIDCAuthenticator
	SessionTTL         time.Duration
	NetworkPorts       catalog.NetworkPorts
	AgentCARotation    catalog.AgentCARotation
	K3sClusters        catalog.K3sClusters
	K3sInspector       k3s.ClusterInspector
	K3sEtcdSnapshots   catalog.K3sEtcdSnapshots
	K3sLoadBalancers   catalog.K3sLoadBalancers
	K3sLBClient        k3s.LoadBalancerClient
	SecurityGroups     catalog.SecurityGroups
	FloatingIPs        catalog.FloatingIPs
	ProjectCatalog     catalog.ProjectCatalog
	VPCs               catalog.VPCs
	Extras             catalog.PlatformExtras
	Ops                catalog.OpsStore
	Storage            catalog.StorageStore
	VMStorageMaturity  catalog.VMStorageMaturityStore
	BackupTargets      catalog.BackupTargets
	Backups            catalog.Backups
	Idempotency        IdempotencyStore
	BackupTargetTester func(context.Context, catalog.BackupTargetCredentials) (bool, string, int64)
	ComputeGroups            catalog.ComputeGroupsStore
	AdvancedNet              catalog.AdvancedNetworkStore
	EnableExperimentalVPNBGP bool
	OIDCProviders            catalog.OIDCProviders
	OnOIDCChange       func(context.Context) error
	SMTP               catalog.SMTPStore
	Mailer             MailSender
	Observability      catalog.ObservabilityStore
	TelemetryMetrics   *telemetry.ControllerMetrics
	K3sImageSyncer     *K3sImageSyncer
	Cache              cache.Store
	TaskNotifier       *TaskNotifier
	MetricsToken       string
	PublicURL          string
	Console            *ConsoleHub
	UI                 fs.FS
}

func requireHostCertificate(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		w.Header().Set("WWW-Authenticate", `Mutual realm="latticeve-host-agent"`)
		writeProblem(w, "verified host-agent client certificate required", http.StatusUnauthorized)
		return "", nil, false
	}
	certificate := r.TLS.PeerCertificates[0]
	hostID, err := hostagent.HostIDFromCertificate(certificate)
	if err != nil {
		writeProblem(w, "client certificate host identity is invalid", http.StatusUnauthorized)
		return "", nil, false
	}
	fingerprint := sha256.Sum256(certificate.Raw)
	return hostID, fingerprint[:], true
}

func importRawTemplate(store TemplateContentStore, recorder catalog.RawTemplateRecorder, maxBytes int64) http.HandlerFunc {
	if maxBytes <= 0 {
		maxBytes = defaultMaxTemplateBytes
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil || recorder == nil {
			writeProblem(w, "template content store is not configured", http.StatusServiceUnavailable)
			return
		}
		templateID := r.PathValue("templateID")
		if !catalog.ValidUUID(templateID) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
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
			writeProblem(w, "raw template must be non-empty, sector-aligned, and within size limits", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "template image already exists with different content", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "raw template could not be staged", http.StatusInternalServerError)
			return
		}
		dbCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		err = recorder.RecordVerifiedRawTemplate(dbCtx, templateID, sizeBytes, digest, "", "")
		cancel()
		if err != nil {
			if created {
				_ = store.Delete(templateID)
			}
			if errors.Is(err, catalog.ErrInvalidState) {
				writeProblem(w, "template is not in preparing state or has conflicting metadata", http.StatusConflict)
				return
			}
			if errors.Is(err, catalog.ErrQuotaExceeded) {
				writeProblem(w, "project template storage quota would be exceeded", http.StatusConflict)
				return
			}
			if errors.Is(err, catalog.ErrInvalidSpecification) {
				writeProblem(w, "template specification is invalid", http.StatusBadRequest)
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

func downloadRawTemplate(tasks catalog.HostTasks, store TemplateContentStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tasks == nil || store == nil {
			writeProblem(w, "host template distribution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		templateID := r.PathValue("templateID")
		if !catalog.ValidUUID(templateID) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
			return
		}
		err := tasks.HostCanDownloadTemplate(r.Context(), hostID, fingerprint, templateID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is disabled or in maintenance", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "template is not assigned to this host", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "host verification failed", http.StatusInternalServerError)
			return
		}
		file, sizeBytes, err := store.OpenRaw(templateID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "template raw image not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "template raw image unavailable", http.StatusInternalServerError)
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

type templateKernelSHAProvider interface {
	HostTemplateKernelSHA256(ctx context.Context, templateID string) (string, error)
}

type templateKernelOpener interface {
	OpenKernel(sha256Hex string) (*os.File, int64, error)
}

func downloadTemplateKernel(tasks catalog.HostTasks, store TemplateContentStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tasks == nil || store == nil {
			writeProblem(w, "host template kernel distribution is not configured", http.StatusServiceUnavailable)
			return
		}
		shaProvider, ok := tasks.(templateKernelSHAProvider)
		kernelOpener, okStore := store.(templateKernelOpener)
		if !ok || !okStore {
			writeProblem(w, "host template kernel distribution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		templateID := r.PathValue("templateID")
		if !catalog.ValidUUID(templateID) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
			return
		}
		err := tasks.HostCanDownloadTemplate(r.Context(), hostID, fingerprint, templateID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is disabled or in maintenance", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "template is not assigned to this host", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "host verification failed", http.StatusInternalServerError)
			return
		}
		kernelSHA, err := shaProvider.HostTemplateKernelSHA256(r.Context(), templateID)
		if errors.Is(err, catalog.ErrNotFound) || kernelSHA == "" {
			writeProblem(w, "template kernel not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "template kernel lookup failed", http.StatusInternalServerError)
			return
		}
		file, sizeBytes, err := kernelOpener.OpenKernel(kernelSHA)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "template kernel file not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "template kernel unavailable", http.StatusInternalServerError)
			return
		}
		defer file.Close()
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Minute))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(sizeBytes, 10))
		w.Header().Set("X-LatticeVE-Kernel-SHA256", kernelSHA)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, file)
	}
}

func claimHostVMTask(tasks catalog.HostTasks, notifier *TaskNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tasks == nil {
			writeProblem(w, "host task execution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		var input struct {
			LeaseSeconds int `json:"lease_seconds"`
			WaitSeconds  int `json:"wait_seconds"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.LeaseSeconds == 0 {
			input.LeaseSeconds = 60
		}
		if input.LeaseSeconds < 10 || input.LeaseSeconds > 600 {
			writeProblem(w, "lease_seconds must be between 10 and 600", http.StatusBadRequest)
			return
		}
		if input.WaitSeconds < 0 || input.WaitSeconds > 25 {
			writeProblem(w, "wait_seconds must be between 0 and 25", http.StatusBadRequest)
			return
		}
		var wakeCh <-chan struct{}
		if input.WaitSeconds > 0 && notifier != nil {
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Now().Add(time.Duration(input.WaitSeconds+10) * time.Second))
			var unregister func()
			wakeCh, unregister = notifier.Register(hostID)
			defer unregister()
		}
		lease := time.Duration(input.LeaseSeconds) * time.Second
		task, claimed, err := tasks.ClaimHostVMTask(r.Context(), hostID, fingerprint, lease)
		if mapHostTaskError(w, err) {
			return
		}
		if claimed {
			writeJSON(w, http.StatusOK, struct {
				Task catalog.HostVMTask `json:"task"`
			}{task})
			return
		}
		if input.WaitSeconds == 0 || notifier == nil {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		timer := time.NewTimer(time.Duration(input.WaitSeconds) * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-notifier.Done():
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusNoContent)
				return
			case <-timer.C:
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusNoContent)
				return
			case <-wakeCh:
				task, claimed, err = tasks.ClaimHostVMTask(r.Context(), hostID, fingerprint, lease)
				if mapHostTaskError(w, err) {
					return
				}
				if claimed {
					writeJSON(w, http.StatusOK, struct {
						Task catalog.HostVMTask `json:"task"`
					}{task})
					return
				}
			}
		}
	}
}

func renewHostVMTask(tasks catalog.HostTasks) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tasks == nil {
			writeProblem(w, "host task execution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		jobID := r.PathValue("jobID")
		if !catalog.ValidUUID(jobID) {
			writeProblem(w, "jobID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			FencingToken int64 `json:"fencing_token"`
			LeaseSeconds int   `json:"lease_seconds"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.LeaseSeconds == 0 {
			input.LeaseSeconds = 60
		}
		if input.FencingToken <= 0 || input.LeaseSeconds < 10 || input.LeaseSeconds > 600 {
			writeProblem(w, "valid fencing_token and lease_seconds (10-600) are required", http.StatusBadRequest)
			return
		}
		err := tasks.RenewHostVMTask(r.Context(), hostID, fingerprint, jobID, input.FencingToken, time.Duration(input.LeaseSeconds)*time.Second)
		if mapHostTaskError(w, err) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

func completeHostVMTask(tasks catalog.HostTasks) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tasks == nil {
			writeProblem(w, "host task execution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		jobID := r.PathValue("jobID")
		if !catalog.ValidUUID(jobID) {
			writeProblem(w, "jobID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			FencingToken int64                     `json:"fencing_token"`
			VMState      string                    `json:"vm_state,omitempty"`
			BackupResult *catalog.HostBackupResult `json:"backup_result,omitempty"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.FencingToken <= 0 {
			writeProblem(w, "fencing_token must be positive", http.StatusBadRequest)
			return
		}
		if input.VMState != "" && input.VMState != "running" && input.VMState != "stopped" {
			writeProblem(w, "vm_state must be running or stopped", http.StatusBadRequest)
			return
		}
		var err error
		if withBackup, ok := tasks.(interface {
			CompleteHostVMTaskWithBackupResult(context.Context, string, []byte, string, int64, string, *catalog.HostBackupResult) error
		}); ok && input.BackupResult != nil {
			err = withBackup.CompleteHostVMTaskWithBackupResult(r.Context(), hostID, fingerprint, jobID, input.FencingToken, input.VMState, input.BackupResult)
		} else if withResult, ok := tasks.(interface {
			CompleteHostVMTaskWithResult(context.Context, string, []byte, string, int64, string) error
		}); ok && input.VMState != "" {
			err = withResult.CompleteHostVMTaskWithResult(r.Context(), hostID, fingerprint, jobID, input.FencingToken, input.VMState)
		} else {
			err = tasks.CompleteHostVMTask(r.Context(), hostID, fingerprint, jobID, input.FencingToken)
		}
		if mapHostTaskError(w, err) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

func failHostVMTask(tasks catalog.HostTasks) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tasks == nil {
			writeProblem(w, "host task execution is not configured", http.StatusServiceUnavailable)
			return
		}
		hostID, fingerprint, ok := requireHostCertificate(w, r)
		if !ok {
			return
		}
		jobID := r.PathValue("jobID")
		if !catalog.ValidUUID(jobID) {
			writeProblem(w, "jobID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			FencingToken      int64  `json:"fencing_token"`
			Error             string `json:"error"`
			RetryAfterSeconds int    `json:"retry_after_seconds"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.FencingToken <= 0 || !utf8.ValidString(input.Error) || strings.TrimSpace(input.Error) == "" || input.RetryAfterSeconds < 0 || input.RetryAfterSeconds > 86400 {
			writeProblem(w, "valid fencing_token, error, and retry_after_seconds (0-86400) are required", http.StatusBadRequest)
			return
		}
		err := tasks.FailHostVMTask(r.Context(), hostID, fingerprint, jobID, input.FencingToken, errors.New(input.Error), time.Duration(input.RetryAfterSeconds)*time.Second)
		if mapHostTaskError(w, err) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

func mapHostTaskError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, "host is not eligible for task execution", http.StatusConflict)
	case errors.Is(err, jobs.ErrStaleLease):
		writeProblem(w, "task lease is stale or owned by another worker", http.StatusConflict)
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, "host task request is invalid", http.StatusBadRequest)
	default:
		writeProblem(w, "host task operation failed", http.StatusInternalServerError)
	}
	return true
}

func validStoragePoolReports(reports []catalog.HostStoragePoolReport) bool {
	if len(reports) > 64 {
		return false
	}
	for _, r := range reports {
		if !catalog.ValidUUID(r.PoolID) || !filepath.IsAbs(r.LocalPath) || strings.ContainsRune(r.LocalPath, '\x00') || len(r.LocalPath) > 1024 ||
			r.CapacityBytes <= 0 || r.AvailableBytes < 0 || r.AvailableBytes > r.CapacityBytes {
			return false
		}
	}
	return true
}

func validVMMetricReports(reports []catalog.HostVMMetricReport) bool {
	if len(reports) > 2048 {
		return false
	}
	for _, m := range reports {
		if !catalog.ValidUUID(m.VMID) || m.CPUPercent < 0 || m.CPUPercent > 100 || m.MemoryUsedBytes < 0 || m.MemoryTotalBytes < 0 {
			return false
		}
	}
	return true
}
