package controller

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/mailer"
)

type auditPrincipalKey struct{}

type auditPrincipal struct {
	issuer    string
	subject   string
	projectID string
}

func setAuditPrincipal(ctx context.Context, p authn.Principal) {
	if holder, ok := ctx.Value(auditPrincipalKey{}).(*auditPrincipal); ok && holder != nil {
		holder.issuer = p.Issuer
		holder.subject = p.Subject
	}
}

func setAuditProject(ctx context.Context, projectID string) {
	if holder, ok := ctx.Value(auditPrincipalKey{}).(*auditPrincipal); ok && holder != nil {
		holder.projectID = projectID
	}
}

type apiKeyAuthWrapper struct {
	base TokenAuthenticator
	ops  catalog.OpsStore
}

func (w apiKeyAuthWrapper) Authenticate(ctx context.Context, authorization string) (authn.Principal, error) {
	raw := extractAPIKeyToken(authorization)
	if raw != "" && w.ops != nil {
		p, err := w.ops.AuthenticateAPIKey(ctx, raw)
		if errors.Is(err, catalog.ErrNotFound) {
			return authn.Principal{}, authn.ErrUnauthenticated
		}
		if err != nil {
			return authn.Principal{}, err
		}
		return authn.Principal{
			Issuer:  p.Issuer,
			Subject: p.Subject,
			Type:    p.Type,
		}, nil
	}
	if w.base == nil {
		return authn.Principal{}, authn.ErrUnauthenticated
	}
	return w.base.Authenticate(ctx, authorization)
}

func extractAPIKeyToken(authorization string) string {
	trimmed := strings.TrimSpace(authorization)
	if strings.HasPrefix(trimmed, "lve_ak_") {
		return trimmed
	}
	parts := strings.SplitN(trimmed, " ", 2)
	if len(parts) != 2 {
		return ""
	}
	scheme := strings.ToLower(strings.TrimSpace(parts[0]))
	token := strings.TrimSpace(parts[1])
	if (scheme == "bearer" || scheme == "apikey") && strings.HasPrefix(token, "lve_ak_") {
		return token
	}
	return ""
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func auditMiddleware(ops catalog.OpsStore, next http.Handler) http.Handler {
	if ops == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isMutatingMethod(r.Method) || !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		holder := &auditPrincipal{}
		ctx := context.WithValue(r.Context(), auditPrincipalKey{}, holder)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(ctx))

		if holder.subject == "" {
			return
		}
		projectID, resourceType, resourceID, action := parseAuditTarget(r.Method, r.URL.Path)
		// Only scope audit events to a project that the request was actually
		// authorized for; a client-supplied path project ID is not evidence.
		if projectID != "" && projectID != holder.projectID {
			projectID = ""
		}
		// Successful project deletion removes the project row; keep the deleted
		// ID in resource_id without referencing the deleted row as a foreign key.
		if r.Method == http.MethodDelete && resourceType == "projects" && rec.status >= 200 && rec.status < 300 {
			projectID = ""
		}
		level := "info"
		if rec.status >= 500 {
			level = "error"
		} else if rec.status >= 400 {
			level = "warning"
		}
		writeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		event := catalog.EventSpec{
			ProjectID:    projectID,
			ActorIssuer:  holder.issuer,
			ActorSubject: holder.subject,
			Category:     auditCategory(resourceType),
			Action:       action,
			ResourceType: resourceType,
			ResourceID:   resourceID,
			Level:        level,
			Message:      r.Method + " " + r.URL.Path + " -> " + strconv.Itoa(rec.status),
		}
		var auditErr error
		if recorder, ok := ops.(interface {
			RecordAuditEvent(context.Context, catalog.EventSpec) error
		}); ok {
			auditErr = recorder.RecordAuditEvent(writeCtx, event)
		} else {
			auditErr = ops.RecordEvent(writeCtx, event)
		}
		if auditErr != nil {
			log.Printf("audit event persistence failed for %s %s: %v", r.Method, r.URL.Path, auditErr)
		}
	})
}

func parseAuditTarget(method, path string) (projectID, resourceType, resourceID, action string) {
	trimmed := strings.TrimPrefix(path, "/api/v1/")
	segs := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(segs) >= 2 && segs[0] == "projects" && catalog.ValidUUID(segs[1]) {
		projectID = segs[1]
		if len(segs) == 2 {
			resourceType = "projects"
			resourceID = segs[1]
		} else {
			resourceType = segs[2]
			if len(segs) >= 4 {
				resourceID = segs[3]
			}
			if len(segs) >= 5 {
				action = segs[len(segs)-1]
			}
		}
	} else if len(segs) >= 1 {
		resourceType = segs[0]
		if len(segs) >= 2 {
			resourceID = segs[1]
		}
		if len(segs) >= 3 && !catalog.ValidUUID(segs[len(segs)-1]) {
			action = segs[len(segs)-1]
		}
	}
	if resourceType == "" {
		resourceType = "api"
	}
	if action == "" {
		switch method {
		case http.MethodPost:
			action = "create"
		case http.MethodPut, http.MethodPatch:
			action = "update"
		case http.MethodDelete:
			action = "delete"
		default:
			action = strings.ToLower(method)
		}
	}
	return projectID, resourceType, resourceID, action
}

func auditCategory(resourceType string) string {
	switch resourceType {
	case "vms", "k3s-clusters", "ssh-keys", "instance-groups", "affinity-groups", "autoscale-groups":
		return "compute"
	case "volumes", "volume-snapshots", "vm-snapshots":
		return "storage"
	case "vpcs", "networks", "ports", "security-groups", "floating-ips", "load-balancers", "vpc-peerings", "port-forwarding", "vpn-tunnels", "bgp-peers":
		return "network"
	case "usage":
		return "billing"
	case "templates", "instance-types", "vm-offerings", "network-profiles", "network-offerings", "isos":
		return "catalog"
	case "accounts", "projects", "members", "invites", "api-keys", "oidc-providers":
		return "iam"
	case "zones", "hosts", "storage-pools", "provider-networks", "cluster", "alerts":
		return "infrastructure"
	default:
		return "api"
	}
}

func listEvents(ops catalog.OpsStore, projectScoped bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ops == nil {
			writeProblem(w, "events are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := ""
		if projectScoped {
			projectID = r.PathValue("projectID")
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		limit := 200
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				limit = n
			}
		}
		fetchLimit := limit
		if pageReq.active {
			if want := pageReq.offset + pageReq.limit + 1; want > fetchLimit {
				fetchLimit = want
			}
			if fetchLimit > maxPageLimit {
				fetchLimit = maxPageLimit
			}
		}
		items, err := ops.ListEvents(r.Context(), projectID, fetchLimit)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid event query", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "event log unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.Event) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Events     []catalog.Event `json:"events"`
			NextCursor string          `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func listAlerts(ops catalog.OpsStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ops == nil {
			writeProblem(w, "alerts are not configured", http.StatusServiceUnavailable)
			return
		}
		state := strings.TrimSpace(r.URL.Query().Get("state"))
		items, err := ops.ListAlerts(r.Context(), state)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid alert state filter", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "alert catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Alerts []catalog.Alert `json:"alerts"`
		}{items})
	}
}

func createAlert(ops catalog.OpsStore, smtpStore catalog.SMTPStore, sender MailSender) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ops == nil {
			writeProblem(w, "alerts are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			ZoneID       string `json:"zone_id"`
			Severity     string `json:"severity"`
			Category     string `json:"category"`
			Title        string `json:"title"`
			Message      string `json:"message"`
			ResourceType string `json:"resource_type"`
			ResourceID   string `json:"resource_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := ops.CreateAlert(r.Context(), catalog.AlertSpec{
			ZoneID:       input.ZoneID,
			Severity:     input.Severity,
			Category:     input.Category,
			Title:        input.Title,
			Message:      input.Message,
			ResourceType: input.ResourceType,
			ResourceID:   input.ResourceID,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid alert specification", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "referenced zone not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "alert could not be created", http.StatusInternalServerError)
			return
		}
		// Only dispatch directly when ops has no registered onAlert hook (e.g. unit tests);
		// in production, Catalog.SetOnAlert routes notifications through the bounded worker pool.
		hooked, hasHook := ops.(interface{ HasOnAlert() bool })
		if smtpStore != nil && sender != nil && !(hasHook && hooked.HasOnAlert()) {
			go func(alert catalog.Alert) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				cfg, cfgErr := smtpStore.LoadSMTPConfig(ctx)
				if cfgErr != nil || !cfg.Enabled || !cfg.NotifyAlerts || len(cfg.AlertRecipients) == 0 {
					return
				}
				if !mailer.SeverityMeetsThreshold(alert.Severity, cfg.MinAlertSeverity) {
					return
				}
				if sendErr := sender.SendAlert(ctx, cfg, alert); sendErr != nil {
					log.Printf("alert email delivery failed: %v", sendErr)
				}
			}(item)
		}
		w.Header().Set("Location", "/api/v1/alerts/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Alert catalog.Alert `json:"alert"`
		}{item})
	}
}

func updateAlertState(ops catalog.OpsStore, nextState string) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, principal authn.Principal) {
		if ops == nil {
			writeProblem(w, "alerts are not configured", http.StatusServiceUnavailable)
			return
		}
		item, err := ops.UpdateAlertState(r.Context(), r.PathValue("alertID"), nextState, principal.Subject)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid alert id", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "alert not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "alert could not be updated", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Alert catalog.Alert `json:"alert"`
		}{item})
	}
}

func listAPIKeys(ops catalog.OpsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, principal authn.Principal) {
		if ops == nil {
			writeProblem(w, "API keys are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := ops.ListAPIKeys(r.Context(), principal.Issuer, principal.Subject)
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "active local principal required for API keys", http.StatusForbidden)
			return
		}
		if err != nil {
			writeProblem(w, "API key catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			APIKeys []catalog.APIKey `json:"api_keys"`
		}{items})
	}
}

func createAPIKey(ops catalog.OpsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, principal authn.Principal) {
		if ops == nil {
			writeProblem(w, "API keys are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name          string `json:"name"`
			ExpiresInDays int    `json:"expires_in_days"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid API key name is required", http.StatusBadRequest)
			return
		}
		item, secret, err := ops.CreateAPIKey(r.Context(), catalog.Principal{
			Issuer:  principal.Issuer,
			Subject: principal.Subject,
			Type:    principal.Type,
		}, catalog.APIKeySpec{
			Name:          name,
			ExpiresInDays: input.ExpiresInDays,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid API key specification", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "active local principal required for API keys", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrQuotaExceeded) {
			writeProblem(w, "active API key limit reached", http.StatusTooManyRequests)
			return
		}
		if err != nil {
			writeProblem(w, "API key could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/api-keys/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			APIKey catalog.APIKey `json:"api_key"`
			Secret string         `json:"secret"`
		}{item, secret})
	}
}

func revokeAPIKey(ops catalog.OpsStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, principal authn.Principal) {
		if ops == nil {
			writeProblem(w, "API keys are not configured", http.StatusServiceUnavailable)
			return
		}
		err := ops.RevokeAPIKey(r.Context(), principal.Issuer, principal.Subject, r.PathValue("keyID"))
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid API key id", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "active local principal required for API keys", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "API key not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "API key could not be revoked", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
