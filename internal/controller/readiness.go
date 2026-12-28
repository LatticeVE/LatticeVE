package controller

import (
	"context"
	"net/http"
	"strings"
	"time"
)

type ReadinessCheck struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Status   string `json:"status"`
	Required bool   `json:"required"`
	Message  string `json:"message,omitempty"`
}

type SetupReadinessReport struct {
	Ready     bool             `json:"ready"`
	Checks    []ReadinessCheck `json:"checks"`
	PublicURL string           `json:"public_url,omitempty"`
	CheckedAt time.Time        `json:"checked_at"`
}

type SetupReadinessDependencies struct {
	Database          func(context.Context) error
	SecretKey         bool
	TLS               bool
	OVNConfigured     bool
	OVNPing           func(context.Context) error
	AgentCAConfigured bool
	ControllerCA      bool
	TemplateStore     bool
}

func (d *SetupReadinessDependencies) Report(ctx context.Context) SetupReadinessReport {
	report := SetupReadinessReport{Ready: true, CheckedAt: time.Now().UTC()}
	add := func(check ReadinessCheck) {
		if check.Required && check.Status != "ok" {
			report.Ready = false
		}
		report.Checks = append(report.Checks, check)
	}

	dbCheck := ReadinessCheck{ID: "database", Label: "PostgreSQL database", Status: "ok", Required: true, Message: "database is ready"}
	if d == nil || d.Database == nil {
		dbCheck.Status = "error"
		dbCheck.Message = "database readiness check is not configured"
	} else {
		checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := d.Database(checkCtx)
		cancel()
		if err != nil {
			dbCheck.Status = "error"
			dbCheck.Message = "database is unavailable or migrations are incomplete"
		}
	}
	add(dbCheck)

	secretCheck := ReadinessCheck{ID: "secret_key", Label: "Secret encryption key", Status: "ok", Required: true, Message: "LATTICEVE_SECRET_KEY is configured"}
	if d == nil || !d.SecretKey {
		secretCheck.Status = "error"
		secretCheck.Message = "LATTICEVE_SECRET_KEY is not configured; generate one with openssl rand -hex 32"
	}
	add(secretCheck)

	tlsCheck := ReadinessCheck{ID: "tls", Label: "HTTPS listener", Status: "ok", Required: true, Message: "TLS 1.3 listener is configured"}
	if d == nil || !d.TLS {
		tlsCheck.Status = "error"
		tlsCheck.Message = "host enrollment and agents require an HTTPS listener"
	}
	add(tlsCheck)

	agentCheck := ReadinessCheck{ID: "agent_ca", Label: "Host-agent CA", Status: "ok", Required: true, Message: "host-agent mTLS CA and controller certificate are configured"}
	if d == nil || !d.AgentCAConfigured {
		agentCheck.Status = "error"
		agentCheck.Message = "LATTICEVE_AGENT_CA_CERT_FILE and LATTICEVE_AGENT_CA_KEY_FILE are required"
	} else if !d.ControllerCA {
		agentCheck.Status = "error"
		agentCheck.Message = "controller TLS certificate is unavailable for enrollment CA publication"
	}
	add(agentCheck)

	ovnCheck := ReadinessCheck{ID: "ovn", Label: "OVN northbound database", Status: "ok", Required: false, Message: "OVN northbound database is reachable"}
	if d == nil || !d.OVNConfigured {
		ovnCheck.Status = "warning"
		ovnCheck.Message = "LATTICEVE_OVN_NB_DB is not configured; network provisioning is unavailable"
	} else if d.OVNPing == nil {
		ovnCheck.Status = "warning"
		ovnCheck.Message = "OVN northbound database ping is not configured"
	} else {
		checkCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		err := d.OVNPing(checkCtx)
		cancel()
		if err != nil {
			ovnCheck.Status = "error"
			ovnCheck.Message = "OVN northbound database ping failed"
		}
	}
	add(ovnCheck)

	templateCheck := ReadinessCheck{ID: "template_store", Label: "Template store", Status: "ok", Required: false, Message: "template store is configured"}
	if d == nil || !d.TemplateStore {
		templateCheck.Status = "warning"
		templateCheck.Message = "LATTICEVE_TEMPLATE_STORE_DIR is not configured; template import and VM creation need a shared template store"
	}
	add(templateCheck)

	return report
}

func getSetupReadiness(deps *SetupReadinessDependencies, publicURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps == nil {
			writeProblem(w, "setup readiness is not configured", http.StatusServiceUnavailable)
			return
		}
		report := deps.Report(r.Context())
		report.PublicURL = strings.TrimSpace(publicURL)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, report)
	}
}
