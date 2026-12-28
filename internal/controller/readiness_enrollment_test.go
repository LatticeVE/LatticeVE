package controller

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/authz"
)

func TestSetupReadinessReport(t *testing.T) {
	calls := 0
	base := func() *SetupReadinessDependencies {
		return &SetupReadinessDependencies{
			Database:          func(context.Context) error { calls++; return nil },
			SecretKey:         true,
			TLS:               true,
			OVNConfigured:     true,
			OVNPing:           func(context.Context) error { return nil },
			AgentCAConfigured: true,
			ControllerCA:      true,
			TemplateStore:     true,
		}
	}
	report := base().Report(context.Background())
	if !report.Ready || len(report.Checks) != 6 || calls != 1 {
		t.Fatalf("ready report = %+v calls=%d", report, calls)
	}
	for _, check := range report.Checks {
		if check.Status != "ok" {
			t.Errorf("check %s status=%s, want ok", check.ID, check.Status)
		}
	}

	failing := base()
	failing.Database = func(context.Context) error { return errors.New("dial tcp secret:5432") }
	failing.SecretKey = false
	failing.TLS = false
	failing.AgentCAConfigured = false
	failing.OVNConfigured = true
	failing.OVNPing = func(context.Context) error { return errors.New("ovn unavailable") }
	failing.TemplateStore = false
	report = failing.Report(context.Background())
	if report.Ready {
		t.Fatal("required failures still reported ready")
	}
	byID := map[string]ReadinessCheck{}
	for _, check := range report.Checks {
		byID[check.ID] = check
	}
	if byID["database"].Status != "error" || strings.Contains(byID["database"].Message, "secret") {
		t.Fatalf("database check leaked details or wrong status: %+v", byID["database"])
	}
	for _, id := range []string{"secret_key", "tls", "agent_ca"} {
		if byID[id].Status != "error" || !byID[id].Required {
			t.Errorf("check %s = %+v, want required error", id, byID[id])
		}
	}
	if byID["ovn"].Status != "error" || byID["ovn"].Required {
		t.Errorf("ovn check = %+v, want optional error", byID["ovn"])
	}
	if byID["template_store"].Status != "warning" || byID["template_store"].Required {
		t.Errorf("template_store check = %+v, want optional warning", byID["template_store"])
	}

	optionalOnly := base()
	optionalOnly.OVNConfigured = false
	optionalOnly.TemplateStore = false
	if report := optionalOnly.Report(context.Background()); !report.Ready {
		t.Fatal("optional warnings should not block readiness")
	}
}

func TestSetupReadinessRouteRequiresAdmin(t *testing.T) {
	deps := &SetupReadinessDependencies{
		Database:          func(context.Context) error { return nil },
		SecretKey:         true,
		TLS:               true,
		AgentCAConfigured: true,
		ControllerCA:      true,
	}
	allowed := HandlerWithOptions(HandlerOptions{
		Authenticator:  fakeTokenAuthenticator{},
		Authorizer:     &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: true, authz.View: true}},
		SetupReadiness: deps,
		PublicURL:      "https://latticeve.example.com",
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/setup/readiness", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec := httptest.NewRecorder()
	allowed.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("readiness status=%d body=%s", rec.Code, rec.Body.String())
	}
	var report SetupReadinessReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil || !report.Ready || report.PublicURL != "https://latticeve.example.com" {
		t.Fatalf("readiness response=%s err=%v", rec.Body.String(), err)
	}

	denied := HandlerWithOptions(HandlerOptions{
		Authenticator:  fakeTokenAuthenticator{},
		Authorizer:     &fakeSystemAuthorizer{},
		SetupReadiness: deps,
	})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/setup/readiness", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	denied.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin readiness status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestEnrollmentCARouteAndJoinFingerprint(t *testing.T) {
	opts := HandlerOptions{
		Zones:              &zoneStore{},
		Authenticator:      fakeTokenAuthenticator{},
		Authorizer:         &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: true}},
		Enrollment:         &fakeHostEnrollment{},
		ControllerCAPEM:    "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
		ControllerCASHA256: strings.Repeat("ab", 32),
		AgentCAPEM:         "-----BEGIN CERTIFICATE-----\nAGENT\n-----END CERTIFICATE-----\n",
	}
	handler := HandlerWithOptions(opts)

	req := httptest.NewRequest(http.MethodGet, "/api/agent/v1/enrollment-ca", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("plaintext enrollment-ca status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/agent/v1/enrollment-ca", nil)
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("enrollment-ca status=%d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	var caBody struct {
		ControllerCAPEM    string `json:"controller_ca_pem"`
		ControllerCASHA256 string `json:"controller_ca_sha256"`
		AgentCAPEM         string `json:"agent_ca_pem"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &caBody); err != nil || caBody.ControllerCAPEM != opts.ControllerCAPEM || caBody.ControllerCASHA256 != opts.ControllerCASHA256 || caBody.AgentCAPEM != opts.AgentCAPEM {
		t.Fatalf("enrollment-ca body=%s err=%v", rec.Body.String(), err)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/agent/v1/enroll", strings.NewReader(`{"token":"secret-token","csr_pem":"csr"}`))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll status=%d body=%s", rec.Code, rec.Body.String())
	}
	var enrollBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &enrollBody); err != nil || enrollBody["certificate_pem"] != "signed-certificate" || enrollBody["agent_ca_pem"] != opts.AgentCAPEM {
		t.Fatalf("enroll body=%s err=%v", rec.Body.String(), err)
	}

	zoneID := "00000000-0000-4000-8000-000000000001"
	req = httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts/join", strings.NewReader(`{"name":"node-1","management_address":"192.0.2.10"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("join status=%d body=%s", rec.Code, rec.Body.String())
	}
	var joinBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &joinBody); err != nil || joinBody["controller_ca_sha256"] != opts.ControllerCASHA256 || joinBody["enrollment_token"] == "" {
		t.Fatalf("join body=%s err=%v", rec.Body.String(), err)
	}

	missing := HandlerWithOptions(HandlerOptions{
		Authenticator: fakeTokenAuthenticator{},
		Authorizer:    &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: true}},
		Enrollment:    &fakeHostEnrollment{},
	})
	req = httptest.NewRequest(http.MethodGet, "/api/agent/v1/enrollment-ca", nil)
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	missing.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured enrollment-ca status=%d body=%s", rec.Code, rec.Body.String())
	}
}
