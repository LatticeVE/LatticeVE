package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeSMTPStore struct {
	cfg catalog.SMTPConfig
}

func (f *fakeSMTPStore) GetSMTPSettings(context.Context) (catalog.SMTPSettings, error) {
	return f.cfg.SMTPSettings, nil
}

func (f *fakeSMTPStore) UpsertSMTPSettings(_ context.Context, spec catalog.SMTPSettingsUpdateSpec) (catalog.SMTPSettings, error) {
	if spec.Enabled && (spec.Host == "" || spec.FromAddress == "") {
		return catalog.SMTPSettings{}, catalog.ErrInvalidSpecification
	}
	f.cfg.Enabled = spec.Enabled
	f.cfg.Host = spec.Host
	f.cfg.Port = spec.Port
	f.cfg.TLSMode = spec.TLSMode
	f.cfg.Username = spec.Username
	f.cfg.FromAddress = spec.FromAddress
	f.cfg.FromName = spec.FromName
	f.cfg.NotifyInvites = spec.NotifyInvites
	f.cfg.NotifyAlerts = spec.NotifyAlerts
	f.cfg.AlertRecipients = spec.AlertRecipients
	f.cfg.MinAlertSeverity = spec.MinAlertSeverity
	if spec.Password != nil {
		f.cfg.Password = *spec.Password
		f.cfg.HasPassword = *spec.Password != ""
	}
	return f.cfg.SMTPSettings, nil
}

func (f *fakeSMTPStore) LoadSMTPConfig(context.Context) (catalog.SMTPConfig, error) {
	return f.cfg, nil
}

type fakeMailer struct {
	mu         sync.Mutex
	testErr    error
	inviteErr  error
	alertErr   error
	testsSent  []string
	invites    []string
	alertsSent []string
	alertDone  chan struct{}
}

func (m *fakeMailer) SendTest(_ context.Context, _ catalog.SMTPConfig, to string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.testErr != nil {
		return m.testErr
	}
	m.testsSent = append(m.testsSent, to)
	return nil
}

func (m *fakeMailer) SendInvite(_ context.Context, _ catalog.SMTPConfig, _ string, inv catalog.Invite, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inviteErr != nil {
		return m.inviteErr
	}
	m.invites = append(m.invites, inv.Email)
	return nil
}

func (m *fakeMailer) SendAlert(_ context.Context, _ catalog.SMTPConfig, alert catalog.Alert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alertErr != nil {
		return m.alertErr
	}
	m.alertsSent = append(m.alertsSent, alert.Title)
	if m.alertDone != nil {
		select {
		case m.alertDone <- struct{}{}:
		default:
		}
	}
	return nil
}

func TestSMTPRoutesAndDeliveryHooks(t *testing.T) {
	projID := "00000000-0000-4000-8000-000000000021"
	smtpStore := &fakeSMTPStore{
		cfg: catalog.SMTPConfig{
			SMTPSettings: catalog.SMTPSettings{
				Port:             587,
				TLSMode:          "starttls",
				FromName:         "LatticeVE",
				NotifyInvites:    true,
				NotifyAlerts:     true,
				AlertRecipients:  []string{},
				MinAlertSeverity: "warning",
			},
		},
	}
	mail := &fakeMailer{alertDone: make(chan struct{}, 2)}
	extras := &fakeExtrasStore{invites: map[string]catalog.Invite{}}
	ops := &fakeOpsStore{}

	auth := allowAllProjectsAuth{}
	handler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		Extras:            extras,
		Ops:               ops,
		SMTP:              smtpStore,
		Mailer:            mail,
		PublicURL:         "https://lve.example.com",
	})

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer tok")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	if w := req(http.MethodGet, "/api/v1/cluster/smtp", nil); w.Code != http.StatusOK {
		t.Fatalf("GET /cluster/smtp = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPut, "/api/v1/cluster/smtp", map[string]any{
		"enabled":            true,
		"host":               "smtp.example.com",
		"port":               587,
		"tls_mode":           "starttls",
		"username":           "mailer",
		"password":           "s3cr3t",
		"from_address":       "noreply@example.com",
		"from_name":          "LatticeVE",
		"notify_invites":     true,
		"notify_alerts":      true,
		"alert_recipients":   []string{"ops@example.com"},
		"min_alert_severity": "warning",
	}); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"has_password":true`)) || bytes.Contains(w.Body.Bytes(), []byte(`s3cr3t`)) {
		t.Fatalf("PUT /cluster/smtp = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/cluster/smtp/test", map[string]any{"to": "admin@example.com"}); w.Code != http.StatusOK {
		t.Fatalf("POST /cluster/smtp/test = %d %s", w.Code, w.Body.String())
	}
	mail.testErr = errors.New("connection refused")
	if w := req(http.MethodPost, "/api/v1/cluster/smtp/test", map[string]any{"to": "admin@example.com"}); w.Code != http.StatusBadGateway {
		t.Fatalf("POST /cluster/smtp/test error = %d %s", w.Code, w.Body.String())
	}

	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/invites", map[string]any{"email": "dev@example.com", "role": "project_operator"}); w.Code != http.StatusCreated || !bytes.Contains(w.Body.Bytes(), []byte(`"email_sent":true`)) {
		t.Fatalf("POST /invites with SMTP = %d %s", w.Code, w.Body.String())
	}
	mail.inviteErr = errors.New("smtp timeout")
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/invites", map[string]any{"email": "dev2@example.com", "role": "project_operator"}); w.Code != http.StatusCreated || !bytes.Contains(w.Body.Bytes(), []byte(`"email_sent":false`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"email_error":"email delivery failed"`)) || bytes.Contains(w.Body.Bytes(), []byte(`smtp timeout`)) {
		t.Fatalf("POST /invites fallback = %d %s", w.Code, w.Body.String())
	}

	if w := req(http.MethodPost, "/api/v1/alerts", map[string]any{
		"severity": "info", "category": "system", "title": "Low severity", "message": "ignored",
	}); w.Code != http.StatusCreated {
		t.Fatalf("POST /alerts info = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/alerts", map[string]any{
		"severity": "critical", "category": "host", "title": "Host down", "message": "host unreachable",
	}); w.Code != http.StatusCreated {
		t.Fatalf("POST /alerts critical = %d %s", w.Code, w.Body.String())
	}
	select {
	case <-mail.alertDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async alert email")
	}
	mail.mu.Lock()
	defer mail.mu.Unlock()
	if len(mail.alertsSent) != 1 || mail.alertsSent[0] != "Host down" {
		t.Fatalf("alertsSent = %v, want [Host down]", mail.alertsSent)
	}
}
