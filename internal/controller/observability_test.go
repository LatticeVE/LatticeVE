package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/telemetry"
)

type fakeObservabilityStore struct {
	webhooks []catalog.AlertWebhookDeliveryConfig
	snap     catalog.MetricsSnapshot
}

func (f *fakeObservabilityStore) CollectMetricsSnapshot(context.Context) (catalog.MetricsSnapshot, error) {
	return f.snap, nil
}
func (f *fakeObservabilityStore) ListAlertWebhooks(context.Context) ([]catalog.AlertWebhook, error) {
	out := make([]catalog.AlertWebhook, 0, len(f.webhooks))
	for _, w := range f.webhooks {
		out = append(out, w.AlertWebhook)
	}
	return out, nil
}
func (f *fakeObservabilityStore) CreateAlertWebhook(_ context.Context, spec catalog.AlertWebhookSpec) (catalog.AlertWebhook, error) {
	wh := catalog.AlertWebhook{
		ID:          "99999999-9999-4999-8999-999999999999",
		Name:        spec.Name,
		URL:         spec.URL,
		HasSecret:   spec.Secret != "",
		MinSeverity: "warning",
		Categories:  spec.Categories,
		Enabled:     true,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
	f.webhooks = append(f.webhooks, catalog.AlertWebhookDeliveryConfig{AlertWebhook: wh, Secret: spec.Secret})
	return wh, nil
}
func (f *fakeObservabilityStore) UpdateAlertWebhook(_ context.Context, id string, spec catalog.AlertWebhookUpdateSpec) (catalog.AlertWebhook, error) {
	for i := range f.webhooks {
		if f.webhooks[i].ID == id {
			if spec.Enabled != nil {
				f.webhooks[i].Enabled = *spec.Enabled
			}
			return f.webhooks[i].AlertWebhook, nil
		}
	}
	return catalog.AlertWebhook{}, catalog.ErrNotFound
}
func (f *fakeObservabilityStore) DeleteAlertWebhook(_ context.Context, id string) error {
	for i := range f.webhooks {
		if f.webhooks[i].ID == id {
			f.webhooks = append(f.webhooks[:i], f.webhooks[i+1:]...)
			return nil
		}
	}
	return catalog.ErrNotFound
}
func (f *fakeObservabilityStore) LoadEnabledAlertWebhooks(context.Context) ([]catalog.AlertWebhookDeliveryConfig, error) {
	return f.webhooks, nil
}
func (f *fakeObservabilityStore) RecordAlertWebhookDelivery(context.Context, string, int, string) error {
	return nil
}
func (f *fakeObservabilityStore) EnsureOpenAlert(context.Context, catalog.AlertSpec) (catalog.Alert, bool, error) {
	return catalog.Alert{}, false, nil
}
func (f *fakeObservabilityStore) ResolveAlertsByKey(context.Context, string, string, string) error {
	return nil
}

func TestObservabilityMetricsAndWebhooks(t *testing.T) {
	obs := &fakeObservabilityStore{
		snap: catalog.MetricsSnapshot{
			HostsByState: map[string]int{"enabled": 2},
		},
	}
	isAdmin := false
	cm := telemetry.NewControllerMetrics(nil)
	cm.SetLeader(true)
	handler := HandlerWithOptions(HandlerOptions{
		Ready:            func(context.Context) error { return nil },
		Authorizer:       dynamicSysAuth{allowFn: func() bool { return isAdmin }},
		Authenticator:    fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "u1", Type: "human"}},
		Observability:    obs,
		TelemetryMetrics: cm,
		MetricsToken:     "scrape-secret-token",
	})

	// 1. /metrics rejects unauthorized user, allows scrape token, and allows system_admin.
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /metrics = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer scrape-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `latticeve_hosts_total{state="enabled"} 2`) || !strings.Contains(rec.Body.String(), "latticeve_controller_leader 1") || !strings.Contains(rec.Body.String(), "latticeve_http_requests_total") {
		t.Fatalf("token GET /metrics = %d, body=%s", rec.Code, rec.Body.String())
	}

	// 2. Alert webhooks require system_admin.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/cluster/alert-webhooks", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin GET alert-webhooks = %d, want 403", rec.Code)
	}

	isAdmin = true
	sinkURL := "https://127.0.0.1:9/hook"
	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/alert-webhooks", strings.NewReader(`{"name":"ops","url":"`+sinkURL+`","secret":"s1","min_severity":"warning"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST alert-webhooks = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/alert-webhooks/99999999-9999-4999-8999-999999999999/test", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), sinkURL) || strings.Contains(rec.Body.String(), "127.0.0.1") {
		t.Fatalf("POST alert-webhooks/test unsafe target = %d, body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/cluster/alert-webhooks/99999999-9999-4999-8999-999999999999", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE alert-webhooks = %d, body=%s", rec.Code, rec.Body.String())
	}
}

type dynamicSysAuth struct {
	allowFn func() bool
}

func (d dynamicSysAuth) SystemAccess(context.Context, string, string, authz.Permission) (bool, error) {
	return d.allowFn(), nil
}
