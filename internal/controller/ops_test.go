package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeOpsStore struct {
	mu      sync.Mutex
	events  []catalog.Event
	alerts  []catalog.Alert
	apiKeys []struct {
		item   catalog.APIKey
		secret [32]byte
	}
}

func (f *fakeOpsStore) RecordEvent(_ context.Context, spec catalog.EventSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append([]catalog.Event{{
		ID:           "00000000-0000-0000-0000-000000000001",
		ProjectID:    spec.ProjectID,
		ActorIssuer:  spec.ActorIssuer,
		ActorSubject: spec.ActorSubject,
		Category:     spec.Category,
		Action:       spec.Action,
		ResourceType: spec.ResourceType,
		ResourceID:   spec.ResourceID,
		Level:        spec.Level,
		Message:      spec.Message,
		CreatedAt:    time.Now().UTC(),
	}}, f.events...)
	return nil
}

func (f *fakeOpsStore) ListEvents(_ context.Context, projectID string, _ int) ([]catalog.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]catalog.Event, 0, len(f.events))
	for _, ev := range f.events {
		if projectID == "" || ev.ProjectID == projectID {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (f *fakeOpsStore) ListAlerts(_ context.Context, state string) ([]catalog.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]catalog.Alert, 0, len(f.alerts))
	for _, a := range f.alerts {
		if state == "" || a.State == state {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeOpsStore) CreateAlert(_ context.Context, spec catalog.AlertSpec) (catalog.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := catalog.Alert{
		ID:           "11111111-1111-1111-1111-111111111111",
		ZoneID:       spec.ZoneID,
		Severity:     spec.Severity,
		Category:     spec.Category,
		Title:        spec.Title,
		Message:      spec.Message,
		ResourceType: spec.ResourceType,
		ResourceID:   spec.ResourceID,
		State:        "open",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	f.alerts = append([]catalog.Alert{a}, f.alerts...)
	return a, nil
}

func (f *fakeOpsStore) UpdateAlertState(_ context.Context, alertID, state, actor string) (catalog.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, a := range f.alerts {
		if a.ID == alertID {
			a.State = state
			a.AcknowledgedBy = actor
			a.UpdatedAt = time.Now().UTC()
			f.alerts[i] = a
			return a, nil
		}
	}
	return catalog.Alert{}, catalog.ErrNotFound
}

func (f *fakeOpsStore) ListAPIKeys(_ context.Context, issuer, subject string) ([]catalog.APIKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]catalog.APIKey, 0)
	for _, k := range f.apiKeys {
		if k.item.Issuer == issuer && k.item.Subject == subject {
			out = append(out, k.item)
		}
	}
	return out, nil
}

func (f *fakeOpsStore) CreateAPIKey(_ context.Context, p catalog.Principal, spec catalog.APIKeySpec) (catalog.APIKey, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	secret := "lve_ak_deadbeef_testsecretvalue"
	item := catalog.APIKey{
		ID:            "22222222-2222-2222-2222-222222222222",
		Name:          spec.Name,
		KeyPrefix:     "lve_ak_deadbeef",
		Issuer:        p.Issuer,
		Subject:       p.Subject,
		PrincipalType: p.Type,
		State:         "active",
		CreatedAt:     time.Now().UTC(),
	}
	f.apiKeys = append(f.apiKeys, struct {
		item   catalog.APIKey
		secret [32]byte
	}{item: item, secret: sha256.Sum256([]byte(secret))})
	return item, secret, nil
}

func (f *fakeOpsStore) RevokeAPIKey(_ context.Context, issuer, subject, keyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, k := range f.apiKeys {
		if k.item.ID == keyID && k.item.Issuer == issuer && k.item.Subject == subject && k.item.State == "active" {
			f.apiKeys[i].item.State = "revoked"
			return nil
		}
	}
	return catalog.ErrNotFound
}

func (f *fakeOpsStore) AuthenticateAPIKey(_ context.Context, rawKey string) (catalog.Principal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := sha256.Sum256([]byte(rawKey))
	for _, k := range f.apiKeys {
		if k.secret == sum && k.item.State == "active" {
			return catalog.Principal{Issuer: k.item.Issuer, Subject: k.item.Subject, Type: k.item.PrincipalType}, nil
		}
	}
	return catalog.Principal{}, catalog.ErrNotFound
}

func TestOpsAPIKeysAlertsAndEvents(t *testing.T) {
	ops := &fakeOpsStore{}
	auth := allowAllProjectsAuth{}
	handler := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		Ops:               ops,
	})

	// 1. Create an API key with the admin bearer token
	req := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewBufferString(`{"name":"ci-runner"}`))
	req.Header.Set("Authorization", "Bearer admin-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create API key status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created struct {
		APIKey catalog.APIKey `json:"api_key"`
		Secret string         `json:"secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode api key response: %v", err)
	}
	if created.Secret == "" {
		t.Fatal("expected one-time API key secret")
	}

	// 2. Authenticate via X-API-Key to create and acknowledge an alert
	alertReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts", bytes.NewBufferString(`{"severity":"warning","category":"capacity","title":"High memory"}`))
	alertReq.Header.Set("X-API-Key", created.Secret)
	alertReq.Header.Set("Content-Type", "application/json")
	alertRec := httptest.NewRecorder()
	handler.ServeHTTP(alertRec, alertReq)
	if alertRec.Code != http.StatusCreated {
		t.Fatalf("create alert via X-API-Key status = %d, body = %s", alertRec.Code, alertRec.Body.String())
	}

	ackReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/11111111-1111-1111-1111-111111111111/acknowledge", nil)
	ackReq.Header.Set("Authorization", "Bearer "+created.Secret)
	ackRec := httptest.NewRecorder()
	handler.ServeHTTP(ackRec, ackReq)
	if ackRec.Code != http.StatusOK {
		t.Fatalf("ack alert status = %d, body = %s", ackRec.Code, ackRec.Body.String())
	}

	// 3. Verify events were recorded by auditMiddleware
	evReq := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	evReq.Header.Set("X-API-Key", created.Secret)
	evRec := httptest.NewRecorder()
	handler.ServeHTTP(evRec, evReq)
	if evRec.Code != http.StatusOK {
		t.Fatalf("list events status = %d, body = %s", evRec.Code, evRec.Body.String())
	}
	var evResp struct {
		Events []catalog.Event `json:"events"`
	}
	if err := json.Unmarshal(evRec.Body.Bytes(), &evResp); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	if len(evResp.Events) < 3 {
		t.Fatalf("expected >= 3 audit events, got %d", len(evResp.Events))
	}

	// 4. Revoke the API key and confirm it is rejected afterward
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/api-keys/"+created.APIKey.ID, nil)
	delReq.Header.Set("X-API-Key", created.Secret)
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("revoke API key status = %d, body = %s", delRec.Code, delRec.Body.String())
	}

	rejectedReq := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	rejectedReq.Header.Set("X-API-Key", created.Secret)
	rejectedRec := httptest.NewRecorder()
	handler.ServeHTTP(rejectedRec, rejectedReq)
	if rejectedRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked API key, got %d", rejectedRec.Code)
	}

	_ = authn.ErrUnauthenticated
}

type quotaOpsStore struct {
	fakeOpsStore
}

func (*quotaOpsStore) CreateAPIKey(context.Context, catalog.Principal, catalog.APIKeySpec) (catalog.APIKey, string, error) {
	return catalog.APIKey{}, "", catalog.ErrQuotaExceeded
}

func TestCreateAPIKeyQuotaMapsTo429AndDeleteProjectAuditClearsProjectID(t *testing.T) {
	auth := allowAllProjectsAuth{}
	h := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		Ops:               &quotaOpsStore{},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewBufferString(`{"name":"too-many"}`))
	req.Header.Set("Authorization", "Bearer admin-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("create API key over quota status = %d, want 429 (%s)", rec.Code, rec.Body.String())
	}

	ops := &fakeOpsStore{}
	projID := "00000000-0000-4000-8000-000000000777"
	am := auditMiddleware(ops, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAuditPrincipal(r.Context(), authn.Principal{Issuer: "iss", Subject: "admin", Type: "user"})
		setAuditProject(r.Context(), projID)
		w.WriteHeader(http.StatusNoContent)
	}))
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projID, nil)
	delRec := httptest.NewRecorder()
	am.ServeHTTP(delRec, delReq)
	if len(ops.events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(ops.events))
	}
	if ops.events[0].ProjectID != "" || ops.events[0].ResourceID != projID {
		t.Fatalf("expected project deletion audit to clear project_id and keep resource_id=%s, got %+v", projID, ops.events[0])
	}
}
