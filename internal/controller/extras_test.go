package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeExtrasStore struct {
	quotas  []catalog.QuotaUsage
	keys    map[string]catalog.SSHKey
	invites map[string]catalog.Invite
}

func (f *fakeExtrasStore) GetProjectQuotas(_ context.Context, _ string) ([]catalog.QuotaUsage, error) {
	return f.quotas, nil
}

func (f *fakeExtrasStore) ListSSHKeys(_ context.Context, projectID string) ([]catalog.SSHKey, error) {
	var out []catalog.SSHKey
	for _, k := range f.keys {
		if k.ProjectID == projectID {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeExtrasStore) CreateSSHKey(_ context.Context, spec catalog.SSHKeySpec) (catalog.SSHKey, string, error) {
	k := catalog.SSHKey{
		ID: "00000000-0000-4000-8000-000000000501", ProjectID: spec.ProjectID,
		Name: spec.Name, PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:testfp",
		CreatedAt: time.Now(),
	}
	f.keys[k.ID] = k
	if spec.PublicKey == "" {
		return k, "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n", nil
	}
	return k, "", nil
}

func (f *fakeExtrasStore) DeleteSSHKey(_ context.Context, projectID, keyID string) error {
	k, ok := f.keys[keyID]
	if !ok || k.ProjectID != projectID {
		return catalog.ErrNotFound
	}
	delete(f.keys, keyID)
	return nil
}

func (f *fakeExtrasStore) ListInvites(_ context.Context, scope, scopeID string) ([]catalog.Invite, error) {
	var out []catalog.Invite
	for _, inv := range f.invites {
		if inv.Scope == scope && (inv.ProjectID == scopeID || inv.AccountID == scopeID) {
			out = append(out, inv)
		}
	}
	return out, nil
}

func (f *fakeExtrasStore) CreateInvite(_ context.Context, actor catalog.Principal, spec catalog.InviteSpec) (catalog.Invite, string, error) {
	inv := catalog.Invite{
		ID: "00000000-0000-4000-8000-000000000502", Scope: spec.Scope,
		Email: spec.Email, Role: spec.Role, State: "pending",
		ExpiresAt: time.Now().Add(72 * time.Hour), InvitedBySubject: actor.Subject,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if spec.Scope == "project" {
		inv.ProjectID = spec.ScopeID
	} else {
		inv.AccountID = spec.ScopeID
	}
	f.invites[inv.ID] = inv
	return inv, "inv-tok-123", nil
}

func (f *fakeExtrasStore) RevokeInvite(_ context.Context, _, _, inviteID string) error {
	inv, ok := f.invites[inviteID]
	if !ok {
		return catalog.ErrNotFound
	}
	inv.State = "revoked"
	f.invites[inviteID] = inv
	return nil
}

func (f *fakeExtrasStore) AcceptInvite(_ context.Context, actor catalog.Principal, rawToken string) (catalog.Invite, catalog.Member, error) {
	if rawToken != "inv-tok-123" {
		return catalog.Invite{}, catalog.Member{}, catalog.ErrNotFound
	}
	inv := f.invites["00000000-0000-4000-8000-000000000502"]
	inv.State = "accepted"
	inv.AcceptedBySubject = actor.Subject
	f.invites[inv.ID] = inv
	return inv, catalog.Member{ID: "m1", Issuer: actor.Issuer, Subject: actor.Subject, PrincipalType: actor.Type, Role: inv.Role}, nil
}

func TestParityBatch2And3Routes(t *testing.T) {
	projID := "00000000-0000-4000-8000-000000000001"
	lim := int64(10)
	auth := allowAllProjectsAuth{}
	extras := &fakeExtrasStore{
		quotas:  []catalog.QuotaUsage{{Resource: "vcpus", Used: 2, Limit: &lim}},
		keys:    map[string]catalog.SSHKey{},
		invites: map[string]catalog.Invite{},
	}

	h := HandlerWithOptions(HandlerOptions{
		Accounts:          accountStore{},
		Projects:          &projectStore{},
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		Extras:            extras,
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
		h.ServeHTTP(w, r)
		return w
	}

	if w := req(http.MethodGet, "/auth/me", nil); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"system_admin":true`)) {
		t.Fatalf("/auth/me = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/accounts", nil); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"account-id"`)) {
		t.Fatalf("GET /accounts = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/projects/"+projID+"/jobs", nil); w.Code != http.StatusOK {
		t.Fatalf("GET /jobs = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/projects/"+projID+"/quotas", nil); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"vcpus"`)) {
		t.Fatalf("GET /quotas = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/ssh-keys", map[string]any{"name": "ops-key"}); w.Code != http.StatusCreated || !bytes.Contains(w.Body.Bytes(), []byte(`OPENSSH PRIVATE KEY`)) {
		t.Fatalf("POST /ssh-keys = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/ssh-keys/00000000-0000-4000-8000-000000000501", nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE /ssh-keys = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/invites", map[string]any{"email": "dev@example.com", "role": "project_operator"}); w.Code != http.StatusCreated || !bytes.Contains(w.Body.Bytes(), []byte(`inv-tok-123`)) {
		t.Fatalf("POST /invites = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/invites/accept", map[string]any{"token": "inv-tok-123"}); w.Code != http.StatusOK {
		t.Fatalf("POST /invites/accept = %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/invites/00000000-0000-4000-8000-000000000502", nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE /invites = %d %s", w.Code, w.Body.String())
	}
}

func TestCreateTokenSessionPersistsCookieAcrossRequests(t *testing.T) {
	auth := allowAllProjectsAuth{}
	sessions := newFakeSessionStore()

	h := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		Sessions:          sessions,
	})

	// Missing bearer token -> 401
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/auth/session", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("POST /auth/session without bearer = %d, want 401", w.Code)
	}

	// Valid bearer token -> 200 with HttpOnly SameSite=Lax session cookie + csrf_token
	r := httptest.NewRequest(http.MethodPost, "/auth/session", nil)
	r.Header.Set("Authorization", "Bearer tok")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /auth/session = %d %s, want 200", w.Code, w.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected session cookie: %+v", sessionCookie)
	}
	var body struct {
		Subject      string `json:"subject"`
		CSRFToken    string `json:"csrf_token"`
		Capabilities struct {
			SystemAdmin bool `json:"system_admin"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /auth/session body: %v", err)
	}
	if body.Subject == "" || body.CSRFToken == "" || !body.Capabilities.SystemAdmin {
		t.Fatalf("unexpected /auth/session payload: %+v", body)
	}

	// Subsequent GET /auth/me with only the cookie -> 200
	r = httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(body.CSRFToken)) {
		t.Fatalf("GET /auth/me with cookie = %d %s", w.Code, w.Body.String())
	}

	// Logout with cookie + CSRF token -> 204, then cookie is rejected
	r = httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	r.AddCookie(sessionCookie)
	r.Header.Set("X-CSRF-Token", body.CSRFToken)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("POST /auth/logout = %d %s, want 204", w.Code, w.Body.String())
	}

	r = httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("GET /auth/me after logout = %d, want 401", w.Code)
	}
}
