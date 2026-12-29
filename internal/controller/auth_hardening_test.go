package controller

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

func TestAuthWrappersDoNotLeakAuthTimeoutContext(t *testing.T) {
	projectID := "00000000-0000-4000-8000-000000000001"
	accountID := "00000000-0000-4000-8000-000000000002"
	check := func(t *testing.T) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			if _, hasDeadline := r.Context().Deadline(); hasDeadline {
				t.Error("downstream handler received the authentication timeout context")
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if err := r.Context().Err(); err != nil {
				t.Errorf("downstream handler context already canceled: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
	handlers := []struct {
		name string
		path string
		req  func(*testing.T) *http.Request
		next http.Handler
	}{
		{
			name: "system",
			path: "/api/v1/zones",
			next: requireSystemWithSessions(allowAllProjectsAuth{}, nil, allowAllProjectsAuth{}, authz.View, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				check(t)(w, r)
			})),
		},
		{
			name: "authentication",
			path: "/api/v1/projects",
			next: requireAuthenticationWithSessions(allowAllProjectsAuth{}, nil, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
				check(t)(w, r)
			}),
		},
		{
			name: "project",
			path: "/api/v1/projects/" + projectID + "/vms",
			next: requireProjectWithSessions(allowAllProjectsAuth{}, nil, allowAllProjectsAuth{}, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
				check(t)(w, r)
			}),
		},
		{
			name: "account",
			path: "/api/v1/accounts/" + accountID + "/projects",
			next: requireAccountWithSessions(allowAllProjectsAuth{}, nil, allowAllProjectsAuth{}, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
				check(t)(w, r)
			}),
		},
	}
	for _, tc := range handlers {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Authorization", "Bearer good")
			if strings.Contains(tc.path, "/projects/") {
				req.SetPathValue("projectID", projectID)
			}
			if strings.Contains(tc.path, "/accounts/") {
				req.SetPathValue("accountID", accountID)
			}
			rec := httptest.NewRecorder()
			tc.next.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

type fixedPrincipalStates bool

func (s fixedPrincipalStates) PrincipalActive(context.Context, string, string) (bool, error) {
	return bool(s), nil
}

func TestDisabledPrincipalCannotUseSessionOrAuthOnlyRoutes(t *testing.T) {
	sessions := newFakeSessionStore()
	tokenHash := sha256.Sum256([]byte("disabled-session"))
	if err := sessions.CreateBrowserSession(context.Background(), tokenHash[:], authn.BrowserSession{
		Issuer: "https://idp.test", Subject: "disabled-user", PrincipalType: "user",
		CSRFToken: strings.Repeat("c", 32), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	ops := &fakeOpsStore{}
	extras := &fakeExtrasStore{invites: map[string]catalog.Invite{}}
	handler := HandlerWithOptions(HandlerOptions{
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "disabled-user", Type: "user"}},
		PrincipalStates:   fixedPrincipalStates(false),
		Sessions:          sessions,
		Projects:          &projectStore{},
		Ops:               ops,
		Extras:            extras,
		AccountAuthorizer: allowAllProjectsAuth{},
		Authorizer:        allowAllProjectsAuth{},
	})
	for _, tc := range []struct {
		name, method, path, body, cookie string
	}{
		{"bearer api key mint", http.MethodPost, "/api/v1/api-keys", `{"name":"stolen"}`, ""},
		{"bearer invite accept", http.MethodPost, "/api/v1/invites/accept", `{"token":"invite-token"}`, ""},
		{"session auth me", http.MethodGet, "/auth/me", "", "disabled-session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tc.cookie})
			} else {
				req.Header.Set("Authorization", "Bearer good")
			}
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-CSRF-Token", strings.Repeat("c", 32))
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s, want 401", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAuditMiddlewareOnlyScopesAuthorizedProjectPaths(t *testing.T) {
	projectID := "00000000-0000-4000-8000-000000000011"
	networkID := "00000000-0000-4000-8000-000000000012"
	authenticator := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "actor", Type: "user"}}
	ops := &fakeOpsStore{}
	denied := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     authenticator,
		Authorizer:        &fakeSystemAuthorizer{},
		AccountAuthorizer: consoleAuthorizer{allow: false},
		Ops:               ops,
	})
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projectID+"/networks/"+networkID, nil)
	req.Header.Set("Authorization", "Bearer good")
	rec := httptest.NewRecorder()
	denied.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthorized delete status=%d body=%s", rec.Code, rec.Body.String())
	}

	allowed := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     authenticator,
		Authorizer:        &fakeSystemAuthorizer{},
		AccountAuthorizer: consoleAuthorizer{allow: true},
		Ops:               ops,
	})
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projectID+"/networks/"+networkID, nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	allowed.ServeHTTP(rec, req)
	if rec.Code < 200 || rec.Code >= 300 {
		t.Fatalf("authorized delete status=%d body=%s", rec.Code, rec.Body.String())
	}

	ops.mu.Lock()
	events := append([]catalog.Event(nil), ops.events...)
	ops.mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("audit events=%d, want 2", len(events))
	}
	// Newest event first (fakeOpsStore prepends).
	if events[0].ProjectID != projectID {
		t.Fatalf("authorized event project=%q, want %q", events[0].ProjectID, projectID)
	}
	if events[1].ProjectID != "" {
		t.Fatalf("unauthorized path project leaked into audit scope: %q", events[1].ProjectID)
	}
}
