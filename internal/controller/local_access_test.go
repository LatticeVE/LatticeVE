package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

type localAccessHandlerStore struct {
	*fakeSessionStore
	status authn.LocalAccessStatus
	redeem func(authn.LocalAccessPurpose, []byte) error
}

func (s localAccessHandlerStore) LocalAccessStatus(context.Context) (authn.LocalAccessStatus, error) {
	return s.status, nil
}

func (s localAccessHandlerStore) RedeemLocalAccess(ctx context.Context, purpose authn.LocalAccessPurpose, codeHash, sessionHash []byte, csrf string, expiry time.Time) (authn.BrowserSession, error) {
	if err := s.redeem(purpose, codeHash); err != nil {
		return authn.BrowserSession{}, err
	}
	session := authn.BrowserSession{Issuer: authn.LocalAdminIssuer, Subject: authn.LocalAdminSubject, PrincipalType: "user", CSRFToken: csrf, ExpiresAt: expiry}
	return session, s.CreateBrowserSession(ctx, sessionHash, session)
}

func TestLocalAccessBrowserSession(t *testing.T) {
	code := bytes.Repeat([]byte{'s'}, authn.LocalAccessCodeBytes)
	hash := sha256.Sum256(code)
	used := false
	store := localAccessHandlerStore{
		fakeSessionStore: newFakeSessionStore(),
		status:           authn.LocalAccessStatus{SetupRequired: true},
		redeem: func(purpose authn.LocalAccessPurpose, digest []byte) error {
			if purpose == authn.LocalAccessLogin {
				return catalog.ErrConflict
			}
			if used || !bytes.Equal(digest, hash[:]) {
				return catalog.ErrNotFound
			}
			used = true
			return nil
		},
	}
	handler := HandlerWithOptions(HandlerOptions{
		LocalAccess: store,
		Authorizer:  &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: true, authz.Admin: true}},
	})
	status := httptest.NewRecorder()
	handler.ServeHTTP(status, httptest.NewRequest(http.MethodGet, "/auth/setup", nil))
	if status.Code != http.StatusOK || status.Header().Get("Cache-Control") != "no-store" || !strings.Contains(status.Body.String(), `"setup_required":true`) {
		t.Fatalf("setup status = %d %s", status.Code, status.Body.String())
	}
	body := `{"code":"` + base64.RawURLEncoding.EncodeToString(code) + `"}`
	for _, tc := range []struct {
		name, path, body, origin, contentType string
		status                                int
	}{
		{"cross-origin", "/auth/setup", body, "https://other.example", "application/json", http.StatusForbidden},
		{"malformed", "/auth/setup", `{"code":"short"}`, "", "application/json", http.StatusBadRequest},
		{"form", "/auth/setup", body, "", "application/x-www-form-urlencoded", http.StatusUnsupportedMediaType},
		{"wrong-purpose", "/auth/local-login", body, "", "application/json", http.StatusConflict},
		{"setup", "/auth/setup", body, "https://controller.example", "application/json", http.StatusNoContent},
		{"replay", "/auth/setup", body, "", "application/json", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "https://controller.example"+tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.contentType)
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			cookies := w.Result().Cookies()
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if tc.status != http.StatusNoContent {
				if len(cookies) != 0 {
					t.Fatal("rejected request set a session cookie")
				}
				return
			}
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" {
				t.Fatal("setup did not issue a protected session cookie")
			}
			who := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
			who.AddCookie(cookies[0])
			me := httptest.NewRecorder()
			handler.ServeHTTP(me, who)
			if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), `"subject":"`+authn.LocalAdminSubject+`"`) || !strings.Contains(me.Body.String(), `"system_admin":true`) || !strings.Contains(me.Body.String(), `"csrf_token":`) {
				t.Fatalf("setup session was not usable: %d", me.Code)
			}
		})
	}
}

func TestLocalAccessDisabledRejectsExistingLocalSession(t *testing.T) {
	store := newFakeSessionStore()
	handler := HandlerWithOptions(HandlerOptions{Sessions: store})
	for _, tc := range []struct {
		issuer string
		status int
	}{
		{authn.LocalAdminIssuer, http.StatusUnauthorized},
		{"https://idp.example", http.StatusOK},
	} {
		tokenHash := sha256.Sum256([]byte(tc.issuer))
		if err := store.CreateBrowserSession(context.Background(), tokenHash[:], authn.BrowserSession{Issuer: tc.issuer, Subject: "user", PrincipalType: "user"}); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
		r.Header.Set("Cookie", sessionCookieName+"="+tc.issuer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("issuer %q: status=%d, want %d", tc.issuer, w.Code, tc.status)
		}
	}
}
