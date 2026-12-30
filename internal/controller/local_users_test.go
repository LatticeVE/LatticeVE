package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeLocalUsersStore struct {
	users      map[string]catalog.LocalUser
	sessions   map[string]authn.BrowserSession
	authErr    error
	changeErr  error
	setupUser  string
	setupPW    string
	lastChange struct {
		username, cur, next string
		keepHash            []byte
	}
}

func (f *fakeLocalUsersStore) CreateBrowserSession(_ context.Context, hash []byte, s authn.BrowserSession) error {
	if f.sessions == nil {
		f.sessions = map[string]authn.BrowserSession{}
	}
	f.sessions[string(hash)] = s
	return nil
}

func (f *fakeLocalUsersStore) GetBrowserSession(_ context.Context, hash []byte) (authn.BrowserSession, error) {
	if s, ok := f.sessions[string(hash)]; ok {
		return s, nil
	}
	return authn.BrowserSession{}, catalog.ErrNotFound
}

func (f *fakeLocalUsersStore) RevokeBrowserSession(_ context.Context, hash []byte) error {
	delete(f.sessions, string(hash))
	return nil
}

func (f *fakeLocalUsersStore) LocalAccessStatus(context.Context) (authn.LocalAccessStatus, error) {
	return authn.LocalAccessStatus{SetupRequired: false, LocalSignIn: true, LocalPasswordEnabled: len(f.users) > 0}, nil
}

func (f *fakeLocalUsersStore) RedeemLocalAccess(context.Context, authn.LocalAccessPurpose, []byte, []byte, string, time.Time) (authn.BrowserSession, error) {
	return authn.BrowserSession{}, catalog.ErrNotFound
}

func (f *fakeLocalUsersStore) RedeemLocalSetupWithPassword(_ context.Context, _ []byte, username, password, _, _ string, hash []byte, csrf string, exp time.Time) (authn.BrowserSession, catalog.LocalUser, error) {
	f.setupUser = username
	f.setupPW = password
	s := authn.BrowserSession{Issuer: authn.LocalAdminIssuer, Subject: username, PrincipalType: "user", CSRFToken: csrf, ExpiresAt: exp}
	_ = f.CreateBrowserSession(context.Background(), hash, s)
	return s, catalog.LocalUser{ID: "00000000-0000-4000-8000-000000000099", Username: username, State: "active", SystemRole: "system_admin"}, nil
}

func (f *fakeLocalUsersStore) AuthenticateLocalPassword(_ context.Context, username, _ string, hash []byte, csrf string, exp time.Time) (authn.BrowserSession, catalog.LocalUser, error) {
	if f.authErr != nil {
		return authn.BrowserSession{}, catalog.LocalUser{}, f.authErr
	}
	u, ok := f.users[username]
	if !ok {
		return authn.BrowserSession{}, catalog.LocalUser{}, catalog.ErrNotFound
	}
	s := authn.BrowserSession{Issuer: authn.LocalAdminIssuer, Subject: u.Username, PrincipalType: "user", CSRFToken: csrf, ExpiresAt: exp}
	_ = f.CreateBrowserSession(context.Background(), hash, s)
	return s, u, nil
}

func (f *fakeLocalUsersStore) ListLocalUsers(context.Context) ([]catalog.LocalUser, error) {
	out := make([]catalog.LocalUser, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, u)
	}
	return out, nil
}

func (f *fakeLocalUsersStore) GetLocalUserBySubject(_ context.Context, subject string) (catalog.LocalUser, error) {
	if u, ok := f.users[subject]; ok {
		return u, nil
	}
	return catalog.LocalUser{}, catalog.ErrNotFound
}

func (f *fakeLocalUsersStore) CreateLocalUser(_ context.Context, spec catalog.LocalUserCreateSpec) (catalog.LocalUser, error) {
	u := catalog.LocalUser{
		ID: "00000000-0000-4000-8000-000000000051", PrincipalID: "00000000-0000-4000-8000-000000000052",
		Username: spec.Username, DisplayName: spec.DisplayName, Email: spec.Email,
		State: "active", SystemRole: spec.SystemRole, MustChangePassword: spec.MustChangePassword,
	}
	f.users[spec.Username] = u
	return u, nil
}

func (f *fakeLocalUsersStore) UpdateLocalUser(_ context.Context, userID string, spec catalog.LocalUserUpdateSpec) (catalog.LocalUser, error) {
	for k, u := range f.users {
		if u.ID == userID {
			if spec.State != nil {
				u.State = *spec.State
			}
			f.users[k] = u
			return u, nil
		}
	}
	return catalog.LocalUser{}, catalog.ErrNotFound
}

func (f *fakeLocalUsersStore) DeleteLocalUser(_ context.Context, userID string) error {
	for k, u := range f.users {
		if u.ID == userID {
			delete(f.users, k)
			return nil
		}
	}
	return catalog.ErrNotFound
}

func (f *fakeLocalUsersStore) ChangeLocalUserPassword(_ context.Context, username, cur, next string, keepHash []byte) error {
	f.lastChange.username = username
	f.lastChange.cur = cur
	f.lastChange.next = next
	f.lastChange.keepHash = append([]byte(nil), keepHash...)
	if f.changeErr != nil {
		return f.changeErr
	}
	if u, ok := f.users[username]; ok {
		u.MustChangePassword = false
		f.users[username] = u
	}
	return nil
}

type staticAdminAuthz struct{}

func (staticAdminAuthz) SystemAccess(_ context.Context, issuer, subject string, _ authz.Permission) (bool, error) {
	return issuer == authn.LocalAdminIssuer && subject == "alice", nil
}

func TestLocalPasswordLoginChangeAndCRUDRoutes(t *testing.T) {
	store := &fakeLocalUsersStore{
		users: map[string]catalog.LocalUser{
			"alice": {
				ID: "00000000-0000-4000-8000-000000000010", PrincipalID: "00000000-0000-4000-8000-000000000011",
				Username: "alice", State: "active", SystemRole: "system_admin", MustChangePassword: true,
			},
		},
	}
	h := HandlerWithOptions(HandlerOptions{
		LocalAccess: store,
		LocalUsers:  store,
		Authorizer:  staticAdminAuthz{},
	})

	// 1. Cross-origin password login is blocked.
	req := httptest.NewRequest(http.MethodPost, "http://controller.example/auth/password-login", strings.NewReader(`{"username":"alice","password":"correct-horse-battery"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin password-login status = %d, want 403", rec.Code)
	}

	// 2. Valid password login sets HttpOnly cookie and returns must_change_password.
	req = httptest.NewRequest(http.MethodPost, "http://controller.example/auth/password-login", strings.NewReader(`{"username":"alice","password":"correct-horse-battery"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password-login status = %d body=%s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		Username           string `json:"username"`
		MustChangePassword bool   `json:"must_change_password"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil || loginResp.Username != "alice" || !loginResp.MustChangePassword {
		t.Fatalf("unexpected password-login response: %s err=%v", rec.Body.String(), err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}
	sessionCookie := cookies[0]

	// 3. GET /auth/me enriches local_user and must_change_password + CSRF token.
	meReq := httptest.NewRequest(http.MethodGet, "http://controller.example/auth/me", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("/auth/me status = %d body=%s", meRec.Code, meRec.Body.String())
	}
	var meBody struct {
		LocalUser          bool   `json:"local_user"`
		MustChangePassword bool   `json:"must_change_password"`
		CSRFToken          string `json:"csrf_token"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meBody); err != nil || !meBody.LocalUser || !meBody.MustChangePassword || meBody.CSRFToken == "" {
		t.Fatalf("unexpected /auth/me response: %s", meRec.Body.String())
	}

	// 3b. Direct API access while must_change_password=true MUST be rejected with 403.
	blockedReq := httptest.NewRequest(http.MethodGet, "http://controller.example/api/v1/local-users", nil)
	blockedReq.AddCookie(sessionCookie)
	blockedRec := httptest.NewRecorder()
	h.ServeHTTP(blockedRec, blockedReq)
	if blockedRec.Code != http.StatusForbidden || !strings.Contains(blockedRec.Body.String(), "password change required") {
		t.Fatalf("expected 403 password change required on direct API call, got %d body=%s", blockedRec.Code, blockedRec.Body.String())
	}

	// 4. POST /auth/change-password succeeds with CSRF token and passes keepSessionHash.
	chgReq := httptest.NewRequest(http.MethodPost, "http://controller.example/auth/change-password", strings.NewReader(`{"current_password":"correct-horse-battery","new_password":"new-strong-password-123"}`))
	chgReq.Header.Set("Content-Type", "application/json")
	chgReq.Header.Set("X-CSRF-Token", meBody.CSRFToken)
	chgReq.AddCookie(sessionCookie)
	chgRec := httptest.NewRecorder()
	h.ServeHTTP(chgRec, chgReq)
	if chgRec.Code != http.StatusNoContent {
		t.Fatalf("change-password status = %d body=%s", chgRec.Code, chgRec.Body.String())
	}
	if store.lastChange.username != "alice" || len(store.lastChange.keepHash) != 32 {
		t.Fatalf("unexpected change-password args: %+v", store.lastChange)
	}

	// 5. Lockout maps ErrRateLimited -> 429.
	store.authErr = catalog.ErrRateLimited
	lockReq := httptest.NewRequest(http.MethodPost, "http://controller.example/auth/password-login", strings.NewReader(`{"username":"alice","password":"bad-password-1234"}`))
	lockReq.Header.Set("Content-Type", "application/json")
	lockRec := httptest.NewRecorder()
	h.ServeHTTP(lockRec, lockReq)
	if lockRec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked login status = %d, want 429", lockRec.Code)
	}
	store.authErr = nil

	// 6. Admin CRUD /api/v1/local-users works with session + CSRF.
	createReq := httptest.NewRequest(http.MethodPost, "http://controller.example/api/v1/local-users", strings.NewReader(`{"username":"bob","password":"bobs-super-secret-pw","system_role":"system_reader"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-CSRF-Token", meBody.CSRFToken)
	createReq.AddCookie(sessionCookie)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/local-users status = %d body=%s", createRec.Code, createRec.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "http://controller.example/api/v1/local-users", nil)
	listReq.AddCookie(sessionCookie)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"bob"`) {
		t.Fatalf("GET /api/v1/local-users status = %d body=%s", listRec.Code, listRec.Body.String())
	}

	// 7. POST /auth/setup accepts optional username+password.
	rawCode := bytes.Repeat([]byte{0x42}, authn.LocalAccessCodeBytes)
	setupBody, _ := json.Marshal(map[string]string{
		"code":     base64.RawURLEncoding.EncodeToString(rawCode),
		"username": "initadmin",
		"password": "initial-admin-password",
	})
	setupReq := httptest.NewRequest(http.MethodPost, "http://controller.example/auth/setup", bytes.NewReader(setupBody))
	setupReq.Header.Set("Content-Type", "application/json")
	setupRec := httptest.NewRecorder()
	h.ServeHTTP(setupRec, setupReq)
	if setupRec.Code != http.StatusNoContent || store.setupUser != "initadmin" {
		t.Fatalf("POST /auth/setup with password status = %d user=%q body=%s", setupRec.Code, store.setupUser, setupRec.Body.String())
	}
}
