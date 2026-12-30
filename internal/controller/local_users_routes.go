package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type localPasswordPolicyKey struct{}

func withLocalPasswordPolicy(store catalog.LocalUsers, next http.Handler) http.Handler {
	if store == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), localPasswordPolicyKey{}, store)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func enforceLocalPasswordPolicy(w http.ResponseWriter, r *http.Request, principal authn.Principal) bool {
	if principal.Issuer != authn.LocalAdminIssuer || principal.Subject == authn.LocalAdminSubject {
		return true
	}
	switch r.URL.Path {
	case "/auth/me", "/auth/change-password", "/auth/logout":
		return true
	}
	store, _ := r.Context().Value(localPasswordPolicyKey{}).(catalog.LocalUsers)
	if store == nil {
		return true
	}
	u, err := store.GetLocalUserBySubject(r.Context(), principal.Subject)
	if errors.Is(err, catalog.ErrNotFound) {
		return true
	}
	if err != nil {
		writeProblem(w, "authentication service unavailable", http.StatusServiceUnavailable)
		return false
	}
	if u.MustChangePassword {
		writeProblem(w, "password change required before accessing this resource", http.StatusForbidden)
		return false
	}
	return true
}

type LocalPasswordLoginStore interface {
	AuthenticateLocalPassword(ctx context.Context, username, password string, sessionHash []byte, csrfToken string, expiresAt time.Time) (authn.BrowserSession, catalog.LocalUser, error)
	RedeemLocalSetupWithPassword(ctx context.Context, codeHash []byte, username, password, displayName, email string, sessionHash []byte, csrfToken string, expiresAt time.Time) (authn.BrowserSession, catalog.LocalUser, error)
}

func localPasswordLogin(store LocalPasswordLoginStore, sessionTTL time.Duration) http.HandlerFunc {
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	origins := http.NewCrossOriginProtection()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if store == nil {
			writeProblem(w, "local password sign-in is disabled", http.StatusServiceUnavailable)
			return
		}
		if err := origins.Check(r); err != nil {
			writeProblem(w, "cross-origin sign-in is not allowed", http.StatusForbidden)
			return
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !decodeJSONWithLimit(w, r, 2048, &body) {
			return
		}
		if strings.TrimSpace(body.Username) == "" || body.Password == "" {
			writeProblem(w, "username and password are required", http.StatusBadRequest)
			return
		}
		sessionToken, err := randomAuthToken(32)
		if err != nil {
			writeProblem(w, "session creation failed", http.StatusInternalServerError)
			return
		}
		csrfToken, err := randomAuthToken(32)
		if err != nil {
			writeProblem(w, "session creation failed", http.StatusInternalServerError)
			return
		}
		sessionHash := sha256.Sum256([]byte(sessionToken))
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		_, user, err := store.AuthenticateLocalPassword(ctx, body.Username, body.Password, sessionHash[:], csrfToken, time.Now().UTC().Add(sessionTTL))
		switch {
		case errors.Is(err, catalog.ErrNotFound), errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid username or password", http.StatusUnauthorized)
		case errors.Is(err, catalog.ErrRateLimited):
			writeProblem(w, "account temporarily locked due to too many failed sign-in attempts", http.StatusTooManyRequests)
		case err != nil:
			writeProblem(w, "could not complete sign-in", http.StatusServiceUnavailable)
		default:
			setBrowserSessionCookie(w, r, sessionToken, sessionTTL)
			writeJSON(w, http.StatusOK, struct {
				Username           string `json:"username"`
				MustChangePassword bool   `json:"must_change_password"`
			}{
				Username:           user.Username,
				MustChangePassword: user.MustChangePassword,
			})
		}
	}
}

func changeLocalPassword(store catalog.LocalUsers) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, principal authn.Principal) {
		w.Header().Set("Cache-Control", "no-store")
		if store == nil {
			writeProblem(w, "local password management is disabled", http.StatusServiceUnavailable)
			return
		}
		if principal.Issuer != authn.LocalAdminIssuer || principal.Subject == authn.LocalAdminSubject {
			writeProblem(w, "only local password users can change their password", http.StatusForbidden)
			return
		}
		var body struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if !decodeJSONWithLimit(w, r, 2048, &body) {
			return
		}
		if body.CurrentPassword == "" || body.NewPassword == "" {
			writeProblem(w, "current_password and new_password are required", http.StatusBadRequest)
			return
		}
		var keepHash []byte
		if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
			sum := sha256.Sum256([]byte(cookie.Value))
			keepHash = sum[:]
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		err := store.ChangeLocalUserPassword(ctx, principal.Subject, body.CurrentPassword, body.NewPassword, keepHash)
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "new password must be 12-128 characters and differ from current password", http.StatusBadRequest)
		case errors.Is(err, catalog.ErrForbidden):
			writeProblem(w, "current password is incorrect", http.StatusForbidden)
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "local user not found", http.StatusNotFound)
		case err != nil:
			writeProblem(w, "could not change password", http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func listLocalUsers(store catalog.LocalUsers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "local users are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := store.ListLocalUsers(r.Context())
		if err != nil {
			writeProblem(w, "local users catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			LocalUsers []catalog.LocalUser `json:"local_users"`
		}{items})
	}
}

func createLocalUser(store catalog.LocalUsers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "local users are not configured", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Username           string `json:"username"`
			Password           string `json:"password"`
			Email              string `json:"email"`
			DisplayName        string `json:"display_name"`
			SystemRole         string `json:"system_role"`
			MustChangePassword bool   `json:"must_change_password"`
		}
		if !decodeJSONWithLimit(w, r, 4096, &body) {
			return
		}
		item, err := store.CreateLocalUser(r.Context(), catalog.LocalUserCreateSpec{
			Username:           body.Username,
			Password:           body.Password,
			Email:              body.Email,
			DisplayName:        body.DisplayName,
			SystemRole:         body.SystemRole,
			MustChangePassword: body.MustChangePassword,
		})
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid local user specification (username 2-64 chars, password 12-128 chars, system_role must be empty, system_admin, or system_reader)", http.StatusBadRequest)
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "a local user with that username already exists", http.StatusConflict)
		case err != nil:
			writeProblem(w, "local user could not be created", http.StatusInternalServerError)
		default:
			w.Header().Set("Location", "/api/v1/local-users/"+item.ID)
			writeJSON(w, http.StatusCreated, struct {
				LocalUser catalog.LocalUser `json:"local_user"`
			}{item})
		}
	}
}

func updateLocalUser(store catalog.LocalUsers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "local users are not configured", http.StatusServiceUnavailable)
			return
		}
		userID := r.PathValue("userID")
		if !catalog.ValidUUID(userID) {
			writeProblem(w, "userID must be a UUID", http.StatusBadRequest)
			return
		}
		var body struct {
			Email              *string `json:"email"`
			DisplayName        *string `json:"display_name"`
			State              *string `json:"state"`
			SystemRole         *string `json:"system_role"`
			Password           *string `json:"password"`
			MustChangePassword *bool   `json:"must_change_password"`
			Unlock             bool    `json:"unlock"`
		}
		if !decodeJSONWithLimit(w, r, 4096, &body) {
			return
		}
		item, err := store.UpdateLocalUser(r.Context(), userID, catalog.LocalUserUpdateSpec{
			Email:              body.Email,
			DisplayName:        body.DisplayName,
			State:              body.State,
			SystemRole:         body.SystemRole,
			Password:           body.Password,
			MustChangePassword: body.MustChangePassword,
			Unlock:             body.Unlock,
		})
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid local user update (password 12-128 chars, state active/disabled, system_role empty/system_admin/system_reader)", http.StatusBadRequest)
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "local user not found", http.StatusNotFound)
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "cannot disable or demote the last active system administrator", http.StatusConflict)
		case err != nil:
			writeProblem(w, "local user could not be updated", http.StatusInternalServerError)
		default:
			writeJSON(w, http.StatusOK, struct {
				LocalUser catalog.LocalUser `json:"local_user"`
			}{item})
		}
	}
}

func deleteLocalUser(store catalog.LocalUsers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "local users are not configured", http.StatusServiceUnavailable)
			return
		}
		userID := r.PathValue("userID")
		if !catalog.ValidUUID(userID) {
			writeProblem(w, "userID must be a UUID", http.StatusBadRequest)
			return
		}
		err := store.DeleteLocalUser(r.Context(), userID)
		switch {
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "local user not found", http.StatusNotFound)
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "cannot delete the last active system administrator", http.StatusConflict)
		case err != nil:
			writeProblem(w, "local user could not be deleted", http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
