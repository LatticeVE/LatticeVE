package controller

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/version"
)

type LocalAccessStore interface {
	SessionStore
	LocalAccessStatus(context.Context) (authn.LocalAccessStatus, error)
	RedeemLocalAccess(ctx context.Context, purpose authn.LocalAccessPurpose, codeHash, sessionHash []byte, csrfToken string, expiresAt time.Time) (authn.BrowserSession, error)
}

type federatedSessions struct {
	SessionStore
	allowLocalUsers bool
}

func (s federatedSessions) GetBrowserSession(ctx context.Context, tokenHash []byte) (authn.BrowserSession, error) {
	session, err := s.SessionStore.GetBrowserSession(ctx, tokenHash)
	if err == nil && session.Issuer == authn.LocalAdminIssuer {
		if !s.allowLocalUsers || session.Subject == authn.LocalAdminSubject {
			return authn.BrowserSession{}, catalog.ErrNotFound
		}
	}
	return session, err
}

type federatedAuthenticator struct {
	base            TokenAuthenticator
	allowLocalUsers bool
}

func (a federatedAuthenticator) Authenticate(ctx context.Context, token string) (authn.Principal, error) {
	principal, err := a.base.Authenticate(ctx, token)
	if err == nil && principal.Issuer == authn.LocalAdminIssuer {
		if !a.allowLocalUsers || principal.Subject == authn.LocalAdminSubject {
			return authn.Principal{}, authn.ErrUnauthenticated
		}
	}
	return principal, err
}

type localAccessStatusReader interface {
	LocalAccessStatus(context.Context) (authn.LocalAccessStatus, error)
}

func localAccessStatus(store LocalAccessStore, localUsers catalog.LocalUsers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if store == nil {
			reader, ok := localUsers.(localAccessStatusReader)
			if !ok || reader == nil {
				writeJSON(w, http.StatusOK, authn.LocalAccessStatus{Version: version.Version})
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			status, err := reader.LocalAccessStatus(ctx)
			if err != nil {
				writeProblem(w, "could not check installation setup", http.StatusServiceUnavailable)
				return
			}
			status.SetupRequired = false
			status.LocalSignIn = false
			status.Version = version.Version
			writeJSON(w, http.StatusOK, status)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		status, err := store.LocalAccessStatus(ctx)
		if err != nil {
			writeProblem(w, "could not check installation setup", http.StatusServiceUnavailable)
			return
		}
		status.Version = version.Version
		writeJSON(w, http.StatusOK, status)
	}
}

func redeemLocalAccess(store LocalAccessStore, purpose authn.LocalAccessPurpose, sessionTTL time.Duration) http.HandlerFunc {
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	origins := http.NewCrossOriginProtection()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if store == nil {
			writeProblem(w, "local administrator access is disabled", http.StatusServiceUnavailable)
			return
		}
		if err := origins.Check(r); err != nil {
			writeProblem(w, "cross-origin sign-in is not allowed", http.StatusForbidden)
			return
		}
		var body struct {
			Code        string `json:"code"`
			Username    string `json:"username"`
			Password    string `json:"password"`
			DisplayName string `json:"display_name"`
			Email       string `json:"email"`
		}
		if !decodeJSONWithLimit(w, r, 4096, &body) {
			return
		}
		var code [authn.LocalAccessCodeBytes]byte
		if len(body.Code) != base64.RawURLEncoding.EncodedLen(len(code)) {
			writeProblem(w, "invalid access code format", http.StatusBadRequest)
			return
		}
		if _, err := base64.RawURLEncoding.Strict().Decode(code[:], []byte(body.Code)); err != nil {
			writeProblem(w, "invalid access code format", http.StatusBadRequest)
			return
		}
		wantsLocalUser := body.Username != "" || body.Password != "" || body.DisplayName != "" || body.Email != ""
		if wantsLocalUser && purpose != authn.LocalAccessSetup {
			writeProblem(w, "username and password are only accepted during initial setup", http.StatusBadRequest)
			return
		}
		if wantsLocalUser && (body.Username == "" || body.Password == "") {
			writeProblem(w, "both username and password are required to create a local admin account", http.StatusBadRequest)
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
		codeHash := sha256.Sum256(code[:])
		sessionHash := sha256.Sum256([]byte(sessionToken))
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if wantsLocalUser {
			pwStore, ok := store.(LocalPasswordLoginStore)
			if !ok {
				writeProblem(w, "local password accounts are not supported by this store", http.StatusServiceUnavailable)
				return
			}
			_, _, err = pwStore.RedeemLocalSetupWithPassword(ctx, codeHash[:], body.Username, body.Password, body.DisplayName, body.Email, sessionHash[:], csrfToken, time.Now().UTC().Add(sessionTTL))
		} else {
			_, err = store.RedeemLocalAccess(ctx, purpose, codeHash[:], sessionHash[:], csrfToken, time.Now().UTC().Add(sessionTTL))
		}
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid username or password (username 2-64 chars, password 12-128 chars)", http.StatusBadRequest)
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "access code is invalid, expired, or already used", http.StatusUnauthorized)
		case errors.Is(err, catalog.ErrConflict):
			if purpose == authn.LocalAccessSetup {
				writeProblem(w, "initial setup is already closed", http.StatusConflict)
			} else {
				writeProblem(w, "local administrator sign-in is not available", http.StatusConflict)
			}
		case err != nil:
			writeProblem(w, "could not complete local administrator sign-in", http.StatusServiceUnavailable)
		default:
			setBrowserSessionCookie(w, r, sessionToken, sessionTTL)
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
