package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	sessionCookieName   = "latticeve_session"
	oidcStateCookieName = "latticeve_oidc_state"
	defaultSessionTTL   = 8 * time.Hour
)

type SessionStore interface {
	CreateBrowserSession(ctx context.Context, tokenHash []byte, session authn.BrowserSession) error
	GetBrowserSession(ctx context.Context, tokenHash []byte) (authn.BrowserSession, error)
	RevokeBrowserSession(ctx context.Context, tokenHash []byte) error
}

type OIDCAuthenticator interface {
	Providers() []string
	BeginLogin(ctx context.Context, providerName, redirectPath string) (authURL, rawState string, err error)
	CompleteLogin(ctx context.Context, rawState, code string) (authn.Principal, string, error)
}

func listAuthProviders(oidc OIDCAuthenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		providers := []string{}
		if oidc != nil {
			providers = oidc.Providers()
		}
		writeJSON(w, http.StatusOK, struct {
			Providers []string `json:"providers"`
		}{providers})
	}
}

func beginOIDCLogin(oidc OIDCAuthenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if oidc == nil {
			writeProblem(w, "browser OIDC login is not configured", http.StatusServiceUnavailable)
			return
		}
		providers := oidc.Providers()
		provider := strings.TrimSpace(r.URL.Query().Get("provider"))
		if provider == "" {
			if len(providers) != 1 {
				writeProblem(w, "provider query parameter is required", http.StatusBadRequest)
				return
			}
			provider = providers[0]
		}
		redirectPath := r.URL.Query().Get("redirect")
		if redirectPath == "" {
			redirectPath = "/"
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		authURL, rawState, err := oidc.BeginLogin(ctx, provider, redirectPath)
		if err != nil {
			if errors.Is(err, authn.ErrProviderUnavailable) {
				writeProblem(w, "identity provider unavailable", http.StatusServiceUnavailable)
				return
			}
			if errors.Is(err, catalog.ErrRateLimited) {
				writeProblem(w, "too many pending login attempts; retry later", http.StatusTooManyRequests)
				return
			}
			writeProblem(w, "invalid login request", http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    rawState,
			Path:     "/auth/callback",
			MaxAge:   600,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		})
		http.Redirect(w, r, authURL, http.StatusFound)
	}
}

func completeOIDCCallback(oidc OIDCAuthenticator, sessions SessionStore, sessionTTL time.Duration) http.HandlerFunc {
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if oidc == nil || sessions == nil {
			writeProblem(w, "browser OIDC login is not configured", http.StatusServiceUnavailable)
			return
		}
		state := r.URL.Query().Get("state")
		code := r.URL.Query().Get("code")
		cookie, err := r.Cookie(oidcStateCookieName)
		// Clear the one-time OIDC state cookie immediately.
		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    "",
			Path:     "/auth/callback",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		})
		if err != nil || state == "" || code == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
			writeProblem(w, "OIDC state validation failed", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		principal, redirectPath, err := oidc.CompleteLogin(ctx, state, code)
		if errors.Is(err, authn.ErrProviderUnavailable) {
			writeProblem(w, "identity provider unavailable", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "OIDC authentication failed", http.StatusUnauthorized)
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
		tokenHash := sha256.Sum256([]byte(sessionToken))
		expiresAt := time.Now().UTC().Add(sessionTTL)
		err = sessions.CreateBrowserSession(ctx, tokenHash[:], authn.BrowserSession{
			Issuer:        principal.Issuer,
			Subject:       principal.Subject,
			PrincipalType: principal.Type,
			CSRFToken:     csrfToken,
			ExpiresAt:     expiresAt,
		})
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "principal is disabled", http.StatusForbidden)
			return
		}
		if err != nil {
			writeProblem(w, "session could not be persisted", http.StatusInternalServerError)
			return
		}
		setBrowserSessionCookie(w, r, sessionToken, sessionTTL)
		http.Redirect(w, r, redirectPath, http.StatusFound)
	}
}

func writePrincipalResponse(w http.ResponseWriter, ctx context.Context, principal authn.Principal, session *authn.BrowserSession, authorizer SystemAuthorizer, localUsers ...catalog.LocalUsers) {
	type capabilities struct {
		SystemView  bool `json:"system_view"`
		SystemAdmin bool `json:"system_admin"`
	}
	var caps capabilities
	if authorizer != nil {
		if ok, err := authorizer.SystemAccess(ctx, principal.Issuer, principal.Subject, authz.View); err == nil {
			caps.SystemView = ok
		}
		if ok, err := authorizer.SystemAccess(ctx, principal.Issuer, principal.Subject, authz.Admin); err == nil {
			caps.SystemAdmin = ok
		}
	}
	type response struct {
		Issuer             string       `json:"issuer"`
		Subject            string       `json:"subject"`
		PrincipalType      string       `json:"principal_type"`
		Capabilities       capabilities `json:"capabilities"`
		LocalUser          bool         `json:"local_user,omitempty"`
		MustChangePassword bool         `json:"must_change_password,omitempty"`
		CSRFToken          string       `json:"csrf_token,omitempty"`
		ExpiresAt          *time.Time   `json:"expires_at,omitempty"`
	}
	out := response{
		Issuer:        principal.Issuer,
		Subject:       principal.Subject,
		PrincipalType: principal.Type,
		Capabilities:  caps,
	}
	if len(localUsers) > 0 && localUsers[0] != nil && principal.Issuer == authn.LocalAdminIssuer && principal.Subject != authn.LocalAdminSubject {
		if u, err := localUsers[0].GetLocalUserBySubject(ctx, principal.Subject); err == nil {
			out.LocalUser = true
			out.MustChangePassword = u.MustChangePassword
		}
	}
	if session != nil {
		out.CSRFToken = session.CSRFToken
		out.ExpiresAt = &session.ExpiresAt
	}
	writeJSON(w, http.StatusOK, out)
}

func currentPrincipal(authenticator TokenAuthenticator, sessions SessionStore, authorizer SystemAuthorizer, localUsers ...catalog.LocalUsers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		principal, session, ok := authenticateHTTPRequest(w, r.WithContext(ctx), authenticator, sessions)
		if !ok {
			return
		}
		writePrincipalResponse(w, ctx, principal, session, authorizer, localUsers...)
	}
}

func createTokenSession(authenticator TokenAuthenticator, sessions SessionStore, authorizer SystemAuthorizer, localUsers catalog.LocalUsers, sessionTTL time.Duration) http.HandlerFunc {
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if sessions == nil {
			writeProblem(w, "browser sessions are not configured", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="latticeve"`)
			writeProblem(w, "bearer token is required", http.StatusUnauthorized)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		principal, ok := authenticateRequest(w, r.WithContext(ctx), authenticator)
		if !ok {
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
		tokenHash := sha256.Sum256([]byte(sessionToken))
		session := authn.BrowserSession{
			Issuer:        principal.Issuer,
			Subject:       principal.Subject,
			PrincipalType: principal.Type,
			CSRFToken:     csrfToken,
			ExpiresAt:     time.Now().UTC().Add(sessionTTL),
		}
		if err := sessions.CreateBrowserSession(ctx, tokenHash[:], session); err != nil {
			writeProblem(w, "session could not be persisted", http.StatusInternalServerError)
			return
		}
		setBrowserSessionCookie(w, r, sessionToken, sessionTTL)
		writePrincipalResponse(w, ctx, principal, &session, authorizer, localUsers)
	}
}

func setBrowserSessionCookie(w http.ResponseWriter, r *http.Request, token string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})
}

func logoutSession(sessions SessionStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if sessions == nil {
			writeProblem(w, "browser sessions are not configured", http.StatusServiceUnavailable)
			return
		}
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || strings.TrimSpace(cookie.Value) == "" {
			writeProblem(w, "authentication required", http.StatusUnauthorized)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		tokenHash := sha256.Sum256([]byte(cookie.Value))
		session, err := sessions.GetBrowserSession(ctx, tokenHash[:])
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if err != nil {
			writeProblem(w, "session store unavailable", http.StatusServiceUnavailable)
			return
		}
		if session.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRFToken)) != 1 {
			writeProblem(w, "missing or invalid CSRF token", http.StatusForbidden)
			return
		}
		if err := sessions.RevokeBrowserSession(ctx, tokenHash[:]); err != nil {
			writeProblem(w, "session could not be revoked", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		})
		w.WriteHeader(http.StatusNoContent)
	}
}

func authenticateHTTPRequest(w http.ResponseWriter, r *http.Request, authenticator TokenAuthenticator, sessions SessionStore) (authn.Principal, *authn.BrowserSession, bool) {
	if r.Header.Get("Authorization") != "" {
		principal, ok := authenticateRequest(w, r, authenticator)
		if ok {
			setAuditPrincipal(r.Context(), principal)
		}
		return principal, nil, ok
	}
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		req := r.Clone(r.Context())
		req.Header = r.Header.Clone()
		req.Header.Set("Authorization", "ApiKey "+apiKey)
		principal, ok := authenticateRequest(w, req, authenticator)
		if ok {
			setAuditPrincipal(r.Context(), principal)
		}
		return principal, nil, ok
	}
	if sessions != nil {
		if cookie, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
			tokenHash := sha256.Sum256([]byte(cookie.Value))
			session, err := sessions.GetBrowserSession(r.Context(), tokenHash[:])
			if errors.Is(err, catalog.ErrNotFound) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="latticeve"`)
				writeProblem(w, "authentication required", http.StatusUnauthorized)
				return authn.Principal{}, nil, false
			}
			if err != nil {
				writeProblem(w, "session store unavailable", http.StatusServiceUnavailable)
				return authn.Principal{}, nil, false
			}
			if isMutatingMethod(r.Method) {
				if session.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRFToken)) != 1 {
					writeProblem(w, "missing or invalid CSRF token", http.StatusForbidden)
					return authn.Principal{}, nil, false
				}
			}
			principal := authn.Principal{Issuer: session.Issuer, Subject: session.Subject, Type: session.PrincipalType}
			if !enforceLocalPasswordPolicy(w, r, principal) {
				return authn.Principal{}, nil, false
			}
			setAuditPrincipal(r.Context(), principal)
			return principal, &session, true
		}
	}
	if authenticator == nil && sessions == nil {
		writeProblem(w, "authentication is not configured", http.StatusServiceUnavailable)
		return authn.Principal{}, nil, false
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="latticeve"`)
	writeProblem(w, "authentication required", http.StatusUnauthorized)
	return authn.Principal{}, nil, false
}

func isMutatingMethod(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
}

func randomAuthToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
