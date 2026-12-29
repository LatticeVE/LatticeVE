package authn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

type TokenAuthenticator interface {
	Authenticate(context.Context, string) (Principal, error)
}

type MultiAuthenticator struct {
	byIssuer map[string]TokenAuthenticator
	opaque   []TokenAuthenticator
}

func NewMultiAuthenticator() *MultiAuthenticator {
	return &MultiAuthenticator{byIssuer: make(map[string]TokenAuthenticator)}
}

func (m *MultiAuthenticator) Register(issuer string, auth TokenAuthenticator, supportsOpaque bool) error {
	if m == nil || auth == nil {
		return errors.New("authenticator is required")
	}
	allowLoopback := false
	if j, ok := auth.(*JWTAuthenticator); ok && j.allowLoopback {
		allowLoopback = true
	}
	if err := validateHTTPSURLWithLoopback(issuer, allowLoopback); err != nil {
		return errors.New("issuer must be an explicit HTTPS URL")
	}
	if _, exists := m.byIssuer[issuer]; exists {
		return errors.New("duplicate issuer registration")
	}
	m.byIssuer[issuer] = auth
	if supportsOpaque {
		m.opaque = append(m.opaque, auth)
	}
	return nil
}

func (m *MultiAuthenticator) Authenticate(ctx context.Context, authorization string) (Principal, error) {
	if m == nil {
		return Principal{}, ErrProviderUnavailable
	}
	token, err := ParseBearerToken(authorization)
	if err != nil {
		return Principal{}, err
	}
	if issuer, ok := extractJWTIssuer(token); ok {
		auth, registered := m.byIssuer[issuer]
		if !registered {
			return Principal{}, ErrUnauthenticated
		}
		return auth.Authenticate(ctx, authorization)
	}
	if len(m.opaque) == 0 {
		return Principal{}, ErrUnauthenticated
	}
	var providerDown bool
	for _, auth := range m.opaque {
		p, err := auth.Authenticate(ctx, authorization)
		if err == nil {
			return p, nil
		}
		if errors.Is(err, ErrProviderUnavailable) {
			providerDown = true
		}
	}
	if providerDown {
		return Principal{}, ErrProviderUnavailable
	}
	return Principal{}, ErrUnauthenticated
}

func extractJWTIssuer(token string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claim struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claim); err != nil || strings.TrimSpace(claim.Issuer) == "" {
		return "", false
	}
	return claim.Issuer, true
}
