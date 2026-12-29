package authn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const wellKnownOIDCSuffix = "/.well-known/openid-configuration"

// NormalizeOIDCIssuer trims whitespace and strips a pasted well-known discovery suffix
// while preserving any intentional trailing slash on the issuer itself.
func NormalizeOIDCIssuer(raw string) string {
	s := strings.TrimSpace(raw)
	trimmed := strings.TrimSuffix(s, "/")
	if strings.HasSuffix(trimmed, wellKnownOIDCSuffix) {
		return strings.TrimSuffix(trimmed, wellKnownOIDCSuffix)
	}
	return s
}

func sanitizeRedirectLocation(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<invalid>"
	}
	if u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host + u.Path
	}
	if u.Path != "" {
		return u.Path
	}
	return "<invalid>"
}

type OIDCState struct {
	ProviderName string
	Issuer       string
	Nonce        string
	CodeVerifier string
	RedirectPath string
	ExpiresAt    time.Time
}

type BrowserSession struct {
	Issuer        string
	Subject       string
	PrincipalType string
	CSRFToken     string
	ExpiresAt     time.Time
}

type OIDCStateStore interface {
	SaveOIDCState(ctx context.Context, stateHash []byte, state OIDCState) error
	ConsumeOIDCState(ctx context.Context, stateHash []byte) (OIDCState, error)
}

type OIDCProviderConfig struct {
	Name         string
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AuthURL      string
	TokenURL     string
	JWKSURL      string
	Scopes       []string
	HTTPClient   *http.Client
}

type oidcProvider struct {
	config OIDCProviderConfig
	client *http.Client

	mu         sync.Mutex
	authURL    string
	tokenURL   string
	keySet     *JWKSKeySet
	discovered bool
}

type OIDCManager struct {
	mu              sync.RWMutex
	staticProviders map[string]*oidcProvider
	providers       map[string]*oidcProvider
	store           OIDCStateStore
	now             func() time.Time
}

type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func ValidateOIDCProviderConfig(cfg OIDCProviderConfig) error {
	_, err := buildOIDCProvider(cfg)
	return err
}

func buildOIDCProvider(cfg OIDCProviderConfig) (*oidcProvider, error) {
	name := strings.TrimSpace(cfg.Name)
	if name == "" || len(name) > 128 || strings.ContainsRune(name, '\x00') {
		return nil, errors.New("OIDC provider name must be 1-128 characters")
	}
	cfg.Issuer = NormalizeOIDCIssuer(cfg.Issuer)
	if err := validateHTTPSURL(cfg.Issuer); err != nil {
		return nil, fmt.Errorf("OIDC issuer invalid: %w", err)
	}
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, errors.New("OIDC client credentials are required")
	}
	redir, err := url.Parse(cfg.RedirectURL)
	if err != nil || (redir.Scheme != "https" && redir.Scheme != "http") || redir.Host == "" || redir.Fragment != "" {
		return nil, errors.New("OIDC redirect URL must be a valid HTTP(S) URL")
	}
	var client *http.Client
	if cfg.HTTPClient != nil {
		copied := *cfg.HTTPClient
		if copied.Timeout == 0 {
			copied.Timeout = 5 * time.Second
		}
		copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &copied
	} else {
		client = newSafeAuthnHTTPClient(5 * time.Second)
	}

	p := &oidcProvider{config: cfg, client: client}
	p.config.Name = name
	if cfg.AuthURL != "" || cfg.TokenURL != "" || cfg.JWKSURL != "" {
		if err := validateHTTPSURL(cfg.AuthURL); err != nil {
			return nil, errors.New("OIDC auth_url must be HTTPS")
		}
		if err := validateHTTPSURL(cfg.TokenURL); err != nil {
			return nil, errors.New("OIDC token_url must be HTTPS")
		}
		ks, err := NewJWKSKeySet(cfg.JWKSURL, client)
		if err != nil {
			return nil, err
		}
		p.authURL = cfg.AuthURL
		p.tokenURL = cfg.TokenURL
		p.keySet = ks
		p.discovered = true
	}
	return p, nil
}

func NewOIDCManager(configs []OIDCProviderConfig, store OIDCStateStore) (*OIDCManager, error) {
	if store == nil || len(configs) == 0 {
		return nil, errors.New("OIDC manager requires a state store and at least one provider")
	}
	return NewDynamicOIDCManager(configs, store)
}

func NewDynamicOIDCManager(staticConfigs []OIDCProviderConfig, store OIDCStateStore) (*OIDCManager, error) {
	if store == nil {
		return nil, errors.New("OIDC manager requires a state store")
	}
	staticProviders := make(map[string]*oidcProvider, len(staticConfigs))
	providers := make(map[string]*oidcProvider, len(staticConfigs))
	for _, cfg := range staticConfigs {
		p, err := buildOIDCProvider(cfg)
		if err != nil {
			return nil, err
		}
		if _, dup := staticProviders[p.config.Name]; dup {
			return nil, errors.New("duplicate OIDC provider name")
		}
		staticProviders[p.config.Name] = p
		providers[p.config.Name] = p
	}
	return &OIDCManager{staticProviders: staticProviders, providers: providers, store: store, now: time.Now}, nil
}

func (m *OIDCManager) Reload(dynamicConfigs []OIDCProviderConfig) error {
	if m == nil {
		return nil
	}
	merged := make(map[string]*oidcProvider, len(m.staticProviders)+len(dynamicConfigs))
	for name, p := range m.staticProviders {
		merged[name] = p
	}
	seenDynamic := make(map[string]struct{}, len(dynamicConfigs))
	for _, cfg := range dynamicConfigs {
		p, err := buildOIDCProvider(cfg)
		if err != nil {
			return err
		}
		if _, dup := seenDynamic[p.config.Name]; dup {
			return errors.New("duplicate OIDC provider name")
		}
		seenDynamic[p.config.Name] = struct{}{}
		if _, staticExists := m.staticProviders[p.config.Name]; !staticExists {
			merged[p.config.Name] = p
		}
	}
	m.mu.Lock()
	old := m.providers
	m.providers = merged
	m.mu.Unlock()
	for name, p := range old {
		if _, kept := m.staticProviders[name]; !kept && p != nil && p.client != nil && p.config.HTTPClient == nil {
			p.client.CloseIdleConnections()
		}
	}
	return nil
}

func (m *OIDCManager) Providers() []string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	names := make([]string, 0, len(m.providers))
	for name := range m.providers {
		names = append(names, name)
	}
	m.mu.RUnlock()
	sort.Strings(names)
	return names
}

func DiscoverOIDC(ctx context.Context, issuer string, httpClient *http.Client) (OIDCDiscovery, error) {
	issuer = NormalizeOIDCIssuer(issuer)
	if err := validateHTTPSURL(issuer); err != nil {
		return OIDCDiscovery{}, fmt.Errorf("OIDC issuer invalid: %w", err)
	}
	var client *http.Client
	if httpClient != nil {
		copied := *httpClient
		if copied.Timeout == 0 {
			copied.Timeout = 5 * time.Second
		}
		copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &copied
	} else {
		client = newSafeAuthnHTTPClient(5 * time.Second)
		defer client.CloseIdleConnections()
	}

	discoveryURL := strings.TrimSuffix(issuer, "/") + wellKnownOIDCSuffix
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("%w: invalid discovery request URL %s", ErrProviderUnavailable, discoveryURL)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("%w: request to %s failed: %v", ErrProviderUnavailable, discoveryURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			return OIDCDiscovery{}, fmt.Errorf("%w: %s returned HTTP %d redirect to %s", ErrProviderUnavailable, discoveryURL, resp.StatusCode, sanitizeRedirectLocation(loc))
		}
		return OIDCDiscovery{}, fmt.Errorf("%w: %s returned HTTP %d", ErrProviderUnavailable, discoveryURL, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return OIDCDiscovery{}, fmt.Errorf("%w: %s returned HTTP %d", ErrProviderUnavailable, discoveryURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return OIDCDiscovery{}, fmt.Errorf("%w: %s response could not be read or exceeded %d bytes", ErrProviderUnavailable, discoveryURL, maxResponseBytes)
	}
	var doc OIDCDiscovery
	if err := json.Unmarshal(body, &doc); err != nil {
		return OIDCDiscovery{}, fmt.Errorf("%w: %s did not return valid JSON metadata", ErrProviderUnavailable, discoveryURL)
	}
	if (doc.Issuer != issuer && strings.TrimSuffix(doc.Issuer, "/") != strings.TrimSuffix(issuer, "/")) || validateHTTPSURL(doc.Issuer) != nil {
		return OIDCDiscovery{}, fmt.Errorf("OIDC discovery issuer mismatch: expected %q, got %q", issuer, doc.Issuer)
	}
	if validateHTTPSURL(doc.AuthorizationEndpoint) != nil || validateHTTPSURL(doc.TokenEndpoint) != nil || validateHTTPSURL(doc.JWKSURI) != nil {
		return OIDCDiscovery{}, errors.New("OIDC discovery document endpoints (authorization_endpoint, token_endpoint, jwks_uri) must be explicit HTTPS URLs")
	}
	return doc, nil
}

func (p *oidcProvider) endpoints(ctx context.Context) (string, string, *JWKSKeySet, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.discovered {
		return p.authURL, p.tokenURL, p.keySet, nil
	}
	discoveryURL := strings.TrimSuffix(p.config.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return "", "", nil, ErrProviderUnavailable
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return "", "", nil, ErrProviderUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", nil, ErrProviderUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return "", "", nil, ErrProviderUnavailable
	}
	var doc struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", "", nil, ErrProviderUnavailable
	}
	if doc.Issuer != p.config.Issuer || validateHTTPSURL(doc.AuthorizationEndpoint) != nil || validateHTTPSURL(doc.TokenEndpoint) != nil {
		return "", "", nil, ErrProviderUnavailable
	}
	ks, err := NewJWKSKeySet(doc.JWKSURI, p.client)
	if err != nil {
		return "", "", nil, ErrProviderUnavailable
	}
	p.authURL = doc.AuthorizationEndpoint
	p.tokenURL = doc.TokenEndpoint
	p.keySet = ks
	p.discovered = true
	return p.authURL, p.tokenURL, p.keySet, nil
}

func (m *OIDCManager) BeginLogin(ctx context.Context, providerName, redirectPath string) (string, string, error) {
	if m == nil {
		return "", "", ErrProviderUnavailable
	}
	m.mu.RLock()
	p, ok := m.providers[providerName]
	m.mu.RUnlock()
	if !ok {
		return "", "", errors.New("unknown OIDC provider")
	}
	if !validRedirectPath(redirectPath) {
		return "", "", errors.New("invalid redirect path")
	}
	authEndpoint, _, _, err := p.endpoints(ctx)
	if err != nil {
		return "", "", err
	}
	rawState, err := randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	challengeHash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeHash[:])

	stateHash := sha256.Sum256([]byte(rawState))
	err = m.store.SaveOIDCState(ctx, stateHash[:], OIDCState{
		ProviderName: providerName,
		Issuer:       p.config.Issuer,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectPath: redirectPath,
		ExpiresAt:    m.now().Add(10 * time.Minute),
	})
	if err != nil {
		return "", "", err
	}

	scopes := p.config.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	parsed, _ := url.Parse(authEndpoint)
	q := parsed.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.config.ClientID)
	q.Set("redirect_uri", p.config.RedirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", rawState)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	parsed.RawQuery = q.Encode()
	return parsed.String(), rawState, nil
}

func (m *OIDCManager) CompleteLogin(ctx context.Context, rawState, code string) (Principal, string, error) {
	if m == nil || strings.TrimSpace(rawState) == "" || strings.TrimSpace(code) == "" || len(code) > 4096 {
		return Principal{}, "", ErrUnauthenticated
	}
	stateHash := sha256.Sum256([]byte(rawState))
	state, err := m.store.ConsumeOIDCState(ctx, stateHash[:])
	if err != nil {
		return Principal{}, "", ErrUnauthenticated
	}
	m.mu.RLock()
	p, ok := m.providers[state.ProviderName]
	m.mu.RUnlock()
	if !ok || p.config.Issuer != state.Issuer {
		return Principal{}, "", ErrUnauthenticated
	}
	_, tokenEndpoint, keySet, err := p.endpoints(ctx)
	if err != nil {
		return Principal{}, "", err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.config.RedirectURL},
		"code_verifier": {state.CodeVerifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Principal{}, "", ErrProviderUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(p.config.ClientID, p.config.ClientSecret)
	resp, err := p.client.Do(req)
	if err != nil {
		return Principal{}, "", ErrProviderUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return Principal{}, "", ErrUnauthenticated
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return Principal{}, "", ErrProviderUnavailable
	}
	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || strings.TrimSpace(tokenResp.IDToken) == "" {
		return Principal{}, "", ErrUnauthenticated
	}
	principal, err := verifyIDToken(ctx, tokenResp.IDToken, keySet, p.config.Issuer, p.config.ClientID, state.Nonce, m.now())
	if err != nil {
		return Principal{}, "", err
	}
	return principal, state.RedirectPath, nil
}

func validRedirectPath(path string) bool {
	if path == "" || len(path) > 1024 || path[0] != '/' {
		return false
	}
	decoded, err := url.PathUnescape(path)
	if err != nil || len(decoded) > 1024 || decoded[0] != '/' {
		return false
	}
	for i := range len(decoded) {
		if decoded[i] < 0x20 || decoded[i] == 0x7f || decoded[i] == '\\' {
			return false
		}
	}
	return len(decoded) == 1 || decoded[1] != '/'
}

func randomURLToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
