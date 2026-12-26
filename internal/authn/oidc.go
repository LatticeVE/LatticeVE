package authn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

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

	mu        sync.Mutex
	authURL   string
	tokenURL  string
	keySet    *JWKSKeySet
	discovered bool
}

type OIDCManager struct {
	providers map[string]*oidcProvider
	store     OIDCStateStore
	now       func() time.Time
}

func NewOIDCManager(configs []OIDCProviderConfig, store OIDCStateStore) (*OIDCManager, error) {
	if store == nil || len(configs) == 0 {
		return nil, errors.New("OIDC manager requires a state store and at least one provider")
	}
	providers := make(map[string]*oidcProvider, len(configs))
	for _, cfg := range configs {
		name := strings.TrimSpace(cfg.Name)
		if name == "" || len(name) > 128 || strings.ContainsRune(name, '\x00') {
			return nil, errors.New("OIDC provider name must be 1-128 characters")
		}
		if _, dup := providers[name]; dup {
			return nil, errors.New("duplicate OIDC provider name")
		}
		if err := validateHTTPSURL(cfg.Issuer); err != nil {
			return nil, errors.New("OIDC issuer must be an explicit HTTPS URL")
		}
		if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" {
			return nil, errors.New("OIDC client credentials are required")
		}
		redir, err := url.Parse(cfg.RedirectURL)
		if err != nil || (redir.Scheme != "https" && redir.Scheme != "http") || redir.Host == "" || redir.Fragment != "" {
			return nil, errors.New("OIDC redirect URL must be a valid HTTP(S) URL")
		}
		client := &http.Client{}
		if cfg.HTTPClient != nil {
			*client = *cfg.HTTPClient
		}
		if client.Timeout == 0 {
			client.Timeout = 5 * time.Second
		}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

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
		providers[name] = p
	}
	return &OIDCManager{providers: providers, store: store, now: time.Now}, nil
}

func (m *OIDCManager) Providers() []string {
	if m == nil {
		return nil
	}
	names := make([]string, 0, len(m.providers))
	for name := range m.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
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
	p, ok := m.providers[providerName]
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
	p, ok := m.providers[state.ProviderName]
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
	if path == "" || len(path) > 1024 || path[0] != '/' || strings.ContainsRune(path, '\x00') {
		return false
	}
	if len(path) > 1 && (path[1] == '/' || path[1] == '\\') {
		return false
	}
	return !strings.ContainsAny(path, "\r\n")
}

func randomURLToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
