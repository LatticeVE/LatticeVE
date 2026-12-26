package authn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrUnauthenticated     = errors.New("access token is invalid")
	ErrProviderUnavailable = errors.New("authorization provider unavailable")
)

const maxTokenBytes = 8192
const maxResponseBytes = 64 * 1024

type Principal struct {
	Issuer  string
	Subject string
	Type    string
}

type IntrospectionConfig struct {
	Endpoint     string
	ClientID     string
	ClientSecret string
	Issuer       string
	Audience     string
	HTTPClient   *http.Client
}

type Introspector struct {
	endpoint string
	clientID string
	secret   string
	issuer   string
	audience string
	client   *http.Client
}

func NewIntrospector(config IntrospectionConfig) (*Introspector, error) {
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("introspection endpoint must be an explicit HTTPS URL without credentials or query")
	}
	issuer, err := url.Parse(config.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Fragment != "" || issuer.RawQuery != "" {
		return nil, errors.New("trusted issuer must be an explicit HTTPS URL")
	}
	if strings.TrimSpace(config.ClientID) == "" || strings.TrimSpace(config.ClientSecret) == "" || strings.TrimSpace(config.Audience) == "" {
		return nil, errors.New("introspection client credentials and API audience are required")
	}
	client := &http.Client{}
	if config.HTTPClient != nil {
		*client = *config.HTTPClient
	}
	if client.Timeout == 0 {
		client.Timeout = 5 * time.Second
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Introspector{
		endpoint: endpoint.String(), clientID: config.ClientID, secret: config.ClientSecret,
		issuer: config.Issuer, audience: config.Audience, client: client,
	}, nil
}

func (i *Introspector) Authenticate(ctx context.Context, authorization string) (Principal, error) {
	token, err := ParseBearerToken(authorization)
	if err != nil {
		return Principal{}, err
	}
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Principal{}, ErrProviderUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(i.clientID, i.secret)
	resp, err := i.client.Do(req)
	if err != nil {
		return Principal{}, ErrProviderUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Principal{}, ErrProviderUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return Principal{}, ErrProviderUnavailable
	}
	var result introspectionResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return Principal{}, ErrProviderUnavailable
	}
	now := time.Now()
	if !result.Active || result.Issuer != i.issuer || !result.Audience.contains(i.audience) || result.ExpiresAt == 0 || !now.Before(time.Unix(result.ExpiresAt, 0)) || result.NotBefore != 0 && now.Before(time.Unix(result.NotBefore, 0)) {
		return Principal{}, ErrUnauthenticated
	}
	principal := Principal{Issuer: result.Issuer, Subject: result.Subject, Type: "user"}
	if principal.Subject == "" {
		if result.ClientID == "" {
			return Principal{}, ErrUnauthenticated
		}
		principal.Subject, principal.Type = result.ClientID, "service"
	}
	if !utf8.ValidString(principal.Subject) || strings.TrimSpace(principal.Subject) == "" || strings.ContainsRune(principal.Subject, '\x00') || len(principal.Subject) > 512 {
		return Principal{}, ErrUnauthenticated
	}
	return principal, nil
}

func ParseBearerToken(header string) (string, error) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", ErrUnauthenticated
	}
	token := parts[1]
	if len(token) > maxTokenBytes {
		return "", ErrUnauthenticated
	}
	base := strings.TrimRight(token, "=")
	if base == "" {
		return "", ErrUnauthenticated
	}
	for _, r := range base {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("-._~+/", r)) {
			return "", ErrUnauthenticated
		}
	}
	if strings.Contains(strings.TrimRight(token, "="), "=") {
		return "", ErrUnauthenticated
	}
	return token, nil
}

type introspectionResponse struct {
	Active    bool       `json:"active"`
	Issuer    string     `json:"iss"`
	Audience  stringList `json:"aud"`
	Subject   string     `json:"sub"`
	ClientID  string     `json:"client_id"`
	ExpiresAt int64      `json:"exp"`
	NotBefore int64      `json:"nbf"`
}

type stringList []string

func (s *stringList) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*s = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("audience must be a string or array of strings")
	}
	*s = many
	return nil
}

func (s stringList) contains(value string) bool {
	for _, item := range s {
		if item == value {
			return true
		}
	}
	return false
}
