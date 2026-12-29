package authn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/netguard"
)

var ErrUnknownKey = errors.New("signing key is unknown")

const (
	maxJWKSBytes        = 256 * 1024
	defaultJWKSCacheTTL = 15 * time.Minute
	defaultMissCooldown = 5 * time.Second
)

type JWKKey struct {
	Kid       string
	Alg       string
	PublicKey crypto.PublicKey
}

type JWKSKeySet struct {
	jwksURL      string
	client       *http.Client
	now          func() time.Time
	cacheTTL     time.Duration
	missCooldown time.Duration

	mu          sync.RWMutex
	keys        map[string]JWKKey
	fetchedAt   time.Time
	lastAttempt time.Time
	loaded      bool
}

func NewJWKSKeySet(jwksURL string, httpClient *http.Client) (*JWKSKeySet, error) {
	return newJWKSKeySet(jwksURL, httpClient, false)
}

func newJWKSKeySet(jwksURL string, httpClient *http.Client, allowLoopback bool) (*JWKSKeySet, error) {
	if err := validateHTTPSURLWithLoopback(jwksURL, allowLoopback); err != nil {
		return nil, err
	}
	var client *http.Client
	if httpClient != nil {
		copied := *httpClient
		if copied.Timeout == 0 {
			copied.Timeout = 5 * time.Second
		}
		copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &copied
	} else if allowLoopback && isExplicitLoopbackHTTPSURL(jwksURL) {
		client = newLoopbackAuthnHTTPClient(5 * time.Second)
	} else {
		client = newSafeAuthnHTTPClient(5 * time.Second)
	}
	return &JWKSKeySet{
		jwksURL:      jwksURL,
		client:       client,
		now:          time.Now,
		cacheTTL:     defaultJWKSCacheTTL,
		missCooldown: defaultMissCooldown,
		keys:         make(map[string]JWKKey),
	}, nil
}

func isExplicitLoopbackHTTPSURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Opaque != "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawFragment != "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Zone() == "" && addr.Unmap().IsLoopback()
}

func validateHTTPSURLWithLoopback(raw string, allowLoopback bool) error {
	if allowLoopback && isExplicitLoopbackHTTPSURL(raw) {
		return nil
	}
	return validateHTTPSURL(raw)
}

func newLoopbackAuthnHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || host == "" || port == "" {
				return nil, netguard.ErrUnsafeURL
			}
			var candidates []netip.Addr
			if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
				candidates = []netip.Addr{parsed}
			} else if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
				resolved, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if lookupErr != nil || len(resolved) == 0 {
					return nil, netguard.ErrUnsafeURL
				}
				candidates = resolved
			} else {
				return nil, netguard.ErrUnsafeURL
			}
			var lastErr error
			for _, ip := range candidates {
				unmapped := ip.Unmap()
				if !unmapped.IsLoopback() {
					continue
				}
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(unmapped.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, netguard.ErrUnsafeURL
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func authnNetguardOpts() netguard.Options {
	return netguard.Options{
		AllowPrivate:   netguard.AllowPrivateOIDC(),
		AllowHTTP:      false,
		AllowRedirects: false,
	}
}

func validateHTTPSURL(raw string) error {
	opts := authnNetguardOpts()
	parsed, err := netguard.ValidateURL(raw, opts)
	if err != nil {
		if opts.AllowPrivate {
			return errors.New("URL must be an explicit HTTPS URL (loopback and metadata addresses are blocked)")
		}
		return errors.New("URL must be an explicit public HTTPS URL")
	}
	if parsed.RawQuery != "" {
		return errors.New("URL must not contain query parameters")
	}
	return nil
}

func newSafeAuthnHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := netguard.NewSafeHTTPClient(timeout, authnNetguardOpts())
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return client
}

func (s *JWKSKeySet) Key(ctx context.Context, kid string) (JWKKey, error) {
	if s == nil || strings.TrimSpace(kid) == "" {
		return JWKKey{}, ErrUnknownKey
	}
	now := s.now()
	s.mu.RLock()
	loaded := s.loaded
	fresh := loaded && now.Sub(s.fetchedAt) < s.cacheTTL
	key, found := s.keys[kid]
	sinceAttempt := now.Sub(s.lastAttempt)
	s.mu.RUnlock()

	if found && fresh {
		return key, nil
	}
	if loaded && found && sinceAttempt < s.missCooldown {
		return key, nil
	}
	if !found && loaded && fresh && sinceAttempt < s.missCooldown {
		return JWKKey{}, ErrUnknownKey
	}

	if err := s.refresh(ctx); err != nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if !s.loaded {
			return JWKKey{}, ErrProviderUnavailable
		}
		if cached, ok := s.keys[kid]; ok {
			return cached, nil
		}
		return JWKKey{}, ErrUnknownKey
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if refreshed, ok := s.keys[kid]; ok {
		return refreshed, nil
	}
	return JWKKey{}, ErrUnknownKey
}

func (s *JWKSKeySet) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.jwksURL, nil)
	if err != nil {
		return ErrProviderUnavailable
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	now := s.now()
	if err != nil {
		s.mu.Lock()
		s.lastAttempt = now
		s.mu.Unlock()
		return ErrProviderUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.mu.Lock()
		s.lastAttempt = now
		s.mu.Unlock()
		return ErrProviderUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil || len(body) > maxJWKSBytes {
		s.mu.Lock()
		s.lastAttempt = now
		s.mu.Unlock()
		return ErrProviderUnavailable
	}
	parsed, err := parseJWKS(body)
	if err != nil {
		s.mu.Lock()
		s.lastAttempt = now
		s.mu.Unlock()
		return ErrProviderUnavailable
	}
	s.mu.Lock()
	s.keys = parsed
	s.fetchedAt = now
	s.lastAttempt = now
	s.loaded = true
	s.mu.Unlock()
	return nil
}

type rawJWKS struct {
	Keys []rawJWK `json:"keys"`
}

type rawJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWKS(data []byte) (map[string]JWKKey, error) {
	var set rawJWKS
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	keys := make(map[string]JWKKey, len(set.Keys))
	for _, k := range set.Keys {
		if strings.TrimSpace(k.Kid) == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := parseJWKPublicKey(k)
		if err != nil {
			continue
		}
		keys[k.Kid] = JWKKey{Kid: k.Kid, Alg: k.Alg, PublicKey: pub}
	}
	return keys, nil
}

func parseJWKPublicKey(k rawJWK) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) == 0 {
			return nil, errors.New("invalid RSA modulus")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, errors.New("invalid RSA exponent")
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 {
			return nil, errors.New("RSA key smaller than 2048 bits")
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e < 3 || e%2 == 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "EC":
		var curve elliptic.Curve
		var coordLen int
		switch k.Crv {
		case "P-256":
			curve, coordLen = elliptic.P256(), 32
		case "P-384":
			curve, coordLen = elliptic.P384(), 48
		case "P-521":
			curve, coordLen = elliptic.P521(), 66
		default:
			return nil, errors.New("unsupported EC curve")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != coordLen {
			return nil, errors.New("invalid EC x coordinate")
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(yBytes) != coordLen {
			return nil, errors.New("invalid EC y coordinate")
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("EC point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, errors.New("unsupported OKP curve")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key")
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, errors.New("unsupported key type")
	}
}
