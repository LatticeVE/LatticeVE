package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

const (
	MaxURLLength        = 2048
	DefaultMaxRedirects = 5
)

var (
	ErrUnsafeURL        = errors.New("URL target is not allowed")
	ErrTooManyRedirects = errors.New("too many redirects")
)

// Options controls URL validation and safe outbound dialing.
type Options struct {
	AllowPrivate   bool
	AllowHTTP      bool
	AllowRedirects bool
	MaxRedirects   int
}

func envBool(key string) (val bool, set bool) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return false, false
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false, false
	}
	switch s {
	case "1", "true", "yes":
		return true, true
	case "0", "false", "no":
		return false, true
	default:
		return false, false
	}
}

func allowPrivateFor(featureEnv string) bool {
	if v, ok := envBool(featureEnv); ok {
		return v
	}
	if v, ok := envBool("LATTICEVE_ALLOW_PRIVATE_URLS"); ok {
		return v
	}
	return false
}

// AllowPrivateOIDC reports whether OIDC/JWKS endpoints may target RFC1918/ULA/CGNAT/internal addresses.
func AllowPrivateOIDC() bool { return allowPrivateFor("LATTICEVE_ALLOW_PRIVATE_OIDC") }

// AllowPrivateWebhooks reports whether alert webhooks may target RFC1918/ULA/CGNAT/internal addresses.
func AllowPrivateWebhooks() bool { return allowPrivateFor("LATTICEVE_ALLOW_PRIVATE_WEBHOOKS") }

// AllowPrivateK3sManifest reports whether the K3s image manifest URL may target RFC1918/ULA/CGNAT/internal addresses.
func AllowPrivateK3sManifest() bool { return allowPrivateFor("LATTICEVE_ALLOW_PRIVATE_K3S_MANIFEST") }

var (
	alwaysBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba cloud metadata
		netip.MustParsePrefix("169.254.0.0/16"),  // Link-local / cloud metadata
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("64:ff9b::/96"),  // NAT64
		netip.MustParsePrefix("100::/64"),      // Discard-only
		netip.MustParsePrefix("2001:db8::/32"), // Documentation
		netip.MustParsePrefix("fe80::/10"),     // Link-local
		netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IPv6 metadata
	}
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

// IsAllowedAddr checks whether an IP address is permitted under opts.
// Loopback, link-local, cloud metadata, 0.0.0.0/8, multicast, NAT64, and reserved
// ranges are always rejected, even when AllowPrivate is true.
func IsAllowedAddr(addr netip.Addr, opts Options) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range alwaysBlockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	if !opts.AllowPrivate {
		if !addr.IsGlobalUnicast() || addr.IsPrivate() {
			return false
		}
		if addr.Is4() && cgnatPrefix.Contains(addr) {
			return false
		}
	}
	return true
}

func containsControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isAlwaysBlockedHostname(host string) bool {
	switch host {
	case "localhost", "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
		return true
	}
	return strings.HasSuffix(host, ".localhost")
}

// ValidateURL validates an outbound URL against opts.
func ValidateURL(raw string, opts Options) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > MaxURLLength || containsControlOrSpace(trimmed) {
		return nil, ErrUnsafeURL
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Opaque != "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawFragment != "" {
		return nil, ErrUnsafeURL
	}
	scheme := strings.ToLower(parsed.Scheme)
	if opts.AllowHTTP {
		if scheme != "https" && scheme != "http" {
			return nil, ErrUnsafeURL
		}
	} else if scheme != "https" {
		return nil, ErrUnsafeURL
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return nil, ErrUnsafeURL
	}
	if isAlwaysBlockedHostname(host) {
		return nil, ErrUnsafeURL
	}
	if !opts.AllowPrivate && strings.HasSuffix(host, ".internal") {
		return nil, ErrUnsafeURL
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !IsAllowedAddr(addr, opts) {
			return nil, ErrUnsafeURL
		}
	}
	if port := parsed.Port(); port != "" {
		var n int
		for _, r := range port {
			if r < '0' || r > '9' {
				return nil, ErrUnsafeURL
			}
			n = n*10 + int(r-'0')
			if n > 65535 {
				return nil, ErrUnsafeURL
			}
		}
		if n < 1 {
			return nil, ErrUnsafeURL
		}
	}
	return parsed, nil
}

// NewSafeHTTPClient builds an http.Client whose DialContext and redirect policy
// enforce opts at connection time (preventing DNS rebinding and unsafe redirects).
func NewSafeHTTPClient(timeout time.Duration, opts Options) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tlsTimeout := timeout
	if tlsTimeout > 10*time.Second {
		tlsTimeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: tlsTimeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || host == "" || port == "" {
				return nil, ErrUnsafeURL
			}
			host = strings.TrimSuffix(strings.ToLower(host), ".")
			if isAlwaysBlockedHostname(host) {
				return nil, ErrUnsafeURL
			}
			if !opts.AllowPrivate && strings.HasSuffix(host, ".internal") {
				return nil, ErrUnsafeURL
			}
			var candidates []netip.Addr
			if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
				candidates = []netip.Addr{parsed}
			} else {
				resolved, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if lookupErr != nil || len(resolved) == 0 {
					return nil, fmt.Errorf("DNS lookup failed: %w", ErrUnsafeURL)
				}
				candidates = resolved
			}
			var chosen []netip.Addr
			for _, c := range candidates {
				if IsAllowedAddr(c, opts) {
					chosen = append(chosen, c.Unmap())
				}
			}
			if len(chosen) == 0 {
				return nil, ErrUnsafeURL
			}
			var lastErr error
			for _, ip := range chosen {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   10,
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !opts.AllowRedirects {
				return errors.New("redirects are not allowed")
			}
			if len(via) >= maxRedirects {
				return ErrTooManyRedirects
			}
			if _, err := ValidateURL(req.URL.String(), opts); err != nil {
				return err
			}
			return nil
		},
	}
}
