package templates

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	maxTemplateURLLength = 2048
	maxTemplateRedirects = 5
)

var (
	ErrUnsafeURL        = errors.New("template source URL is not allowed")
	ErrDownloadFailed   = errors.New("template download failed")
	ErrChecksumMismatch = errors.New("template checksum mismatch")
)

type RawImporter interface {
	ImportRaw(ctx context.Context, templateID string, src io.Reader, maxBytes int64) (int64, [sha256.Size]byte, bool, error)
}

type Downloader struct {
	// Client is optional and intended for tests. Production callers use the
	// SSRF-restricted client constructed by safeHTTPClient.
	Client *http.Client
}

var forbiddenTemplatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func isPublicTemplateAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, prefix := range forbiddenTemplatePrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// ValidateSourceURL accepts public HTTPS URLs, including presigned object-store
// URLs with query parameters. Userinfo, fragments, unsafe hosts, and non-HTTPS
// schemes are rejected.
func ValidateSourceURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxTemplateURLLength || strings.ContainsAny(raw, "\x00\r\n\t ") {
		return nil, ErrUnsafeURL
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.Host == "" ||
		parsed.User != nil || parsed.Fragment != "" || parsed.RawFragment != "" {
		return nil, ErrUnsafeURL
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return nil, ErrUnsafeURL
	}
	switch host {
	case "localhost", "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
		return nil, ErrUnsafeURL
	}
	if strings.HasSuffix(host, ".localhost") {
		return nil, ErrUnsafeURL
	}
	if addr, err := netip.ParseAddr(host); err == nil && !isPublicTemplateAddr(addr) {
		return nil, ErrUnsafeURL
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

func ValidSourceSHA256(raw string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if normalized == "" {
		return "", true
	}
	decoded, err := hex.DecodeString(normalized)
	if err != nil || len(decoded) != sha256.Size {
		return "", false
	}
	return normalized, true
}

func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return nil, ErrUnsafeURL
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	var candidates []netip.Addr
	if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
		candidates = []netip.Addr{parsed}
	} else {
		resolved, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("%w: DNS lookup failed", ErrDownloadFailed)
		}
		candidates = resolved
	}
	var chosen netip.Addr
	for _, candidate := range candidates {
		if isPublicTemplateAddr(candidate) {
			chosen = candidate.Unmap()
			break
		}
	}
	if !chosen.IsValid() {
		return nil, ErrUnsafeURL
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
}

func safeHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           safeDialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{Transport: transport}
}

func safeRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= maxTemplateRedirects {
		return fmt.Errorf("%w: too many redirects", ErrDownloadFailed)
	}
	if _, err := ValidateSourceURL(req.URL.String()); err != nil {
		return err
	}
	return nil
}

// ImportURL downloads a public HTTPS raw image, streams it into the template
// store, and verifies the optional SHA-256 digest. It never includes the
// source URL, including presigned query credentials, in returned errors.
func (d *Downloader) ImportURL(ctx context.Context, rawURL, expectedSHA256, templateID string, limit int64, store RawImporter) (int64, [sha256.Size]byte, bool, error) {
	var zero [sha256.Size]byte
	if _, err := ValidateSourceURL(rawURL); err != nil {
		return 0, zero, false, err
	}
	if store == nil || templateID == "" || limit <= 0 {
		return 0, zero, false, errors.New("invalid template import request")
	}
	normalizedSHA, ok := ValidSourceSHA256(expectedSHA256)
	if !ok {
		return 0, zero, false, errors.New("invalid template checksum")
	}
	var client *http.Client
	if d != nil && d.Client != nil {
		cloned := *d.Client
		cloned.CheckRedirect = safeRedirectPolicy
		client = &cloned
	} else {
		client = safeHTTPClient()
		client.CheckRedirect = safeRedirectPolicy
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, zero, false, ErrUnsafeURL
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "latticeve-template-importer/1")
	response, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrUnsafeURL) || errors.Is(err, ErrDownloadFailed) {
			return 0, zero, false, err
		}
		if ctx.Err() != nil {
			return 0, zero, false, ctx.Err()
		}
		return 0, zero, false, fmt.Errorf("%w: request failed", ErrDownloadFailed)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return 0, zero, false, fmt.Errorf("%w: HTTP %d", ErrDownloadFailed, response.StatusCode)
	}
	if response.ContentLength > limit {
		return 0, zero, false, fmt.Errorf("%w: image exceeds size limit", ErrDownloadFailed)
	}
	sizeBytes, digest, created, err := store.ImportRaw(ctx, templateID, response.Body, limit)
	if err != nil {
		return 0, zero, false, err
	}
	if normalizedSHA != "" {
		expected, _ := hex.DecodeString(normalizedSHA)
		if subtle.ConstantTimeCompare(digest[:], expected) != 1 {
			return sizeBytes, digest, created, ErrChecksumMismatch
		}
	}
	return sizeBytes, digest, created, nil
}
