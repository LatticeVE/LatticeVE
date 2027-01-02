package templates

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/netguard"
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

type RawReplacer interface {
	ReplaceRaw(ctx context.Context, templateID string, src io.Reader, maxBytes int64) (int64, [sha256.Size]byte, bool, error)
}

type RawVerifiedReplacer interface {
	ReplaceRawVerified(ctx context.Context, templateID string, src io.Reader, maxBytes int64, expectedSHA256 string) (int64, [sha256.Size]byte, bool, error)
}

type RawValidatedReplacer interface {
	ReplaceRawValidated(ctx context.Context, templateID string, src io.Reader, maxBytes int64, expectedSHA256 string, spec ValidationSpec) (int64, [sha256.Size]byte, bool, error)
}

type KernelStore interface {
	HasKernel(sha256Hex string) bool
	ImportKernelVerified(ctx context.Context, expectedSHA256 string, src io.Reader, maxBytes int64) (int64, bool, error)
}

type KernelValidatedStore interface {
	ImportKernelValidated(ctx context.Context, expectedSHA256, arch string, src io.Reader, maxBytes int64) (int64, bool, error)
}

type ISOStore interface {
	ImportISOVerified(ctx context.Context, isoID string, src io.Reader, maxBytes int64, expectedSHA256 string) (int64, [sha256.Size]byte, bool, error)
	OpenISO(isoID string) (*os.File, int64, error)
	DeleteISO(isoID string) error
}

type Downloader struct {
	// Client is optional and intended for tests. Production callers use the
	// SSRF-restricted client constructed by safeHTTPClient.
	Client *http.Client
}

var templateNetguardOpts = netguard.Options{
	AllowPrivate:   false,
	AllowHTTP:      false,
	AllowRedirects: true,
	MaxRedirects:   maxTemplateRedirects,
}

// ValidateSourceURL accepts public HTTPS URLs, including presigned object-store
// URLs with query parameters. Userinfo, fragments, unsafe hosts, and non-HTTPS
// schemes are rejected.
func ValidateSourceURL(raw string) (*url.URL, error) {
	parsed, err := netguard.ValidateURL(raw, templateNetguardOpts)
	if err != nil {
		return nil, ErrUnsafeURL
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

func safeHTTPClient() *http.Client {
	client := netguard.NewSafeHTTPClient(30*time.Second, templateNetguardOpts)
	client.Timeout = 0
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.DisableCompression = true
		tr.ForceAttemptHTTP2 = true
	}
	return client
}

// SafeHTTPClient returns an HTTP client that only dials public addresses and
// rejects unsafe redirects or HTTPS downgrades.
func SafeHTTPClient() *http.Client {
	client := safeHTTPClient()
	client.CheckRedirect = safeRedirectPolicy
	return client
}

// SafeRedirectPolicy enforces bounded redirects to public HTTPS targets.
func SafeRedirectPolicy(req *http.Request, via []*http.Request) error {
	return safeRedirectPolicy(req, via)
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
	return d.importURL(ctx, rawURL, expectedSHA256, templateID, limit, store, nil)
}

// ImportURLValidated downloads a public HTTPS raw image and validates its
// format/structure (and K3s Firecracker rootfs contract when K3sVersion is set)
// before publishing it in the template store.
func (d *Downloader) ImportURLValidated(ctx context.Context, rawURL, expectedSHA256, templateID string, limit int64, store RawImporter, spec ValidationSpec) (int64, [sha256.Size]byte, bool, error) {
	return d.importURL(ctx, rawURL, expectedSHA256, templateID, limit, store, &spec)
}

func (d *Downloader) importURL(ctx context.Context, rawURL, expectedSHA256, templateID string, limit int64, store RawImporter, spec *ValidationSpec) (int64, [sha256.Size]byte, bool, error) {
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
	var sizeBytes int64
	var digest [sha256.Size]byte
	var created bool
	verifiedBeforePublish := false
	if spec != nil && strings.TrimSpace(spec.Format) != "" {
		if validated, ok := store.(RawValidatedReplacer); ok {
			sizeBytes, digest, created, err = validated.ReplaceRawValidated(ctx, templateID, response.Body, limit, normalizedSHA, *spec)
			verifiedBeforePublish = true
		} else if verified, ok := store.(RawVerifiedReplacer); ok {
			sizeBytes, digest, created, err = verified.ReplaceRawVerified(ctx, templateID, response.Body, limit, normalizedSHA)
			verifiedBeforePublish = true
		} else if replacer, ok := store.(RawReplacer); ok {
			sizeBytes, digest, created, err = replacer.ReplaceRaw(ctx, templateID, response.Body, limit)
		} else {
			sizeBytes, digest, created, err = store.ImportRaw(ctx, templateID, response.Body, limit)
		}
	} else if verified, ok := store.(RawVerifiedReplacer); ok {
		sizeBytes, digest, created, err = verified.ReplaceRawVerified(ctx, templateID, response.Body, limit, normalizedSHA)
		verifiedBeforePublish = true
	} else if replacer, ok := store.(RawReplacer); ok {
		sizeBytes, digest, created, err = replacer.ReplaceRaw(ctx, templateID, response.Body, limit)
	} else {
		sizeBytes, digest, created, err = store.ImportRaw(ctx, templateID, response.Body, limit)
	}
	if err != nil {
		return 0, zero, false, err
	}
	if normalizedSHA != "" && !verifiedBeforePublish {
		expected, _ := hex.DecodeString(normalizedSHA)
		if subtle.ConstantTimeCompare(digest[:], expected) != 1 {
			return sizeBytes, digest, created, ErrChecksumMismatch
		}
	}
	return sizeBytes, digest, created, nil
}

// ImportKernelURL downloads a public HTTPS Firecracker guest kernel, verifies
// its mandatory SHA-256 digest, and stores it in store. If store already holds
// the verified kernel for expectedSHA256, no network request is made.
func (d *Downloader) ImportKernelURL(ctx context.Context, rawURL, expectedSHA256 string, limit int64, store KernelStore) (int64, bool, error) {
	return d.importKernelURL(ctx, rawURL, expectedSHA256, "", limit, store, false)
}

// ImportKernelURLValidated downloads a public HTTPS Firecracker guest kernel,
// verifies its SHA-256 digest and architecture header, and stores it in store.
func (d *Downloader) ImportKernelURLValidated(ctx context.Context, rawURL, expectedSHA256, arch string, limit int64, store KernelStore) (int64, bool, error) {
	return d.importKernelURL(ctx, rawURL, expectedSHA256, arch, limit, store, true)
}

func (d *Downloader) importKernelURL(ctx context.Context, rawURL, expectedSHA256, arch string, limit int64, store KernelStore, validate bool) (int64, bool, error) {
	if _, err := ValidateSourceURL(rawURL); err != nil {
		return 0, false, err
	}
	if store == nil || limit <= 0 {
		return 0, false, errors.New("invalid kernel import request")
	}
	normalizedSHA, ok := ValidSourceSHA256(expectedSHA256)
	if !ok || normalizedSHA == "" {
		return 0, false, errors.New("kernel import requires a valid sha256 digest")
	}
	if store.HasKernel(normalizedSHA) {
		return 0, false, nil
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
		return 0, false, ErrUnsafeURL
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "latticeve-template-importer/1")
	response, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrUnsafeURL) || errors.Is(err, ErrDownloadFailed) {
			return 0, false, err
		}
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		return 0, false, fmt.Errorf("%w: request failed", ErrDownloadFailed)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return 0, false, fmt.Errorf("%w: HTTP %d", ErrDownloadFailed, response.StatusCode)
	}
	if response.ContentLength > limit {
		return 0, false, fmt.Errorf("%w: kernel exceeds size limit", ErrDownloadFailed)
	}
	if validate {
		if ks, ok := store.(KernelValidatedStore); ok {
			return ks.ImportKernelValidated(ctx, normalizedSHA, arch, response.Body, limit)
		}
	}
	return store.ImportKernelVerified(ctx, normalizedSHA, response.Body, limit)
}

// ImportISOURL downloads a public HTTPS ISO image, streams it into Secondary
// Storage, and verifies the optional SHA-256 digest.
func (d *Downloader) ImportISOURL(ctx context.Context, rawURL, expectedSHA256, isoID string, limit int64, store ISOStore) (int64, [sha256.Size]byte, bool, error) {
	var zero [sha256.Size]byte
	if _, err := ValidateSourceURL(rawURL); err != nil {
		return 0, zero, false, err
	}
	if store == nil || isoID == "" || limit <= 0 {
		return 0, zero, false, errors.New("invalid ISO import request")
	}
	normalizedSHA, ok := ValidSourceSHA256(expectedSHA256)
	if !ok {
		return 0, zero, false, errors.New("invalid ISO checksum")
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
		return 0, zero, false, fmt.Errorf("%w: ISO exceeds size limit", ErrDownloadFailed)
	}
	return store.ImportISOVerified(ctx, isoID, response.Body, limit, normalizedSHA)
}
