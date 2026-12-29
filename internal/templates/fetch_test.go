package templates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/netguard"
)

func TestValidateSourceURLRestrictions(t *testing.T) {
	valid := []string{
		"https://objects.example.com/images/base.raw",
		"https://objects.example.com/images/base.raw?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc",
		"https://203.0.114.10/image.raw",
		"https://[2606:4700:4700::1111]/image.raw",
	}
	for _, raw := range valid {
		if _, err := ValidateSourceURL(raw); err != nil {
			t.Errorf("ValidateSourceURL(%q) = %v, want nil", raw, err)
		}
	}
	invalid := []string{
		"http://objects.example.com/image.raw",
		"https://localhost/image.raw",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://127.0.0.1/image.raw",
		"https://10.0.0.1/image.raw",
		"https://169.254.169.254/latest/meta-data/",
		"https://172.16.0.5/image.raw",
		"https://192.168.1.5/image.raw",
		"https://100.64.0.1/image.raw",
		"https://[::1]/image.raw",
		"https://[fc00::1]/image.raw",
		"https://[fe80::1]/image.raw",
		"https://user:pass@objects.example.com/image.raw",
		"https://objects.example.com/image.raw#fragment",
		"https://objects.example.com:0/image.raw",
		"https://objects.example.com:99999/image.raw",
		"https://objects.example.com/a b",
		"",
	}
	for _, raw := range invalid {
		if _, err := ValidateSourceURL(raw); !errors.Is(err, ErrUnsafeURL) {
			t.Errorf("ValidateSourceURL(%q) = %v, want ErrUnsafeURL", raw, err)
		}
	}
	for _, addr := range []string{"127.0.0.1", "10.1.2.3", "192.0.2.1", "198.18.0.1", "224.0.0.1", "2001:db8::1", "::1", "::ffff:127.0.0.1"} {
		if netguard.IsAllowedAddr(mustAddr(t, addr), templateNetguardOpts) {
			t.Errorf("netguard.IsAllowedAddr(%s) = true, want false", addr)
		}
	}
	if !netguard.IsAllowedAddr(mustAddr(t, "203.0.114.10"), templateNetguardOpts) {
		t.Error("public address rejected")
	}
}

func TestValidSourceSHA256(t *testing.T) {
	digest := strings.Repeat("A1", 32)
	got, ok := ValidSourceSHA256(" " + digest + " ")
	if !ok || got != strings.ToLower(digest) {
		t.Fatalf("ValidSourceSHA256 = %q, %v", got, ok)
	}
	if got, ok := ValidSourceSHA256(""); !ok || got != "" {
		t.Fatalf("empty SHA-256 = %q, %v; want empty accepted", got, ok)
	}
	for _, bad := range []string{"abc", strings.Repeat("z", 64), strings.Repeat("a", 63)} {
		if _, ok := ValidSourceSHA256(bad); ok {
			t.Errorf("ValidSourceSHA256(%q) accepted invalid digest", bad)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func response(status int, body string, headers map[string]string) *http.Response {
	header := http.Header{}
	for key, value := range headers {
		header.Set(key, value)
	}
	contentLength := int64(len(body))
	if raw := header.Get("Content-Length"); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil {
			contentLength = parsed
		}
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: header, ContentLength: contentLength, Body: io.NopCloser(strings.NewReader(body))}
}

type fakeRawImporter struct {
	gotLimit int64
	gotData  []byte
	result   [32]byte
	created  bool
	err      error
	calls    int
}

func (f *fakeRawImporter) ImportRaw(_ context.Context, _ string, src io.Reader, maxBytes int64) (int64, [sha256.Size]byte, bool, error) {
	f.calls++
	f.gotLimit = maxBytes
	data, err := io.ReadAll(src)
	if err != nil {
		return 0, [32]byte{}, false, err
	}
	f.gotData = data
	if f.err != nil {
		return 0, [32]byte{}, false, f.err
	}
	digest := f.result
	if digest == ([32]byte{}) {
		digest = sha256.Sum256(data)
	}
	return int64(len(data)), digest, f.created, nil
}

func TestImportURLSuccessAndChecksum(t *testing.T) {
	payload := []byte("raw-image-bytes")
	digest := sha256.Sum256(payload)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Accept") != "application/octet-stream" || req.Header.Get("User-Agent") == "" {
			t.Errorf("request headers missing: %v", req.Header)
		}
		return response(http.StatusOK, string(payload), map[string]string{"Content-Length": "15"}), nil
	})}
	downloader := &Downloader{Client: client}
	store := &fakeRawImporter{created: true}
	size, gotDigest, created, err := downloader.ImportURL(context.Background(), "https://objects.example.com/base.raw?sig=secret", hex.EncodeToString(digest[:]), "template-1", 1024, store)
	if err != nil {
		t.Fatalf("ImportURL: %v", err)
	}
	if size != int64(len(payload)) || gotDigest != digest || !created || store.calls != 1 || store.gotLimit != 1024 || !bytes.Equal(store.gotData, payload) {
		t.Fatalf("unexpected import result size=%d digest=%x created=%v limit=%d", size, gotDigest, created, store.gotLimit)
	}

	store = &fakeRawImporter{created: true}
	wrong := strings.Repeat("00", 32)
	if _, _, _, err := downloader.ImportURL(context.Background(), "https://objects.example.com/base.raw", wrong, "template-1", 1024, store); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("checksum mismatch error = %v, want ErrChecksumMismatch", err)
	}
}

func TestImportURLRejectsRedirectsToPrivateTargets(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return response(http.StatusFound, "", map[string]string{"Location": "https://127.0.0.1/latest/meta-data/"}), nil
	})}
	_, _, _, err := (&Downloader{Client: client}).ImportURL(context.Background(), "https://objects.example.com/start", "", "template-1", 1024, &fakeRawImporter{})
	if !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("redirect to private address error = %v, want ErrUnsafeURL", err)
	}

	tooMany := httptest.NewRequest(http.MethodGet, "https://objects.example.com/start", nil)
	via := make([]*http.Request, maxTemplateRedirects)
	for i := range via {
		via[i] = httptest.NewRequest(http.MethodGet, "https://objects.example.com/start", nil)
	}
	if err := safeRedirectPolicy(tooMany, via); !errors.Is(err, ErrDownloadFailed) {
		t.Fatalf("redirect limit error = %v, want ErrDownloadFailed", err)
	}
}

func TestImportURLSizeLimitAndSanitizedErrors(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return response(http.StatusOK, "", map[string]string{"Content-Length": "2048"}), nil
	})}
	store := &fakeRawImporter{}
	_, _, _, err := (&Downloader{Client: client}).ImportURL(context.Background(), "https://objects.example.com/base.raw?sig=topsecret", "", "template-1", 1024, store)
	if !errors.Is(err, ErrDownloadFailed) || store.calls != 0 {
		t.Fatalf("oversize error = %v, store calls=%d", err, store.calls)
	}

	client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed for https://objects.example.com/base.raw?sig=topsecret")
	})}
	_, _, _, err = (&Downloader{Client: client}).ImportURL(context.Background(), "https://objects.example.com/base.raw?sig=topsecret", "", "template-1", 1024, store)
	if !errors.Is(err, ErrDownloadFailed) {
		t.Fatalf("transport error = %v, want ErrDownloadFailed", err)
	}
	if strings.Contains(err.Error(), "topsecret") || strings.Contains(err.Error(), "objects.example.com") {
		t.Fatalf("error leaked source URL or query: %v", err)
	}

	client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return response(http.StatusForbidden, "secret body", nil), nil
	})}
	_, _, _, err = (&Downloader{Client: client}).ImportURL(context.Background(), "https://objects.example.com/base.raw", "", "template-1", 1024, store)
	if !errors.Is(err, ErrDownloadFailed) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("HTTP error = %v", err)
	}
}

func mustAddr(t *testing.T, raw string) netip.Addr {
	t.Helper()
	parsed, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatalf("parse addr %q: %v", raw, err)
	}
	return parsed
}
