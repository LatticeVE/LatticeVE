package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// allowLoopbackForTest enables loopback targets in unit tests only.
var allowLoopbackForTest bool

// S3Config configures a minimal stdlib AWS SigV4 S3 client.
type S3Config struct {
	Endpoint           string
	Region             string
	Bucket             string
	Prefix             string
	AccessKeyID        string
	SecretAccessKey    string
	ForcePathStyle     bool
	InsecureSkipVerify bool
	CACertPEM          string
	Timeout            time.Duration
}

// S3Object summarizes an object returned by ListObjectsV2.
type S3Object struct {
	Key          string
	Size         int64
	ETag         string
	LastModified string
}

// S3Client performs signed S3-compatible object operations using only the Go standard library.
type S3Client struct {
	cfg        S3Config
	baseURL    *url.URL
	httpClient *http.Client
	now        func() time.Time
}

func isDisallowedEndpointHost(host string) bool {
	h := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(host), "."))
	if h == "" || h == "metadata.google.internal" || h == "metadata.goog" {
		return true
	}
	if (h == "localhost" || strings.HasSuffix(h, ".localhost")) && !allowLoopbackForTest {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return isDisallowedEndpointAddr(addr)
	}
	return false
}

func isDisallowedEndpointAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return !allowLoopbackForTest
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.Zone() != "" {
		return true
	}
	if addr.Is4() {
		if netip.MustParsePrefix("0.0.0.0/8").Contains(addr) ||
			netip.MustParsePrefix("100.100.100.200/32").Contains(addr) ||
			netip.MustParsePrefix("169.254.0.0/16").Contains(addr) {
			return true
		}
	} else if netip.MustParsePrefix("fd00:ec2::254/128").Contains(addr) ||
		netip.MustParsePrefix("fe80::/10").Contains(addr) {
		return true
	}
	return false
}

// NewS3Client validates cfg and returns a configured SigV4 client.
func NewS3Client(cfg S3Config) (*S3Client, error) {
	ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("S3 endpoint must be an http:// or https:// URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("S3 endpoint must not contain userinfo, query parameters, or fragments")
	}
	if isDisallowedEndpointHost(u.Hostname()) {
		return nil, fmt.Errorf("S3 endpoint host %q is not allowed", u.Hostname())
	}
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("S3 bucket is required")
	}
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.SecretAccessKey) == "" {
		return nil, errors.New("S3 access key ID and secret access key are required")
	}
	cfg.Endpoint = ep
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = "us-east-1"
	}
	cfg.Prefix = strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	if cfg.Timeout < 0 {
		cfg.Timeout = 0
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
	if ca := strings.TrimSpace(cfg.CACertPEM); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("invalid S3 CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	safeDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if isDisallowedEndpointHost(host) {
			return nil, fmt.Errorf("S3 endpoint host %q is not allowed", host)
		}
		var ips []netip.Addr
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			ips = []netip.Addr{addr}
		} else {
			resolved, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lookupErr != nil {
				return nil, lookupErr
			}
			ips = resolved
		}
		var lastErr error
		for _, ip := range ips {
			if isDisallowedEndpointAddr(ip) {
				return nil, fmt.Errorf("S3 endpoint resolved to disallowed IP %s", ip)
			}
		}
		for _, ip := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no addresses resolved for %s", host)
		}
		return nil, lastErr
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           safeDial,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       tlsCfg,
	}
	return &S3Client{
		cfg:     cfg,
		baseURL: u,
		httpClient: &http.Client{
			// Timeout is an optional explicit total client timeout. Leave it
			// zero by default so large streamed backups are governed by the
			// caller's context rather than a fixed 30-second transfer limit.
			Timeout:   cfg.Timeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: time.Now,
	}, nil
}

func (c *S3Client) objectURL(key string, query url.Values) (*url.URL, string) {
	cleanKey := strings.TrimLeft(key, "/")
	basePath := strings.TrimRight(c.baseURL.Path, "/")
	u := *c.baseURL
	if c.cfg.ForcePathStyle {
		u.Path = basePath + "/" + c.cfg.Bucket
		if cleanKey != "" {
			u.Path += "/" + cleanKey
		}
	} else {
		u.Host = c.cfg.Bucket + "." + c.baseURL.Host
		if cleanKey != "" {
			u.Path = basePath + "/" + cleanKey
		} else {
			u.Path = basePath + "/"
		}
	}
	if len(query) > 0 {
		u.RawQuery = canonicalQuery(query)
	}
	return &u, u.Host
}

func awsEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

func canonicalURI(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	parts := strings.Split(rawPath, "/")
	for i, p := range parts {
		parts[i] = awsEncode(p)
	}
	return strings.Join(parts, "/")
}

func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range q {
		ek := awsEncode(k)
		for _, v := range vs {
			pairs = append(pairs, kv{ek, awsEncode(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func (c *S3Client) signRequest(req *http.Request, payloadHash string, now time.Time) {
	t := now.UTC()
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", req.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL.Path),
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, c.cfg.Region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+c.cfg.SecretAccessKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(c.cfg.Region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.cfg.AccessKeyID, scope, signedHeaders, sig,
	))
}

func (c *S3Client) do(ctx context.Context, method, key string, query url.Values, body []byte, contentType string) (*http.Response, error) {
	u, host := c.objectURL(key, query)
	var rdr io.Reader
	payloadHash := emptyPayloadSHA256
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
		payloadHash = sha256Hex(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return nil, err
	}
	req.Host = host
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	c.signRequest(req, payloadHash, c.now())
	return c.httpClient.Do(req)
}

func readS3ErrorMessage(resp *http.Response) string {
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || len(data) == 0 {
		return fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	var xmlErr struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	if xml.Unmarshal(data, &xmlErr) == nil && (xmlErr.Code != "" || xmlErr.Message != "") {
		if xmlErr.Code != "" && xmlErr.Message != "" {
			return fmt.Sprintf("HTTP %d (%s): %s", resp.StatusCode, xmlErr.Code, xmlErr.Message)
		}
		if xmlErr.Code != "" {
			return fmt.Sprintf("HTTP %d (%s)", resp.StatusCode, xmlErr.Code)
		}
		return fmt.Sprintf("HTTP %d: %s", resp.StatusCode, xmlErr.Message)
	}
	return fmt.Sprintf("HTTP %d", resp.StatusCode)
}

// ListObjectsV2 lists objects under prefix (up to maxKeys, defaulting to 1000).
func (c *S3Client) ListObjectsV2(ctx context.Context, prefix string, maxKeys int) ([]S3Object, error) {
	q := url.Values{}
	q.Set("list-type", "2")
	if maxKeys > 0 {
		q.Set("max-keys", strconv.Itoa(maxKeys))
	}
	if prefix = strings.TrimLeft(prefix, "/"); prefix != "" {
		q.Set("prefix", prefix)
	}
	resp, err := c.do(ctx, http.MethodGet, "", q, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(readS3ErrorMessage(resp))
	}
	var result struct {
		Contents []struct {
			Key          string `xml:"Key"`
			Size         int64  `xml:"Size"`
			ETag         string `xml:"ETag"`
			LastModified string `xml:"LastModified"`
		} `xml:"Contents"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode S3 ListObjectsV2 response: %w", err)
	}
	out := make([]S3Object, 0, len(result.Contents))
	for _, item := range result.Contents {
		out = append(out, S3Object{
			Key:          item.Key,
			Size:         item.Size,
			ETag:         item.ETag,
			LastModified: item.LastModified,
		})
	}
	return out, nil
}

// HeadObject reports whether key exists and returns its Content-Length.
func (c *S3Client) HeadObject(ctx context.Context, key string) (bool, int64, error) {
	resp, err := c.do(ctx, http.MethodHead, key, nil, nil, "")
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, 0, errors.New(readS3ErrorMessage(resp))
	}
	return true, resp.ContentLength, nil
}

// PutObject uploads data to key.
func (c *S3Client) PutObject(ctx context.Context, key string, data []byte, contentType string) error {
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	resp, err := c.do(ctx, http.MethodPut, key, nil, data, contentType)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New(readS3ErrorMessage(resp))
	}
	return nil
}

// GetObject downloads key and returns its bytes.
func (c *S3Client) GetObject(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, key, nil, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(readS3ErrorMessage(resp))
	}
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

// DeleteObject deletes key from the bucket.
func (c *S3Client) DeleteObject(ctx context.Context, key string) error {
	resp, err := c.do(ctx, http.MethodDelete, key, nil, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return errors.New(readS3ErrorMessage(resp))
	}
	return nil
}

// PutObjectFile streams a local file to key with AWS SigV4 signing and returns
// the uploaded byte size and lowercase hex SHA-256 digest.
func (c *S3Client) PutObjectFile(ctx context.Context, key, filePath, contentType string) (int64, string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	hasher := sha256.New()
	size, err := io.Copy(hasher, f)
	if err != nil {
		return 0, "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, "", err
	}
	payloadHash := hex.EncodeToString(hasher.Sum(nil))

	u, host := c.objectURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), f)
	if err != nil {
		return 0, "", err
	}
	req.Host = host
	req.ContentLength = size
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	req.Header.Set("Content-Type", contentType)
	c.signRequest(req, payloadHash, c.now())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, "", errors.New(readS3ErrorMessage(resp))
	}
	return size, payloadHash, nil
}

// GetObjectToFile streams key into destPath atomically via a temporary file,
// verifying expectedSHA256 when non-empty.
func (c *S3Client) GetObjectToFile(ctx context.Context, key, destPath, expectedSHA256 string) (int64, string, error) {
	resp, err := c.do(ctx, http.MethodGet, key, nil, nil, "")
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", errors.New(readS3ErrorMessage(resp))
	}
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(dir, ".latticeve-dl-*")
	if err != nil {
		return 0, "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hasher), resp.Body)
	if err != nil {
		return 0, "", err
	}
	if err := tmp.Sync(); err != nil {
		return 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return 0, "", err
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if exp := strings.ToLower(strings.TrimSpace(expectedSHA256)); exp != "" && digest != exp {
		return 0, "", fmt.Errorf("backup SHA-256 mismatch: got %s, want %s", digest, exp)
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return 0, "", err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return 0, "", err
	}
	cleanup = false
	return size, digest, nil
}
