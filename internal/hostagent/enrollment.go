package hostagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type EnrollmentClient struct {
	base                 string
	endpoint             string
	client               *http.Client
	hasPinnedFingerprint bool
	pinnedFingerprint    [32]byte
}

// EnrollmentOptions configures controller TLS verification for enrollment and
// public CA discovery requests.
//
// When HasFingerprint is set and Roots is nil, the client authenticates the
// controller by matching a SHA-256 certificate fingerprint against the peer
// certificate chain. Pin mode intentionally replaces PKI chain and server-name
// verification; the pinned certificate fingerprint is the sole trust anchor.
// Otherwise Roots (or the system roots when nil) verify the controller using
// normal TLS PKI validation.
type EnrollmentOptions struct {
	ControllerURL  string
	Roots          *x509.CertPool
	Fingerprint    [32]byte
	HasFingerprint bool
	Timeout        time.Duration
}

// EnrollmentCA is the public certificate material served by the controller's
// unauthenticated enrollment-ca endpoint.
type EnrollmentCA struct {
	ControllerCAPEM    string `json:"controller_ca_pem"`
	ControllerCASHA256 string `json:"controller_ca_sha256"`
	AgentCAPEM         string `json:"agent_ca_pem"`
}

func (c *EnrollmentClient) CloseIdleConnections() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

func NewEnrollmentClient(controllerURL string, roots *x509.CertPool) (*EnrollmentClient, error) {
	if roots == nil || roots.Equal(x509.NewCertPool()) {
		return nil, errors.New("invalid host-agent enrollment TLS configuration")
	}
	return NewEnrollmentClientWithOptions(EnrollmentOptions{ControllerURL: controllerURL, Roots: roots})
}

func NewEnrollmentClientWithOptions(opts EnrollmentOptions) (*EnrollmentClient, error) {
	base, err := parseControllerBaseURL(opts.ControllerURL)
	if err != nil {
		return nil, errors.New("invalid host-agent enrollment TLS configuration")
	}
	if opts.Timeout < 0 {
		return nil, errors.New("invalid host-agent enrollment timeout")
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	if opts.HasFingerprint && opts.Roots == nil {
		if opts.Fingerprint == ([32]byte{}) {
			return nil, errors.New("invalid host-agent enrollment TLS fingerprint")
		}
		// Pin mode replaces PKI and server-name verification; the verifier
		// below requires a peer chain certificate matching the pinned digest.
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyPeerCertificate = verifyPinnedCertificate(opts.Fingerprint)
	} else {
		if opts.Roots != nil && opts.Roots.Equal(x509.NewCertPool()) {
			return nil, errors.New("invalid host-agent enrollment trust roots")
		}
		// A nil RootCAs pool keeps Go's default of using system trust roots.
		tlsConfig.RootCAs = opts.Roots
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &EnrollmentClient{
		base:                 base,
		endpoint:             base + "/api/agent/v1/enroll",
		client:               client,
		hasPinnedFingerprint: opts.HasFingerprint && opts.Roots == nil,
		pinnedFingerprint:    opts.Fingerprint,
	}, nil
}

func parseControllerBaseURL(controllerURL string) (string, error) {
	base, err := url.Parse(controllerURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.Path != "" && base.Path != "/" {
		return "", errors.New("invalid controller URL")
	}
	return strings.TrimSuffix(base.String(), "/"), nil
}

func verifyPinnedCertificate(fingerprint [32]byte) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("controller presented no TLS certificates")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return errors.New("controller presented an invalid leaf certificate")
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return errors.New("controller TLS certificate is expired or not yet valid")
		}
		if sha256.Sum256(rawCerts[0]) == fingerprint {
			return nil
		}
		// If pinning a CA certificate in the chain, require the leaf to cryptographically
		// verify under that pinned CA so an attacker cannot append a public cert to a rogue leaf.
		intermediates := x509.NewCertPool()
		var pinnedRoot *x509.Certificate
		for _, raw := range rawCerts[1:] {
			cert, parseErr := x509.ParseCertificate(raw)
			if parseErr != nil {
				continue
			}
			if sha256.Sum256(raw) == fingerprint {
				pinnedRoot = cert
			} else {
				intermediates.AddCert(cert)
			}
		}
		if pinnedRoot != nil {
			roots := x509.NewCertPool()
			roots.AddCert(pinnedRoot)
			if _, verifyErr := leaf.Verify(x509.VerifyOptions{
				Roots:         roots,
				Intermediates: intermediates,
				CurrentTime:   now,
			}); verifyErr == nil {
				return nil
			}
		}
		return errors.New("controller TLS certificate does not match the pinned SHA-256 fingerprint")
	}
}

func parseSHA256Fingerprint(raw string) ([32]byte, error) {
	var fingerprint [32]byte
	raw = strings.TrimSpace(raw)
	if len(raw) != sha256.Size*2 {
		return fingerprint, errors.New("SHA-256 fingerprint must be 64 hex characters")
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != sha256.Size {
		return fingerprint, errors.New("SHA-256 fingerprint must be 64 hex characters")
	}
	copy(fingerprint[:], decoded)
	return fingerprint, nil
}

// parseCertificatePEMCerts strictly parses one or more PEM certificate blocks.
func parseCertificatePEMCerts(data []byte) ([]*x509.Certificate, error) {
	rest := bytes.TrimSpace(data)
	if len(rest) == 0 {
		return nil, errors.New("certificate PEM is empty")
	}
	var certificates []*x509.Certificate
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("certificate PEM contains unexpected data")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("certificate PEM contains an invalid block")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("certificate PEM contains an invalid certificate")
		}
		certificates = append(certificates, certificate)
		rest = bytes.TrimSpace(next)
	}
	return certificates, nil
}

func certPoolFromCertificates(certificates []*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, certificate := range certificates {
		pool.AddCert(certificate)
	}
	return pool
}

func (c *EnrollmentClient) Enroll(ctx context.Context, token, certificateFile, keyFile string, agentRoots *x509.CertPool) error {
	_, err := c.EnrollWithAgentCA(ctx, token, certificateFile, keyFile, agentRoots)
	return err
}

// EnrollWithAgentCA enrolls the host and returns the controller-provided agent
// CA bundle when the enrollment response includes one. Caller-supplied
// agentRoots take precedence for verifying the issued certificate; when they
// are nil or empty, the response's agent_ca_pem is required instead.
func (c *EnrollmentClient) EnrollWithAgentCA(ctx context.Context, token, certificateFile, keyFile string, agentRoots *x509.CertPool) ([]byte, error) {
	if c == nil || c.client == nil || strings.TrimSpace(token) == "" || len(token) > 256 || certificateFile == "" || keyFile == "" || filepath.Clean(certificateFile) == filepath.Clean(keyFile) {
		return nil, errors.New("invalid host-agent enrollment request")
	}
	if err := requireAbsent(certificateFile, keyFile); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "latticeve-host-agent"}}, key)
	if err != nil {
		return nil, err
	}
	requestBody, err := json.Marshal(struct {
		Token string `json:"token"`
		CSR   string `json:"csr_pem"`
	}{token, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(requestBody))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("controller enrollment returned HTTP %d", response.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 32*1024+1))
	if err != nil {
		return nil, err
	}
	if len(responseBody) > 32*1024 {
		return nil, errors.New("controller enrollment response is too large")
	}
	var result struct {
		CertificatePEM string `json:"certificate_pem"`
		AgentCAPEM     string `json:"agent_ca_pem"`
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("controller enrollment response is invalid")
	}
	block, rest := pem.Decode([]byte(result.CertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("controller returned an invalid host certificate")
	}
	issued, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("controller returned an invalid host certificate")
	}
	publicKey, ok := issued.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.X.Cmp(key.X) != 0 || publicKey.Y.Cmp(key.Y) != 0 {
		return nil, errors.New("issued host certificate does not match generated private key")
	}
	if _, err := HostIDFromCertificate(issued); err != nil {
		return nil, errors.New("issued host certificate has invalid host identity")
	}
	var responseAgentCAPEM []byte
	var responseAgentRoots *x509.CertPool
	if raw := strings.TrimSpace(result.AgentCAPEM); raw != "" {
		pool, err := ParseCABundle([]byte(result.AgentCAPEM))
		if err != nil {
			return nil, errors.New("controller returned an invalid agent CA bundle")
		}
		responseAgentCAPEM = []byte(result.AgentCAPEM)
		responseAgentRoots = pool
	}
	if responseAgentRoots == nil && (agentRoots == nil || agentRoots.Equal(x509.NewCertPool())) {
		return nil, errors.New("controller did not return an agent CA bundle")
	}
	if responseAgentRoots != nil {
		if _, err := issued.Verify(x509.VerifyOptions{Roots: responseAgentRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return nil, errors.New("issued host certificate is not trusted by the controller-provided agent CA")
		}
	}
	if agentRoots != nil && !agentRoots.Equal(x509.NewCertPool()) {
		if _, err := issued.Verify(x509.VerifyOptions{Roots: agentRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return nil, errors.New("issued host certificate is not trusted by the configured agent CA")
		}
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeCredentialPair(certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}), keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})); err != nil {
		return nil, err
	}
	return responseAgentCAPEM, nil
}

// FetchEnrollmentCA retrieves the controller's public CA material using the
// same TLS configuration rules as enrollment.
func FetchEnrollmentCA(ctx context.Context, opts EnrollmentOptions) (EnrollmentCA, error) {
	client, err := NewEnrollmentClientWithOptions(opts)
	if err != nil {
		return EnrollmentCA{}, err
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.base+"/api/agent/v1/enrollment-ca", nil)
	if err != nil {
		return EnrollmentCA{}, err
	}
	response, err := client.client.Do(request)
	if err != nil {
		return EnrollmentCA{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return EnrollmentCA{}, fmt.Errorf("controller enrollment-ca returned HTTP %d", response.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil {
		return EnrollmentCA{}, err
	}
	if len(responseBody) > 64*1024 {
		return EnrollmentCA{}, errors.New("controller enrollment-ca response is too large")
	}
	var result struct {
		ControllerCAPEM    string `json:"controller_ca_pem"`
		ControllerCASHA256 string `json:"controller_ca_sha256"`
		AgentCAPEM         string `json:"agent_ca_pem"`
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF {
		return EnrollmentCA{}, errors.New("controller enrollment-ca response is invalid")
	}
	certificates, err := parseCertificatePEMCerts([]byte(result.ControllerCAPEM))
	if err != nil {
		return EnrollmentCA{}, errors.New("controller returned an invalid controller CA bundle")
	}
	want, err := parseSHA256Fingerprint(result.ControllerCASHA256)
	if err != nil {
		return EnrollmentCA{}, errors.New("controller returned an invalid controller CA fingerprint")
	}
	var matched [32]byte
	matchedOK := false
	for _, certificate := range certificates {
		sum := sha256.Sum256(certificate.Raw)
		if sum == want {
			matched = sum
			matchedOK = true
			break
		}
	}
	if !matchedOK {
		return EnrollmentCA{}, errors.New("controller CA fingerprint does not match the returned controller CA bundle")
	}
	if client.hasPinnedFingerprint && matched != client.pinnedFingerprint {
		return EnrollmentCA{}, errors.New("controller CA bundle fingerprint does not match the pinned TLS fingerprint")
	}
	if _, err := ParseCABundle([]byte(result.AgentCAPEM)); err != nil {
		return EnrollmentCA{}, errors.New("controller returned an invalid agent CA bundle")
	}
	return EnrollmentCA{
		ControllerCAPEM:    result.ControllerCAPEM,
		ControllerCASHA256: hex.EncodeToString(matched[:]),
		AgentCAPEM:         result.AgentCAPEM,
	}, nil
}

func requireAbsent(paths ...string) error {
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("refusing enrollment because credential path already exists: %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func writeCredentialPair(certificateFile string, certificate []byte, keyFile string, privateKey []byte) error {
	certTemp, err := writeTempCredential(certificateFile, certificate)
	if err != nil {
		return err
	}
	defer os.Remove(certTemp)
	keyTemp, err := writeTempCredential(keyFile, privateKey)
	if err != nil {
		return err
	}
	defer os.Remove(keyTemp)
	if err := os.Link(keyTemp, keyFile); err != nil {
		return fmt.Errorf("install host private key without overwriting existing files: %w", err)
	}
	if err := os.Link(certTemp, certificateFile); err != nil {
		if sameFile(keyFile, keyTemp) {
			_ = os.Remove(keyFile)
		}
		return fmt.Errorf("install host certificate without overwriting existing files: %w", err)
	}
	if err := syncParentDirectory(keyFile); err != nil {
		return fmt.Errorf("sync host private key directory: %w", err)
	}
	if filepath.Dir(filepath.Clean(certificateFile)) != filepath.Dir(filepath.Clean(keyFile)) {
		if err := syncParentDirectory(certificateFile); err != nil {
			return fmt.Errorf("sync host certificate directory: %w", err)
		}
	}
	return nil
}

func sameFile(first, second string) bool {
	a, err := os.Stat(first)
	if err != nil {
		return false
	}
	b, err := os.Stat(second)
	if err != nil {
		return false
	}
	return os.SameFile(a, b)
}

func writeTempCredential(destination string, contents []byte) (string, error) {
	dir := filepath.Dir(destination)
	file, err := os.CreateTemp(dir, ".latticeve-agent-credential-*")
	if err != nil {
		return "", err
	}
	name := file.Name()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return "", err
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}
