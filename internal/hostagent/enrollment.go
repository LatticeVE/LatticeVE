package hostagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	endpoint string
	client   *http.Client
}

func (c *EnrollmentClient) CloseIdleConnections() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

func NewEnrollmentClient(controllerURL string, roots *x509.CertPool) (*EnrollmentClient, error) {
	base, err := url.Parse(controllerURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.Path != "" && base.Path != "/" || roots == nil || roots.Equal(x509.NewCertPool()) {
		return nil, errors.New("invalid host-agent enrollment TLS configuration")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &EnrollmentClient{endpoint: strings.TrimSuffix(base.String(), "/") + "/api/agent/v1/enroll", client: client}, nil
}

func (c *EnrollmentClient) Enroll(ctx context.Context, token, certificateFile, keyFile string, agentRoots *x509.CertPool) error {
	if c == nil || c.client == nil || strings.TrimSpace(token) == "" || len(token) > 256 || agentRoots == nil || agentRoots.Equal(x509.NewCertPool()) || certificateFile == "" || keyFile == "" || filepath.Clean(certificateFile) == filepath.Clean(keyFile) {
		return errors.New("invalid host-agent enrollment request")
	}
	if err := requireAbsent(certificateFile, keyFile); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "latticeve-host-agent"}}, key)
	if err != nil {
		return err
	}
	requestBody, err := json.Marshal(struct {
		Token string `json:"token"`
		CSR   string `json:"csr_pem"`
	}{token, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(requestBody))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return fmt.Errorf("controller enrollment returned HTTP %d", response.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 32*1024+1))
	if err != nil {
		return err
	}
	if len(responseBody) > 32*1024 {
		return errors.New("controller enrollment response is too large")
	}
	var result struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("controller enrollment response is invalid")
	}
	block, rest := pem.Decode([]byte(result.CertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("controller returned an invalid host certificate")
	}
	issued, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("controller returned an invalid host certificate")
	}
	publicKey, ok := issued.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.X.Cmp(key.X) != 0 || publicKey.Y.Cmp(key.Y) != 0 {
		return errors.New("issued host certificate does not match generated private key")
	}
	if _, err := HostIDFromCertificate(issued); err != nil {
		return errors.New("issued host certificate has invalid host identity")
	}
	if _, err := issued.Verify(x509.VerifyOptions{Roots: agentRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return errors.New("issued host certificate is not trusted by the configured agent CA")
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return writeCredentialPair(certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}), keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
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
