package hostagent

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"context"

	"github.com/latticeve/latticeve/internal/catalog"
)

func (c *HeartbeatClient) FetchCABundle(ctx context.Context) (catalog.AgentCABundle, error) {
	httpClient := c.httpClient()
	if c == nil || httpClient == nil {
		return catalog.AgentCABundle{}, errors.New("heartbeat client is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL()+"/api/agent/v1/ca-bundle", nil)
	if err != nil {
		return catalog.AgentCABundle{}, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return catalog.AgentCABundle{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return catalog.AgentCABundle{}, fmt.Errorf("fetch CA bundle returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024+1))
	if err != nil {
		return catalog.AgentCABundle{}, err
	}
	if len(body) > 64*1024 {
		return catalog.AgentCABundle{}, errors.New("CA bundle response is too large")
	}
	var bundle catalog.AgentCABundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return catalog.AgentCABundle{}, err
	}
	if strings.TrimSpace(bundle.BundlePEM) == "" {
		return catalog.AgentCABundle{}, errors.New("CA bundle is empty")
	}
	return bundle, nil
}

func PersistCABundle(path string, bundlePEM []byte) (*x509.CertPool, error) {
	pool, err := ParseCABundle(bundlePEM)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err != nil {
		return nil, errors.New("agent CA path is unavailable")
	}
	tmp, err := writeTempCredential(path, bundlePEM)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, path); err != nil {
		return nil, fmt.Errorf("replace agent CA bundle: %w", err)
	}
	if err := syncParentDirectory(path); err != nil {
		return nil, fmt.Errorf("sync agent CA directory: %w", err)
	}
	return pool, nil
}

func ParseCABundle(bundlePEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := bytes.TrimSpace(bundlePEM)
	if len(rest) == 0 {
		return nil, errors.New("CA bundle is empty")
	}
	count := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("CA bundle contains invalid PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, errors.New("CA bundle contains a non-CA certificate")
		}
		pool.AddCert(cert)
		count++
		rest = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return nil, errors.New("CA bundle contains no certificates")
	}
	return pool, nil
}

// NeedsCARotationRenewal reports whether leaf was not signed by the bundle's
// active CA, indicating an in-place CA rotation occurred and the agent should
// renew its client certificate immediately.
func NeedsCARotationRenewal(leaf *x509.Certificate, bundle catalog.AgentCABundle) bool {
	if leaf == nil || strings.TrimSpace(bundle.ActiveFingerprint) == "" || strings.TrimSpace(bundle.BundlePEM) == "" {
		return false
	}
	wantFP, err := hex.DecodeString(strings.TrimSpace(bundle.ActiveFingerprint))
	if err != nil || len(wantFP) != sha256.Size {
		return false
	}
	rest := []byte(bundle.BundlePEM)
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		if bytes.Equal(sum[:], wantFP) {
			return leaf.CheckSignatureFrom(cert) != nil
		}
	}
	return false
}
