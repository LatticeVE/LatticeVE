package hostagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/catalog"
)

type HeartbeatClient struct {
	endpoint string
	hostID   string
	client   *http.Client
}

func NewHeartbeatClient(controllerURL string, certificate tls.Certificate, roots *x509.CertPool) (*HeartbeatClient, error) {
	base, err := url.Parse(controllerURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.Path != "" && base.Path != "/" || roots == nil || len(roots.Subjects()) == 0 || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return nil, errors.New("invalid host-agent heartbeat TLS configuration")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, errors.New("invalid host-agent client certificate")
	}
	hostID, err := HostIDFromCertificate(leaf)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, RootCAs: roots}}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &HeartbeatClient{endpoint: strings.TrimSuffix(base.String(), "/") + "/api/agent/v1/heartbeat", hostID: hostID, client: client}, nil
}

func (c *HeartbeatClient) Send(ctx context.Context, version string, capabilities Capabilities) error {
	if c == nil || c.client == nil || !validHeartbeatText(version, true) || (capabilities.Architecture != "amd64" && capabilities.Architecture != "arm64") || capabilities.CPUs < 1 || capabilities.CPUs > 65536 || capabilities.MemoryBytes < 1 || !validHeartbeatText(capabilities.LibvirtVersion, false) || capabilities.KVMAvailable && strings.TrimSpace(capabilities.LibvirtVersion) == "" {
		return errors.New("invalid host-agent heartbeat")
	}
	body, err := json.Marshal(struct {
		AgentVersion   string `json:"agent_version"`
		Architecture   string `json:"architecture"`
		CPUs           int    `json:"cpus"`
		MemoryBytes    int64  `json:"memory_bytes"`
		KVMAvailable   bool   `json:"kvm_available"`
		LibvirtVersion string `json:"libvirt_version"`
	}{version, capabilities.Architecture, capabilities.CPUs, capabilities.MemoryBytes, capabilities.KVMAvailable, capabilities.LibvirtVersion})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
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
		return fmt.Errorf("controller heartbeat returned HTTP %d", response.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil {
		return err
	}
	if len(responseBody) > 4096 {
		return errors.New("controller heartbeat response is too large")
	}
	var result struct {
		Host catalog.Host `json:"host"`
	}
	if err := json.Unmarshal(responseBody, &result); err != nil || result.Host.ID != c.hostID {
		return errors.New("controller heartbeat response has invalid host identity")
	}
	return nil
}

func validHeartbeatText(value string, required bool) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && len([]rune(value)) <= 128 && (!required || strings.TrimSpace(value) != "")
}

func (c *HeartbeatClient) CloseIdleConnections() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}
