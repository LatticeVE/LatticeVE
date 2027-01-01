package hostagent

import (
	"bytes"
	"context"
	"crypto"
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
	"sync"
	"time"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/telemetry"
)

type HeartbeatClient struct {
	endpoint string
	base     string
	hostID   string
	mu       sync.RWMutex
	client   *http.Client
}

func NewHeartbeatClient(controllerURL string, certificate tls.Certificate, roots *x509.CertPool) (*HeartbeatClient, error) {
	base, err := url.Parse(controllerURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.Path != "" && base.Path != "/" || roots == nil || roots.Equal(x509.NewCertPool()) || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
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
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, RootCAs: roots}
	client := &http.Client{Transport: telemetry.WrapTransport(transport), Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	baseURL := strings.TrimSuffix(base.String(), "/")
	return &HeartbeatClient{endpoint: baseURL + "/api/agent/v1/heartbeat", base: baseURL, hostID: hostID, client: client}, nil
}

func (c *HeartbeatClient) HostID() string {
	if c == nil {
		return ""
	}
	return c.hostID
}

func (c *HeartbeatClient) baseURL() string {
	if c == nil {
		return ""
	}
	return c.base
}

func (c *HeartbeatClient) httpClient() *http.Client {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.client
}

type HeartbeatResponse struct {
	Host                 catalog.Host `json:"host"`
	AssignedVMIDs        []string     `json:"assigned_vm_ids,omitempty"`
	FencibleVMIDs        *[]string    `json:"fencible_vm_ids,omitempty"`
	FailoverDelaySeconds int          `json:"failover_delay_seconds,omitempty"`
}

func (c *HeartbeatClient) Send(ctx context.Context, version string, capabilities Capabilities) error {
	_, err := c.SendWithResponse(ctx, version, capabilities)
	return err
}

func (c *HeartbeatClient) SendWithResponse(ctx context.Context, version string, capabilities Capabilities) (HeartbeatResponse, error) {
	httpClient := c.httpClient()
	if c == nil || httpClient == nil || !validHeartbeatText(version, true) || (capabilities.Architecture != "amd64" && capabilities.Architecture != "arm64") || capabilities.CPUs < 1 || capabilities.CPUs > 65536 || capabilities.MemoryBytes < 1 || !validHeartbeatText(capabilities.LibvirtVersion, false) {
		return HeartbeatResponse{}, errors.New("invalid host-agent heartbeat")
	}
	body, err := json.Marshal(struct {
		AgentVersion    string                          `json:"agent_version"`
		Architecture    string                          `json:"architecture"`
		CPUs            int                             `json:"cpus"`
		MemoryBytes     int64                           `json:"memory_bytes"`
		CPUPercent      float64                         `json:"cpu_percent,omitempty"`
		MemoryUsedBytes int64                           `json:"memory_used_bytes,omitempty"`
		Load1m          float64                         `json:"load_1m,omitempty"`
		KVMAvailable    bool                            `json:"kvm_available"`
		IOMMUEnabled    bool                            `json:"iommu_enabled,omitempty"`
		LibvirtVersion  string                          `json:"libvirt_version"`
		StoragePools    []catalog.HostStoragePoolReport `json:"storage_pools,omitempty"`
		VMMetrics       []catalog.HostVMMetricReport    `json:"vm_metrics,omitempty"`
		RunningVMIDs    *[]string                       `json:"running_vm_ids,omitempty"`
		PCIDevices      *[]catalog.HostPCIDeviceReport  `json:"pci_devices,omitempty"`
	}{version, capabilities.Architecture, capabilities.CPUs, capabilities.MemoryBytes, capabilities.CPUPercent, capabilities.MemoryUsedBytes, capabilities.Load1m, capabilities.KVMAvailable, capabilities.IOMMUEnabled, capabilities.LibvirtVersion, capabilities.StoragePools, capabilities.VMMetrics, capabilities.RunningVMIDs, capabilities.PCIDevices})
	if err != nil {
		return HeartbeatResponse{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return HeartbeatResponse{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := httpClient.Do(request)
	if err != nil {
		return HeartbeatResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return HeartbeatResponse{}, fmt.Errorf("controller heartbeat returned HTTP %d", response.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil {
		return HeartbeatResponse{}, err
	}
	if len(responseBody) > 64*1024 {
		return HeartbeatResponse{}, errors.New("controller heartbeat response is too large")
	}
	var result HeartbeatResponse
	if err := json.Unmarshal(responseBody, &result); err != nil || result.Host.ID != c.hostID {
		return HeartbeatResponse{}, errors.New("controller heartbeat response has invalid host identity")
	}
	return result, nil
}

func (c *HeartbeatClient) Renew(ctx context.Context, certificateFile string, privateKey crypto.Signer, agentRoots *x509.CertPool) error {
	httpClient := c.httpClient()
	if c == nil || httpClient == nil || certificateFile == "" || privateKey == nil || agentRoots == nil || agentRoots.Equal(x509.NewCertPool()) {
		return errors.New("invalid host-agent renewal configuration")
	}
	rawTransport := httpClient.Transport
	if tt, ok := rawTransport.(*telemetry.TracingTransport); ok {
		rawTransport = tt.Base
	}
	transport, ok := rawTransport.(*http.Transport)
	if !ok {
		return errors.New("host-agent renewal requires the configured TLS transport")
	}
	if info, err := os.Lstat(certificateFile); err != nil || !info.Mode().IsRegular() {
		return errors.New("host-agent certificate path must be an existing regular file")
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "latticeve-host-agent"}}, privateKey)
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		CSR string `json:"csr_pem"`
	}{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.endpoint, "/heartbeat")+"/renew", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return fmt.Errorf("controller certificate renewal returned HTTP %d", response.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 16*1024+1))
	if err != nil {
		return err
	}
	if len(responseBody) > 16*1024 {
		return errors.New("controller certificate renewal response is too large")
	}
	var result struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("controller certificate renewal response is invalid")
	}
	issued, err := persistRenewedCertificate(certificateFile, []byte(result.CertificatePEM), c.hostID, privateKey, agentRoots)
	if err != nil {
		return err
	}
	updated := transport.Clone()
	tlsConfig := transport.TLSClientConfig.Clone()
	tlsConfig.Certificates = []tls.Certificate{issued}
	updated.TLSClientConfig = tlsConfig
	c.mu.Lock()
	previousClient := c.client
	c.client = &http.Client{Transport: telemetry.WrapTransport(updated), Timeout: previousClient.Timeout, CheckRedirect: previousClient.CheckRedirect}
	c.mu.Unlock()
	previousClient.CloseIdleConnections()
	return nil
}

func persistRenewedCertificate(path string, certificatePEM []byte, hostID string, privateKey crypto.Signer, roots *x509.CertPool) (tls.Certificate, error) {
	block, rest := pem.Decode(certificatePEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return tls.Certificate{}, errors.New("controller returned an invalid host certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return tls.Certificate{}, errors.New("controller returned an invalid host certificate")
	}
	identity, err := HostIDFromCertificate(leaf)
	if err != nil || identity != hostID {
		return tls.Certificate{}, errors.New("renewed certificate host identity does not match this host")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return tls.Certificate{}, errors.New("renewed certificate is not trusted by the configured agent CA")
	}
	issuedPublic, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	requestPublic, err := x509.MarshalPKIXPublicKey(privateKey.Public())
	if err != nil || !bytes.Equal(issuedPublic, requestPublic) {
		return tls.Certificate{}, errors.New("renewed certificate does not match the host private key")
	}
	if _, err := os.Lstat(path); err != nil {
		return tls.Certificate{}, errors.New("host certificate path is unavailable")
	}
	temporary, err := writeTempCredential(path, certificatePEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer os.Remove(temporary)
	if err := os.Rename(temporary, path); err != nil {
		return tls.Certificate{}, fmt.Errorf("replace host certificate: %w", err)
	}
	if err := syncParentDirectory(path); err != nil {
		return tls.Certificate{}, fmt.Errorf("sync host certificate directory: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: privateKey, Leaf: leaf}, nil
}

func syncParentDirectory(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func validHeartbeatText(value string, required bool) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && len([]rune(value)) <= 128 && (!required || strings.TrimSpace(value) != "")
}

func (c *HeartbeatClient) CloseIdleConnections() {
	if httpClient := c.httpClient(); httpClient != nil {
		httpClient.CloseIdleConnections()
	}
}
