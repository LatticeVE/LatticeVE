package csi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

// ErrNotFound is returned when a controller API resource does not exist (HTTP 404).
var ErrNotFound = errors.New("resource not found")

// CreateVolumeRequest describes the payload sent to POST /volumes.
type CreateVolumeRequest struct {
	ZoneID           string `json:"zone_id,omitempty"`
	StoragePoolID    string `json:"storage_pool_id,omitempty"`
	SourceSnapshotID string `json:"source_snapshot_id,omitempty"`
	Name             string `json:"name"`
	SizeBytes        int64  `json:"size_bytes"`
	Format           string `json:"format,omitempty"`
}

// API defines the LatticeVE controller operations required by the CSI driver.
type API interface {
	ListVolumes(ctx context.Context) ([]catalog.Volume, error)
	CreateVolume(ctx context.Context, req CreateVolumeRequest) (catalog.Volume, error)
	DeleteVolume(ctx context.Context, volumeID string) error
	AttachVolume(ctx context.Context, volumeID, vmID, deviceName string) (catalog.Volume, error)
	DetachVolume(ctx context.Context, volumeID string) (catalog.Volume, error)
	ResizeVolume(ctx context.Context, volumeID string, sizeBytes int64) (catalog.Volume, error)
	ListVolumeSnapshots(ctx context.Context) ([]catalog.VolumeSnapshot, error)
	CreateVolumeSnapshot(ctx context.Context, volumeID, name string) (catalog.VolumeSnapshot, error)
	DeleteVolumeSnapshot(ctx context.Context, snapshotID string) error
	ResolveNodeVMID(ctx context.Context, nodeID string) (string, error)
}

// ClientConfig configures the HTTP API client used by the CSI controller.
type ClientConfig struct {
	Endpoint  string
	APIKey    string
	ProjectID string
	ClusterID string
	CAFile    string
	Insecure  bool
	AllowHTTP bool
}

// HTTPClient calls the LatticeVE /api/v1 REST API.
type HTTPClient struct {
	endpoint   string
	apiKey     string
	projectID  string
	clusterID  string
	httpClient *http.Client
}

// NewHTTPClient creates an authenticated HTTPClient for the CSI driver.
func NewHTTPClient(cfg ClientConfig) (*HTTPClient, error) {
	ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if ep == "" {
		return nil, errors.New("controller endpoint is required")
	}
	parsed, err := url.Parse(ep)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid controller endpoint %q", ep)
	}
	if parsed.Scheme == "http" && !cfg.AllowHTTP && !isLoopback(parsed.Hostname()) {
		return nil, fmt.Errorf("refusing plaintext HTTP to non-loopback controller %s without allowHTTP", parsed.Host)
	}
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, errors.New("controller API key is required")
	}
	projectID := strings.TrimSpace(cfg.ProjectID)
	if !catalog.ValidUUID(projectID) {
		return nil, fmt.Errorf("project_id %q must be a valid UUID", projectID)
	}
	clusterID := strings.TrimSpace(cfg.ClusterID)
	if clusterID != "" && !catalog.ValidUUID(clusterID) {
		return nil, fmt.Errorf("cluster_id %q must be a valid UUID", clusterID)
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.Insecure,
	}
	if caFile := strings.TrimSpace(cfg.CAFile); caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file %s: %w", caFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("CA file %s contains no valid PEM certificates", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg

	return &HTTPClient{
		endpoint:  ep,
		apiKey:    apiKey,
		projectID: projectID,
		clusterID: clusterID,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func isLoopback(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" || h == "localhost." {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (c *HTTPClient) do(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ErrNotFound
	}
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		var prob struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(raw, &prob) == nil && (prob.Detail != "" || prob.Title != "") {
			if prob.Detail != "" {
				return fmt.Errorf("HTTP %d: %s", resp.StatusCode, prob.Detail)
			}
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, prob.Title)
		}
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *HTTPClient) ListVolumes(ctx context.Context) ([]catalog.Volume, error) {
	var resp struct {
		Volumes []catalog.Volume `json:"volumes"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+c.projectID+"/volumes", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Volumes, nil
}

func (c *HTTPClient) CreateVolume(ctx context.Context, req CreateVolumeRequest) (catalog.Volume, error) {
	var resp struct {
		Volume catalog.Volume `json:"volume"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+c.projectID+"/volumes", req, &resp)
	return resp.Volume, err
}

func (c *HTTPClient) DeleteVolume(ctx context.Context, volumeID string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/projects/"+c.projectID+"/volumes/"+url.PathEscape(volumeID), nil, nil)
}

func (c *HTTPClient) AttachVolume(ctx context.Context, volumeID, vmID, deviceName string) (catalog.Volume, error) {
	payload := map[string]string{"vm_id": vmID}
	if strings.TrimSpace(deviceName) != "" {
		payload["device_name"] = strings.TrimSpace(deviceName)
	}
	var resp struct {
		Volume catalog.Volume `json:"volume"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+c.projectID+"/volumes/"+url.PathEscape(volumeID)+"/attach", payload, &resp)
	return resp.Volume, err
}

func (c *HTTPClient) DetachVolume(ctx context.Context, volumeID string) (catalog.Volume, error) {
	var resp struct {
		Volume catalog.Volume `json:"volume"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+c.projectID+"/volumes/"+url.PathEscape(volumeID)+"/detach", map[string]any{}, &resp)
	return resp.Volume, err
}

func (c *HTTPClient) ResizeVolume(ctx context.Context, volumeID string, sizeBytes int64) (catalog.Volume, error) {
	var resp struct {
		Volume catalog.Volume `json:"volume"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+c.projectID+"/volumes/"+url.PathEscape(volumeID)+"/resize", map[string]int64{"size_bytes": sizeBytes}, &resp)
	return resp.Volume, err
}

func (c *HTTPClient) ListVolumeSnapshots(ctx context.Context) ([]catalog.VolumeSnapshot, error) {
	var resp struct {
		Snapshots []catalog.VolumeSnapshot `json:"snapshots"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+c.projectID+"/volume-snapshots", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Snapshots, nil
}

func (c *HTTPClient) CreateVolumeSnapshot(ctx context.Context, volumeID, name string) (catalog.VolumeSnapshot, error) {
	var resp struct {
		Snapshot catalog.VolumeSnapshot `json:"snapshot"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+c.projectID+"/volume-snapshots", map[string]string{
		"volume_id": volumeID,
		"name":      name,
	}, &resp)
	return resp.Snapshot, err
}

func (c *HTTPClient) DeleteVolumeSnapshot(ctx context.Context, snapshotID string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/projects/"+c.projectID+"/volume-snapshots/"+url.PathEscape(snapshotID), nil, nil)
}

func (c *HTTPClient) ResolveNodeVMID(ctx context.Context, nodeID string) (string, error) {
	ref := strings.TrimSpace(nodeID)
	if ref == "" {
		return "", errors.New("node ID is required")
	}
	if catalog.ValidUUID(ref) {
		return ref, nil
	}
	if c.clusterID != "" {
		var resp struct {
			Nodes []catalog.K3sNode `json:"nodes"`
		}
		if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+c.projectID+"/k3s-clusters/"+c.clusterID, nil, &resp); err == nil {
			for _, n := range resp.Nodes {
				if n.VMID != "" && (strings.EqualFold(n.NodeName, ref) || strings.EqualFold(n.ID, ref) || strings.EqualFold(n.NodeIP, ref)) {
					return n.VMID, nil
				}
			}
		}
	}
	var vmResp struct {
		VMs []catalog.VM `json:"vms"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+c.projectID+"/vms", nil, &vmResp); err != nil {
		return "", err
	}
	for _, vm := range vmResp.VMs {
		if strings.EqualFold(vm.Name, ref) || strings.EqualFold(vm.ID, ref) {
			return vm.ID, nil
		}
	}
	return "", fmt.Errorf("%w: VM for node %q", ErrNotFound, ref)
}

func (c *HTTPClient) ResolveZoneID(ctx context.Context) (string, error) {
	networkID := ""
	if c.clusterID != "" {
		var resp struct {
			Cluster catalog.K3sCluster `json:"cluster"`
		}
		if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+c.projectID+"/k3s-clusters/"+c.clusterID, nil, &resp); err == nil {
			networkID = strings.TrimSpace(resp.Cluster.NetworkID)
		}
	}
	var netResp struct {
		Networks []catalog.Network `json:"networks"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+c.projectID+"/networks", nil, &netResp); err != nil {
		return "", err
	}
	if networkID != "" {
		for _, n := range netResp.Networks {
			if n.ID == networkID && strings.TrimSpace(n.ZoneID) != "" {
				return strings.TrimSpace(n.ZoneID), nil
			}
		}
	}
	unique := map[string]struct{}{}
	for _, n := range netResp.Networks {
		if n.State == "deleted" {
			continue
		}
		if z := strings.TrimSpace(n.ZoneID); z != "" {
			unique[z] = struct{}{}
		}
	}
	if len(unique) == 1 {
		for z := range unique {
			return z, nil
		}
	}
	return "", nil
}
