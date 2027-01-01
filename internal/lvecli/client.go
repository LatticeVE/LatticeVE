package lvecli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

// APIError represents an HTTP error returned by the LatticeVE controller.
type APIError struct {
	Status int
	Title  string
	Detail string
}

func (e *APIError) Error() string {
	if e.Detail != "" && e.Title != "" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.Status, e.Title, e.Detail)
	}
	if e.Detail != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Detail)
	}
	if e.Title != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Title)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// Client calls the LatticeVE /api/v1 HTTP and WebSocket API.
type Client struct {
	Endpoint   string
	APIKey     string
	TLSConfig  *tls.Config
	HTTPClient *http.Client
}

// NewClient constructs an authenticated API client from resolved options.
func NewClient(endpoint, apiKey, caFile string, insecure, allowHTTP bool) (*Client, error) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		return nil, errors.New("controller endpoint is required (run `lve login` or pass --endpoint)")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid controller endpoint %q (must start with http:// or https://)", endpoint)
	}
	if parsed.Scheme == "http" && !allowHTTP && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("refusing to send API credentials over plaintext HTTP to %s; use https://, or pass --allow-http / set LVE_ALLOW_HTTP=true for a trusted network", parsed.Host)
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return nil, errors.New("API key is required (run `lve login` or pass --api-key)")
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}
	if caFile = strings.TrimSpace(caFile); caFile != "" {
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
	return &Client{
		Endpoint:  endpoint,
		APIKey:    apiKey,
		TLSConfig: tlsCfg,
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "localhost" || host == "localhost." {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) do(ctx context.Context, method, path string, body any, headers map[string]string, out any) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return decodeAPIError(resp)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func decodeAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var prob struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(raw, &prob) == nil && (prob.Title != "" || prob.Detail != "") {
		return &APIError{Status: resp.StatusCode, Title: prob.Title, Detail: prob.Detail}
	}
	msg := strings.TrimSpace(string(raw))
	if msg == "" {
		msg = resp.Status
	}
	return &APIError{Status: resp.StatusCode, Title: http.StatusText(resp.StatusCode), Detail: msg}
}

func newIdempotencyKey(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("lve-%s-%s", prefix, hex.EncodeToString(b[:]))
}

// AuthCapabilities holds system-wide permissions returned by GET /auth/me.
type AuthCapabilities struct {
	SystemView  bool `json:"system_view"`
	SystemAdmin bool `json:"system_admin"`
}

// AuthMeResponse holds principal details returned by GET /auth/me.
type AuthMeResponse struct {
	Issuer        string           `json:"issuer"`
	Subject       string           `json:"subject"`
	PrincipalType string           `json:"principal_type"`
	Capabilities  AuthCapabilities `json:"capabilities"`
}

func (c *Client) AuthMe(ctx context.Context) (AuthMeResponse, error) {
	var out AuthMeResponse
	if err := c.do(ctx, http.MethodGet, "/auth/me", nil, nil, &out); err != nil {
		return AuthMeResponse{}, err
	}
	return out, nil
}

func (c *Client) ListProjects(ctx context.Context) ([]catalog.Project, error) {
	var resp struct {
		Projects []catalog.Project `json:"projects"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Projects, nil
}

func (c *Client) ListVMs(ctx context.Context, projectID string) ([]catalog.VM, error) {
	var resp struct {
		VMs []catalog.VM `json:"vms"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/vms", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.VMs, nil
}

type VMCreateRequest struct {
	Name                 string   `json:"name"`
	TemplateID           string   `json:"template_id,omitempty"`
	ISOID                string   `json:"iso_id,omitempty"`
	OfferingID           string   `json:"offering_id"`
	RootDiskBytes        int64    `json:"root_disk_bytes,omitempty"`
	NetworkID            string   `json:"network_id,omitempty"`
	AdditionalNetworkIDs []string `json:"additional_network_ids,omitempty"`
	PCIDeviceIDs         []string `json:"pci_device_ids,omitempty"`
	StoragePoolID        string   `json:"storage_pool_id,omitempty"`
	Firmware             string   `json:"firmware,omitempty"`
	TPMEnabled           *bool    `json:"tpm_enabled,omitempty"`
	CloudInitUserData    string   `json:"cloud_init_user_data,omitempty"`
	SSHKeyIDs            []string `json:"ssh_key_ids,omitempty"`
}

func (c *Client) CreateVM(ctx context.Context, projectID string, req VMCreateRequest, idempotencyKey string) (catalog.VM, string, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		idempotencyKey = newIdempotencyKey("vm-create")
	}
	var resp struct {
		VM    catalog.VM `json:"vm"`
		JobID string     `json:"job_id"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/vms", req, map[string]string{
		"Idempotency-Key": idempotencyKey,
	}, &resp)
	return resp.VM, resp.JobID, err
}

func (c *Client) ActOnVM(ctx context.Context, projectID, vmID, action, idempotencyKey string) (catalog.VM, string, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		idempotencyKey = newIdempotencyKey("vm-" + action)
	}
	var resp struct {
		VM    catalog.VM `json:"vm"`
		JobID string     `json:"job_id"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/actions", map[string]string{
		"action": action,
	}, map[string]string{
		"Idempotency-Key": idempotencyKey,
	}, &resp)
	return resp.VM, resp.JobID, err
}

func (c *Client) ListVMNICs(ctx context.Context, projectID, vmID string) ([]catalog.Port, error) {
	var resp struct {
		NICs []catalog.Port `json:"nics"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/nics", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.NICs, nil
}

func (c *Client) ListVMPCIDevices(ctx context.Context, projectID, vmID string) ([]catalog.HostPCIDevice, error) {
	var resp struct {
		PCIDevices []catalog.HostPCIDevice `json:"pci_devices"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/pci-devices", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.PCIDevices, nil
}

type JobStatus struct {
	ID              string `json:"id"`
	Action          string `json:"action"`
	Status          string `json:"status"`
	FailureCategory string `json:"failure_category,omitempty"`
	FailureReason   string `json:"failure_reason,omitempty"`
}

func (c *Client) GetJob(ctx context.Context, projectID, jobID string) (JobStatus, error) {
	var resp struct {
		Job JobStatus `json:"job"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/jobs/"+jobID, nil, nil, &resp); err != nil {
		return JobStatus{}, err
	}
	return resp.Job, nil
}

func (c *Client) WaitJob(ctx context.Context, projectID, jobID string, pollInterval time.Duration) (JobStatus, error) {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	for {
		job, err := c.GetJob(ctx, projectID, jobID)
		if err != nil {
			return JobStatus{}, err
		}
		switch job.Status {
		case "succeeded":
			return job, nil
		case "failed":
			reason := job.FailureReason
			if reason == "" {
				reason = job.FailureCategory
			}
			if reason == "" {
				reason = "job failed"
			}
			return job, fmt.Errorf("job %s failed: %s", jobID, reason)
		}
		select {
		case <-ctx.Done():
			return job, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

type ConsoleTicket struct {
	WSURL     string `json:"wsUrl"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
	Protocol  string `json:"protocol"`
}

func (c *Client) IssueConsoleTicket(ctx context.Context, projectID, vmID string) (ConsoleTicket, error) {
	var ticket ConsoleTicket
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/console", nil, nil, &ticket); err != nil {
		return ConsoleTicket{}, err
	}
	return ticket, nil
}

func (c *Client) ListK3sClusters(ctx context.Context, projectID string) ([]catalog.K3sCluster, error) {
	var resp struct {
		Clusters []catalog.K3sCluster `json:"clusters"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Clusters, nil
}

func (c *Client) GetK3sCluster(ctx context.Context, projectID, clusterID string) (catalog.K3sCluster, []catalog.K3sNode, error) {
	var resp struct {
		Cluster catalog.K3sCluster `json:"cluster"`
		Nodes   []catalog.K3sNode  `json:"nodes"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID, nil, nil, &resp); err != nil {
		return catalog.K3sCluster{}, nil, err
	}
	return resp.Cluster, resp.Nodes, nil
}

func (c *Client) ReplaceK3sNode(ctx context.Context, projectID, clusterID, nodeID, reason string) (catalog.K3sNode, error) {
	var body any
	if trimmed := strings.TrimSpace(reason); trimmed != "" {
		body = map[string]string{"reason": trimmed}
	}
	var resp struct {
		Node catalog.K3sNode `json:"node"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/nodes/"+nodeID+"/replace", body, nil, &resp)
	return resp.Node, err
}

type K3sNodePoolCreateRequest struct {
	Name             string                 `json:"name"`
	OfferingID       string                 `json:"offering_id"`
	Architecture     string                 `json:"architecture,omitempty"`
	TemplateID       string                 `json:"template_id,omitempty"`
	StoragePoolID    string                 `json:"storage_pool_id,omitempty"`
	DesiredCount     int                    `json:"desired_count"`
	AutoscaleEnabled bool                   `json:"autoscale_enabled,omitempty"`
	MinNodes         *int                   `json:"min_nodes,omitempty"`
	MaxNodes         *int                   `json:"max_nodes,omitempty"`
	Labels           map[string]string      `json:"labels,omitempty"`
	Taints           []catalog.K3sNodeTaint `json:"taints,omitempty"`
}

func (c *Client) ListK3sNodePools(ctx context.Context, projectID, clusterID string) ([]catalog.K3sNodePool, error) {
	var resp struct {
		NodePools []catalog.K3sNodePool `json:"node_pools"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/node-pools", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.NodePools, nil
}

func (c *Client) CreateK3sNodePool(ctx context.Context, projectID, clusterID string, req K3sNodePoolCreateRequest) (catalog.K3sNodePool, error) {
	var resp struct {
		NodePool catalog.K3sNodePool `json:"node_pool"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/node-pools", req, nil, &resp)
	return resp.NodePool, err
}

func (c *Client) UpdateK3sNodePool(ctx context.Context, projectID, clusterID, poolID string, body map[string]any) (catalog.K3sNodePool, error) {
	var resp struct {
		NodePool catalog.K3sNodePool `json:"node_pool"`
	}
	err := c.do(ctx, http.MethodPatch, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/node-pools/"+poolID, body, nil, &resp)
	return resp.NodePool, err
}

func (c *Client) DeleteK3sNodePool(ctx context.Context, projectID, clusterID, poolID string) (catalog.K3sNodePool, error) {
	var resp struct {
		NodePool catalog.K3sNodePool `json:"node_pool"`
	}
	err := c.do(ctx, http.MethodDelete, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/node-pools/"+poolID, nil, nil, &resp)
	return resp.NodePool, err
}

func (c *Client) GetK3sCSIManifest(ctx context.Context, projectID, clusterID, image, storagePoolID string) ([]byte, error) {
	q := url.Values{}
	if strings.TrimSpace(image) != "" {
		q.Set("image", strings.TrimSpace(image))
	}
	if strings.TrimSpace(storagePoolID) != "" {
		q.Set("storage_pool_id", strings.TrimSpace(storagePoolID))
	}
	path := "/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID + "/csi-manifest"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Endpoint+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/yaml, text/plain, */*")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, decodeAPIError(resp)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func (c *Client) GetK3sKubeconfig(ctx context.Context, projectID, clusterID string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Endpoint+"/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/kubeconfig", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/yaml, text/plain, */*")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, decodeAPIError(resp)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func (c *Client) ListTemplates(ctx context.Context, projectID string) ([]catalog.Template, error) {
	var resp struct {
		Templates []catalog.Template `json:"templates"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/templates", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Templates, nil
}

type TemplateCreateRequest struct {
	Name               string `json:"name"`
	ImageRef           string `json:"image_ref"`
	OSType             string `json:"os_type"`
	Format             string `json:"format"`
	Architecture       string `json:"architecture,omitempty"`
	Firmware           string `json:"firmware,omitempty"`
	TPMEnabled         bool   `json:"tpm_enabled,omitempty"`
	MinimumCPUs        int    `json:"minimum_cpus"`
	MinimumMemoryBytes int64  `json:"minimum_memory_bytes"`
}

func (c *Client) CreateTemplate(ctx context.Context, projectID string, global bool, req TemplateCreateRequest) (catalog.Template, error) {
	path := "/api/v1/projects/" + projectID + "/templates"
	if global {
		path = "/api/v1/templates"
	}
	var resp struct {
		Template catalog.Template `json:"template"`
	}
	err := c.do(ctx, http.MethodPost, path, req, nil, &resp)
	return resp.Template, err
}

type TemplateUploadResult struct {
	TemplateID   string `json:"template_id"`
	RawSizeBytes int64  `json:"raw_size_bytes"`
	RawSHA256    string `json:"raw_sha256"`
	State        string `json:"state"`
}

func (c *Client) UploadTemplate(ctx context.Context, projectID, templateID string, global bool, body io.Reader, sizeBytes int64) (TemplateUploadResult, error) {
	path := "/api/v1/projects/" + projectID + "/templates/" + templateID + "/import"
	if global {
		path = "/api/v1/templates/" + templateID + "/import"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+path, body)
	if err != nil {
		return TemplateUploadResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Content-Type", "application/octet-stream")
	if sizeBytes > 0 {
		req.ContentLength = sizeBytes
	}
	uploadClient := *c.HTTPClient
	uploadClient.Timeout = 30 * time.Minute
	resp, err := uploadClient.Do(req)
	if err != nil {
		return TemplateUploadResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return TemplateUploadResult{}, decodeAPIError(resp)
	}
	var result TemplateUploadResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return TemplateUploadResult{}, err
	}
	return result, nil
}

func (c *Client) ListOfferings(ctx context.Context, projectID string) ([]catalog.VMOffering, error) {
	var resp struct {
		InstanceTypes []catalog.VMOffering `json:"instance_types"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/instance-types", nil, nil, &resp); err == nil {
		return resp.InstanceTypes, nil
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/instance-types", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.InstanceTypes, nil
}

func (c *Client) ListNetworks(ctx context.Context, projectID string) ([]catalog.Network, error) {
	var resp struct {
		Networks []catalog.Network `json:"networks"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/networks", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Networks, nil
}

func (c *Client) ListSSHKeys(ctx context.Context, projectID string) ([]catalog.SSHKey, error) {
	var resp struct {
		SSHKeys []catalog.SSHKey `json:"ssh_keys"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/ssh-keys", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.SSHKeys, nil
}

func (c *Client) ListVPCs(ctx context.Context, projectID string) ([]catalog.VPC, error) {
	var resp struct {
		VPCs []catalog.VPC `json:"vpcs"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/vpcs", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.VPCs, nil
}

func (c *Client) ListVPCDNS(ctx context.Context, projectID, vpcID string) ([]catalog.VPCDNSRecord, []catalog.AutoDNSRecord, error) {
	var resp struct {
		Records     []catalog.VPCDNSRecord  `json:"records"`
		AutoRecords []catalog.AutoDNSRecord `json:"auto_records"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/vpcs/"+vpcID+"/dns-records", nil, nil, &resp); err != nil {
		return nil, nil, err
	}
	return resp.Records, resp.AutoRecords, nil
}

func (c *Client) CreateVPCDNS(ctx context.Context, projectID, vpcID, hostname string, ips []string) (catalog.VPCDNSRecord, error) {
	var resp struct {
		Record catalog.VPCDNSRecord `json:"record"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/vpcs/"+vpcID+"/dns-records", map[string]any{
		"hostname":     hostname,
		"ip_addresses": ips,
	}, nil, &resp)
	return resp.Record, err
}

func (c *Client) DeleteVPCDNS(ctx context.Context, projectID, vpcID, recordID string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/projects/"+projectID+"/vpcs/"+vpcID+"/dns-records/"+recordID, nil, nil, nil)
}

func (c *Client) ListProjectPCIDevices(ctx context.Context, projectID, hostID, deviceType string, availableOnly bool) ([]catalog.HostPCIDevice, error) {
	q := url.Values{}
	if hostID != "" {
		q.Set("host_id", hostID)
	}
	if deviceType != "" {
		q.Set("device_type", deviceType)
	}
	if availableOnly {
		q.Set("available_only", "true")
	}
	path := "/api/v1/projects/" + projectID + "/pci-devices"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var resp struct {
		PCIDevices []catalog.HostPCIDevice `json:"pci_devices"`
	}
	if err := c.do(ctx, http.MethodGet, path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.PCIDevices, nil
}

// Name-or-UUID resolvers.

func resolveByIDOrName[T any](kind, ref string, items []T, getID func(T) string, getName func(T) string) (T, error) {
	var zero T
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return zero, fmt.Errorf("%s identifier is required", kind)
	}
	if catalog.ValidUUID(ref) {
		for _, item := range items {
			if strings.EqualFold(getID(item), ref) {
				return item, nil
			}
		}
		return zero, fmt.Errorf("%s %q not found", kind, ref)
	}
	var matches []T
	for _, item := range items {
		if strings.EqualFold(getName(item), ref) {
			matches = append(matches, item)
		}
	}
	switch len(matches) {
	case 0:
		return zero, fmt.Errorf("%s %q not found", kind, ref)
	case 1:
		return matches[0], nil
	default:
		return zero, fmt.Errorf("multiple %ss match name %q; specify a UUID instead", kind, ref)
	}
}

func (c *Client) ResolveProjectID(ctx context.Context, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if catalog.ValidUUID(ref) {
		return ref, nil
	}
	projects, err := c.ListProjects(ctx)
	if err != nil {
		return "", err
	}
	if ref == "" {
		if len(projects) == 1 {
			return projects[0].ID, nil
		}
		return "", errors.New("project is required (pass --project or run `lve context set-project <project>`)")
	}
	p, err := resolveByIDOrName("project", ref, projects, func(p catalog.Project) string { return p.ID }, func(p catalog.Project) string { return p.Name })
	if err != nil {
		return "", err
	}
	return p.ID, nil
}

func (c *Client) ResolveVM(ctx context.Context, projectID, ref string) (catalog.VM, error) {
	items, err := c.ListVMs(ctx, projectID)
	if err != nil {
		return catalog.VM{}, err
	}
	return resolveByIDOrName("VM", ref, items, func(v catalog.VM) string { return v.ID }, func(v catalog.VM) string { return v.Name })
}

func (c *Client) ResolveCluster(ctx context.Context, projectID, ref string) (catalog.K3sCluster, error) {
	items, err := c.ListK3sClusters(ctx, projectID)
	if err != nil {
		return catalog.K3sCluster{}, err
	}
	return resolveByIDOrName("k3s cluster", ref, items, func(k catalog.K3sCluster) string { return k.ID }, func(k catalog.K3sCluster) string { return k.Name })
}

func (c *Client) ResolveVPC(ctx context.Context, projectID, ref string) (catalog.VPC, error) {
	items, err := c.ListVPCs(ctx, projectID)
	if err != nil {
		return catalog.VPC{}, err
	}
	return resolveByIDOrName("VPC", ref, items, func(v catalog.VPC) string { return v.ID }, func(v catalog.VPC) string { return v.Name })
}

func (c *Client) ResolveTemplate(ctx context.Context, projectID, ref string) (catalog.Template, error) {
	items, err := c.ListTemplates(ctx, projectID)
	if err != nil {
		return catalog.Template{}, err
	}
	return resolveByIDOrName("template", ref, items, func(t catalog.Template) string { return t.ID }, func(t catalog.Template) string { return t.Name })
}

func (c *Client) ResolveOffering(ctx context.Context, projectID, ref string) (catalog.VMOffering, error) {
	items, err := c.ListOfferings(ctx, projectID)
	if err != nil {
		return catalog.VMOffering{}, err
	}
	return resolveByIDOrName("instance type", ref, items, func(o catalog.VMOffering) string { return o.ID }, func(o catalog.VMOffering) string { return o.Name })
}

func (c *Client) ResolveNetwork(ctx context.Context, projectID, ref string) (catalog.Network, error) {
	items, err := c.ListNetworks(ctx, projectID)
	if err != nil {
		return catalog.Network{}, err
	}
	return resolveByIDOrName("network", ref, items, func(n catalog.Network) string { return n.ID }, func(n catalog.Network) string { return n.Name })
}

func (c *Client) ResolveSSHKey(ctx context.Context, projectID, ref string) (catalog.SSHKey, error) {
	items, err := c.ListSSHKeys(ctx, projectID)
	if err != nil {
		return catalog.SSHKey{}, err
	}
	return resolveByIDOrName("SSH key", ref, items, func(k catalog.SSHKey) string { return k.ID }, func(k catalog.SSHKey) string { return k.Name })
}

type BackupTargetCreateRequest struct {
	Name                 string `json:"name"`
	Description          string `json:"description,omitempty"`
	Kind                 string `json:"kind"`
	Enabled              *bool  `json:"enabled,omitempty"`
	IsDefault            bool   `json:"is_default,omitempty"`
	S3Endpoint           string `json:"s3_endpoint,omitempty"`
	S3Region             string `json:"s3_region,omitempty"`
	S3Bucket             string `json:"s3_bucket,omitempty"`
	S3Prefix             string `json:"s3_prefix,omitempty"`
	S3AccessKeyID        string `json:"s3_access_key_id,omitempty"`
	S3SecretAccessKey    string `json:"s3_secret_access_key,omitempty"`
	S3ForcePathStyle     *bool  `json:"s3_force_path_style,omitempty"`
	S3InsecureSkipVerify bool   `json:"s3_insecure_skip_verify,omitempty"`
	S3CACertPEM          string `json:"s3_ca_cert_pem,omitempty"`
	NFSServer            string `json:"nfs_server,omitempty"`
	NFSExportPath        string `json:"nfs_export_path,omitempty"`
	NFSMountOptions      string `json:"nfs_mount_options,omitempty"`
	NFSLocalPath         string `json:"nfs_local_path,omitempty"`
}

type BackupTargetTestResult struct {
	OK           bool                 `json:"ok"`
	Message      string               `json:"message"`
	LatencyMs    int64                `json:"latency_ms"`
	BackupTarget catalog.BackupTarget `json:"backup_target"`
}

func (c *Client) ListBackupTargets(ctx context.Context) ([]catalog.BackupTarget, error) {
	var resp struct {
		BackupTargets []catalog.BackupTarget `json:"backup_targets"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/backup-targets", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.BackupTargets, nil
}

func (c *Client) GetBackupTarget(ctx context.Context, targetID string) (catalog.BackupTarget, error) {
	var resp struct {
		BackupTarget catalog.BackupTarget `json:"backup_target"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/backup-targets/"+url.PathEscape(targetID), nil, nil, &resp); err != nil {
		return catalog.BackupTarget{}, err
	}
	return resp.BackupTarget, nil
}

func (c *Client) CreateBackupTarget(ctx context.Context, req BackupTargetCreateRequest) (catalog.BackupTarget, error) {
	var resp struct {
		BackupTarget catalog.BackupTarget `json:"backup_target"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/backup-targets", req, nil, &resp); err != nil {
		return catalog.BackupTarget{}, err
	}
	return resp.BackupTarget, nil
}

func (c *Client) DeleteBackupTarget(ctx context.Context, targetID string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/backup-targets/"+url.PathEscape(targetID), nil, nil, nil)
}

func (c *Client) TestBackupTarget(ctx context.Context, targetID string) (BackupTargetTestResult, error) {
	var resp BackupTargetTestResult
	if err := c.do(ctx, http.MethodPost, "/api/v1/backup-targets/"+url.PathEscape(targetID)+"/test", nil, nil, &resp); err != nil {
		return BackupTargetTestResult{}, err
	}
	return resp, nil
}

func (c *Client) ListBackupPolicies(ctx context.Context, projectID string) ([]catalog.BackupPolicy, error) {
	var resp struct {
		BackupPolicies []catalog.BackupPolicy `json:"backup_policies"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+url.PathEscape(projectID)+"/backup-policies", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.BackupPolicies, nil
}

func (c *Client) CreateBackupPolicy(ctx context.Context, projectID string, req map[string]any) (catalog.BackupPolicy, error) {
	var resp struct {
		BackupPolicy catalog.BackupPolicy `json:"backup_policy"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/backup-policies", req, nil, &resp); err != nil {
		return catalog.BackupPolicy{}, err
	}
	return resp.BackupPolicy, nil
}

func (c *Client) RunBackupPolicyNow(ctx context.Context, projectID, policyID string) (catalog.Backup, error) {
	var resp struct {
		Backup catalog.Backup `json:"backup"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/backup-policies/"+url.PathEscape(policyID)+"/run", nil, nil, &resp); err != nil {
		return catalog.Backup{}, err
	}
	return resp.Backup, nil
}

func (c *Client) DeleteBackupPolicy(ctx context.Context, projectID, policyID string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/projects/"+url.PathEscape(projectID)+"/backup-policies/"+url.PathEscape(policyID), nil, nil, nil)
}

func (c *Client) ListBackups(ctx context.Context, projectID string) ([]catalog.Backup, error) {
	var resp struct {
		Backups []catalog.Backup `json:"backups"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+url.PathEscape(projectID)+"/backups", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Backups, nil
}

func (c *Client) CreateBackup(ctx context.Context, projectID string, req map[string]any) (catalog.Backup, error) {
	var resp struct {
		Backup catalog.Backup `json:"backup"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/backups", req, nil, &resp); err != nil {
		return catalog.Backup{}, err
	}
	return resp.Backup, nil
}

func (c *Client) RestoreBackup(ctx context.Context, projectID, backupID string, req map[string]any) (catalog.BackupRestoreResult, error) {
	var resp catalog.BackupRestoreResult
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/backups/"+url.PathEscape(backupID)+"/restore", req, nil, &resp); err != nil {
		return catalog.BackupRestoreResult{}, err
	}
	return resp, nil
}

func (c *Client) DeleteBackup(ctx context.Context, projectID, backupID string) (catalog.Backup, error) {
	var resp struct {
		Backup catalog.Backup `json:"backup"`
	}
	if err := c.do(ctx, http.MethodDelete, "/api/v1/projects/"+url.PathEscape(projectID)+"/backups/"+url.PathEscape(backupID), nil, nil, &resp); err != nil {
		return catalog.Backup{}, err
	}
	return resp.Backup, nil
}

func (c *Client) CloneVM(ctx context.Context, projectID, vmID string, req map[string]any) (catalog.VM, error) {
	var resp struct {
		VM catalog.VM `json:"vm"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/vms/"+url.PathEscape(vmID)+"/clone", req, nil, &resp); err != nil {
		return catalog.VM{}, err
	}
	return resp.VM, nil
}

func (c *Client) CreateTemplateFromVM(ctx context.Context, projectID, vmID string, req map[string]any) (catalog.Template, error) {
	var resp struct {
		Template catalog.Template `json:"template"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/vms/"+url.PathEscape(vmID)+"/create-template", req, nil, &resp); err != nil {
		return catalog.Template{}, err
	}
	return resp.Template, nil
}

func (c *Client) ListVMSnapshots(ctx context.Context, projectID string) ([]catalog.VMSnapshot, error) {
	var resp struct {
		Snapshots []catalog.VMSnapshot `json:"snapshots"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+url.PathEscape(projectID)+"/vm-snapshots", nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Snapshots, nil
}

func (c *Client) CloneVMFromSnapshot(ctx context.Context, projectID, snapshotID string, req map[string]any) (catalog.VM, error) {
	var resp struct {
		VM catalog.VM `json:"vm"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/vm-snapshots/"+url.PathEscape(snapshotID)+"/clone", req, nil, &resp); err != nil {
		return catalog.VM{}, err
	}
	return resp.VM, nil
}

func (c *Client) CreateTemplateFromSnapshot(ctx context.Context, projectID, snapshotID string, req map[string]any) (catalog.Template, error) {
	var resp struct {
		Template catalog.Template `json:"template"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectID)+"/vm-snapshots/"+url.PathEscape(snapshotID)+"/create-template", req, nil, &resp); err != nil {
		return catalog.Template{}, err
	}
	return resp.Template, nil
}
