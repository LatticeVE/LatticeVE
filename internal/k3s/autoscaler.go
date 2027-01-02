package k3s

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/netguard"
)

const maxKubeconfigClientCache = 128

type kubeconfigCacheKey struct {
	digest        [sha256.Size]byte
	allowLoopback bool
}

type cachedKubeconfigClient struct {
	server    string
	client    *http.Client
	transport *http.Transport
	token     string
}

var (
	kubeconfigClientsMu sync.Mutex
	kubeconfigClients   = make(map[kubeconfigCacheKey]cachedKubeconfigClient)
)

// kubeconfigAllowLoopbackForTest may be enabled only by in-package unit tests
// that dial httptest.NewTLSServer on loopback. Production always leaves this false.
var kubeconfigAllowLoopbackForTest bool

type AutoscaleClusterState struct {
	ID                  string
	ProjectID           string
	Name                string
	State               string
	DesiredGeneration   int64
	ObservedGeneration  int64
	WorkerCount         int
	AutoscaleEnabled    bool
	MinWorkers          int
	MaxWorkers          int
	ScaleUpCPUPercent   int
	ScaleDownCPUPercent int
	CooldownSeconds     int
	LastScaledAt        *time.Time
	KubeconfigYAML      string
	HasWorkerMetrics    bool
	AvgWorkerCPUPercent float64
	AllNodesRunning     bool
}

type AutoscaleStore interface {
	ListK3sClustersForAutoscaling(ctx context.Context) ([]AutoscaleClusterState, error)
	ApplyK3sAutoscaleDecision(ctx context.Context, clusterID string, newWorkerCount int, reason string) error
}

type NodePoolAutoscaleState struct {
	PoolID       string
	PoolName     string
	Architecture string
	Labels       map[string]string
	Taints       []catalog.K3sNodeTaint
	Cluster      AutoscaleClusterState
}

type NodePoolAutoscaleStore interface {
	ListK3sNodePoolsForAutoscaling(ctx context.Context) ([]NodePoolAutoscaleState, error)
	ApplyK3sNodePoolAutoscaleDecision(ctx context.Context, poolID string, newDesiredCount int, reason string) error
}

// ParseKubeconfigClient extracts the server URL and TLS/token credentials from a k3s YAML kubeconfig.
// Parsed clients are cached by kubeconfig digest with keep-alive and HTTP/2 enabled so
// repeated inspection calls reuse TLS connections instead of handshaking every request.
func ParseKubeconfigClient(kubeconfigYAML string) (string, *http.Client, string, error) {
	cacheKey := kubeconfigCacheKey{
		digest:        sha256.Sum256([]byte(kubeconfigYAML)),
		allowLoopback: kubeconfigAllowLoopbackForTest,
	}
	kubeconfigClientsMu.Lock()
	if cached, ok := kubeconfigClients[cacheKey]; ok {
		kubeconfigClientsMu.Unlock()
		return cached.server, cached.client, cached.token, nil
	}
	kubeconfigClientsMu.Unlock()

	var server, caB64, certB64, keyB64, token string
	for _, rawLine := range strings.Split(kubeconfigYAML, "\n") {
		line := strings.TrimSpace(rawLine)
		line = strings.TrimPrefix(line, "- ")
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.Trim(strings.TrimSpace(v), `"'`)
		switch key {
		case "server":
			if server == "" && val != "" {
				server = strings.TrimSuffix(val, "/")
			}
		case "certificate-authority-data":
			if caB64 == "" {
				caB64 = val
			}
		case "client-certificate-data":
			if certB64 == "" {
				certB64 = val
			}
		case "client-key-data":
			if keyB64 == "" {
				keyB64 = val
			}
		case "token":
			if token == "" {
				token = val
			}
		}
	}
	if server == "" {
		return "", nil, "", fmt.Errorf("kubeconfig missing server URL")
	}
	parsedServer, err := url.Parse(server)
	if err != nil || parsedServer.Scheme != "https" || parsedServer.Host == "" || parsedServer.User != nil ||
		parsedServer.RawQuery != "" || parsedServer.Fragment != "" || (parsedServer.Path != "" && parsedServer.Path != "/") {
		return "", nil, "", fmt.Errorf("kubeconfig server must be an HTTPS URL without credentials, path, query, or fragment")
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caB64 != "" {
		caPEM, err := base64.StdEncoding.DecodeString(caB64)
		if err != nil {
			return "", nil, "", fmt.Errorf("decode kubeconfig CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return "", nil, "", fmt.Errorf("kubeconfig CA data is not valid PEM")
		}
		tlsCfg.RootCAs = pool
	}
	if certB64 != "" && keyB64 != "" {
		certPEM, err := base64.StdEncoding.DecodeString(certB64)
		if err != nil {
			return "", nil, "", fmt.Errorf("decode kubeconfig client cert: %w", err)
		}
		keyPEM, err := base64.StdEncoding.DecodeString(keyB64)
		if err != nil {
			return "", nil, "", fmt.Errorf("decode kubeconfig client key: %w", err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return "", nil, "", fmt.Errorf("load kubeconfig client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       tlsCfg,
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil || host == "" || port == "" {
				return nil, netguard.ErrUnsafeURL
			}
			var candidates []netip.Addr
			if parsed, parseErr := netip.ParseAddr(strings.TrimSuffix(strings.ToLower(host), ".")); parseErr == nil {
				candidates = []netip.Addr{parsed}
			} else {
				resolved, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if lookupErr != nil || len(resolved) == 0 {
					return nil, netguard.ErrUnsafeURL
				}
				candidates = resolved
			}
			opts := netguard.Options{AllowPrivate: true, AllowHTTP: false, AllowRedirects: false}
			for _, c := range candidates {
				if netguard.IsAllowedAddr(c, opts) || (kubeconfigAllowLoopbackForTest && c.Unmap().IsLoopback()) {
					return dialer.DialContext(ctx, network, net.JoinHostPort(c.Unmap().String(), port))
				}
			}
			return nil, netguard.ErrUnsafeURL
		},
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var evicted *http.Transport
	kubeconfigClientsMu.Lock()
	if existing, ok := kubeconfigClients[cacheKey]; ok {
		kubeconfigClientsMu.Unlock()
		transport.CloseIdleConnections()
		return existing.server, existing.client, existing.token, nil
	}
	if len(kubeconfigClients) >= maxKubeconfigClientCache {
		for k, v := range kubeconfigClients {
			evicted = v.transport
			delete(kubeconfigClients, k)
			break
		}
	}
	kubeconfigClients[cacheKey] = cachedKubeconfigClient{
		server:    server,
		client:    client,
		transport: transport,
		token:     token,
	}
	kubeconfigClientsMu.Unlock()
	if evicted != nil {
		evicted.CloseIdleConnections()
	}
	return server, client, token, nil
}

// ValidateKubeconfigForCluster requires the kubeconfig server to be an HTTPS
// k3s API endpoint on port 6443 belonging to one of the cluster's server IPs.
// A localhost server URL is rewritten to the first known server IP.
func ValidateKubeconfigForCluster(kubeconfigYAML string, serverIPs []string) (string, error) {
	server, _, _, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(server)
	if err != nil || parsed.Port() != "6443" {
		return "", fmt.Errorf("kubeconfig server must use port 6443")
	}
	host := parsed.Hostname()
	if host == "127.0.0.1" || host == "::1" {
		if len(serverIPs) == 0 {
			return "", fmt.Errorf("cluster has no server IP for localhost kubeconfig")
		}
		return "https://" + net.JoinHostPort(serverIPs[0], "6443"), nil
	}
	for _, ip := range serverIPs {
		if host == ip {
			return server, nil
		}
	}
	return "", fmt.Errorf("kubeconfig server %q does not belong to this cluster", host)
}

// CountUnschedulablePendingPods queries the Kubernetes API for Pending pods with reason=Unschedulable.
func CountUnschedulablePendingPods(ctx context.Context, kubeconfigYAML string) (int, error) {
	return countUnschedulablePendingPods(ctx, kubeconfigYAML, nil)
}

// CountUnschedulablePendingPodsForPool counts pending unschedulable pods whose
// node selector and tolerations make them compatible with the given pool.
func CountUnschedulablePendingPodsForPool(ctx context.Context, kubeconfigYAML string, labels map[string]string, taints []catalog.K3sNodeTaint, architecture string) (int, error) {
	return countUnschedulablePendingPods(ctx, kubeconfigYAML, func(selector map[string]string, tolerations []podToleration) bool {
		if architecture != "" {
			if want := selector["kubernetes.io/arch"]; want != "" && want != architecture {
				return false
			}
		}
		if want := selector["kubernetes.io/os"]; want != "" && want != "linux" {
			return false
		}
		for k, v := range selector {
			if labels[k] != v {
				return false
			}
		}
		for _, taint := range taints {
			if taint.Effect != "NoSchedule" && taint.Effect != "NoExecute" {
				continue
			}
			if !tolerationMatches(taint, tolerations) {
				return false
			}
		}
		return true
	})
}

type podToleration struct {
	Key      string `json:"key"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
	Effect   string `json:"effect"`
}

func tolerationMatches(taint catalog.K3sNodeTaint, tolerations []podToleration) bool {
	for _, tol := range tolerations {
		if tol.Effect != "" && tol.Effect != taint.Effect {
			continue
		}
		if tol.Key == "" && (tol.Operator == "Exists" || tol.Operator == "") {
			return true
		}
		if tol.Key != taint.Key {
			continue
		}
		if tol.Operator == "Exists" {
			return true
		}
		if tol.Value == taint.Value {
			return true
		}
	}
	return false
}

func countUnschedulablePendingPods(ctx context.Context, kubeconfigYAML string, match func(map[string]string, []podToleration) bool) (int, error) {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/api/v1/pods?fieldSelector=status.phase%3DPending", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("kubernetes pods API returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, err
	}
	var podList struct {
		Items []struct {
			Spec struct {
				NodeSelector map[string]string `json:"nodeSelector"`
				Tolerations  []podToleration   `json:"tolerations"`
			} `json:"spec"`
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
					Reason string `json:"reason"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &podList); err != nil {
		return 0, err
	}
	count := 0
	for _, pod := range podList.Items {
		if match != nil && !match(pod.Spec.NodeSelector, pod.Spec.Tolerations) {
			continue
		}
		for _, cond := range pod.Status.Conditions {
			if cond.Type == "PodScheduled" && cond.Status == "False" && cond.Reason == "Unschedulable" {
				count++
				break
			}
		}
	}
	return count, nil
}

// EvaluateAutoscale computes whether a ready k3s cluster should scale workers up or down.
func EvaluateAutoscale(c AutoscaleClusterState, pendingUnschedulable int, now time.Time) (int, string, bool) {
	if !c.AutoscaleEnabled || c.State != "ready" || c.ObservedGeneration < c.DesiredGeneration || !c.AllNodesRunning {
		return c.WorkerCount, "", false
	}
	if c.LastScaledAt != nil && now.Sub(*c.LastScaledAt) < time.Duration(c.CooldownSeconds)*time.Second {
		return c.WorkerCount, "", false
	}
	if pendingUnschedulable > 0 && c.WorkerCount < c.MaxWorkers {
		return c.WorkerCount + 1, fmt.Sprintf("unschedulable pending pods (%d)", pendingUnschedulable), true
	}
	if c.HasWorkerMetrics && c.AvgWorkerCPUPercent >= float64(c.ScaleUpCPUPercent) && c.WorkerCount < c.MaxWorkers {
		return c.WorkerCount + 1, fmt.Sprintf("worker CPU %.1f%% >= %d%%", c.AvgWorkerCPUPercent, c.ScaleUpCPUPercent), true
	}
	if pendingUnschedulable == 0 && c.HasWorkerMetrics && c.AvgWorkerCPUPercent <= float64(c.ScaleDownCPUPercent) && c.WorkerCount > c.MinWorkers {
		return c.WorkerCount - 1, fmt.Sprintf("worker CPU %.1f%% <= %d%%", c.AvgWorkerCPUPercent, c.ScaleDownCPUPercent), true
	}
	return c.WorkerCount, "", false
}
