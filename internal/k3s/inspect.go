package k3s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
)

const (
	defaultInspectCacheTTL = 15 * time.Second
	negativeCacheTTL       = 3 * time.Second
	maxInspectCacheEntries = 256
	podsPageLimit          = 500
	maxPodsPages           = 4
	nodesPageLimit         = 250
	maxNodesPages          = 4
)

var (
	// ErrClusterAPIUnreachable indicates the cluster's Kubernetes API server
	// could not be reached or returned an unexpected error.
	ErrClusterAPIUnreachable = errors.New("cluster kubernetes API unreachable")
	// ErrInvalidNamespace indicates a namespace query parameter failed validation.
	ErrInvalidNamespace = errors.New("invalid kubernetes namespace")
	// ErrInvalidNodeName indicates a node query parameter failed validation.
	ErrInvalidNodeName = errors.New("invalid kubernetes node name")
)

// LivePod is an allowlisted summary of a Kubernetes pod. Sensitive fields such
// as env vars, volumes, and raw annotations are intentionally omitted.
type LivePod struct {
	Name            string `json:"name"`
	Namespace       string `json:"namespace"`
	Phase           string `json:"phase"`
	Ready           string `json:"ready"`
	ReadyContainers int    `json:"ready_containers"`
	TotalContainers int    `json:"total_containers"`
	Restarts        int32  `json:"restarts"`
	NodeName        string   `json:"node_name,omitempty"`
	PodIP           string   `json:"pod_ip,omitempty"`
	Containers      []string `json:"containers,omitempty"`
	Unschedulable   bool     `json:"unschedulable,omitempty"`
	CreatedAt       string   `json:"created_at,omitempty"`
	CPUMillicores   *int64 `json:"cpu_millicores,omitempty"`
	MemoryBytes     *int64 `json:"memory_bytes,omitempty"`
}

// PodsSnapshot represents a point-in-time pod inventory for a cluster.
type PodsSnapshot struct {
	Pods             []LivePod `json:"pods"`
	Namespaces       []string  `json:"namespaces"`
	Nodes            []string  `json:"nodes"`
	MetricsAvailable bool      `json:"metrics_available"`
	Truncated        bool      `json:"truncated,omitempty"`
	ObservedAt       time.Time `json:"observed_at"`
}

// LiveNode is an allowlisted summary of a Kubernetes node joined with metrics.
type LiveNode struct {
	Name                  string   `json:"name"`
	InternalIP            string   `json:"internal_ip,omitempty"`
	Ready                 bool     `json:"ready"`
	Unschedulable         bool     `json:"unschedulable"`
	KubeletVersion        string   `json:"kubelet_version,omitempty"`
	Roles                 []string `json:"roles"`
	PodCount              *int     `json:"pod_count,omitempty"`
	CPUCapacityMillicores int64    `json:"cpu_capacity_millicores,omitempty"`
	MemoryCapacityBytes   int64    `json:"memory_capacity_bytes,omitempty"`
	CPUUsageMillicores    *int64   `json:"cpu_usage_millicores,omitempty"`
	MemoryUsageBytes      *int64   `json:"memory_usage_bytes,omitempty"`
	CreatedAt             string   `json:"created_at,omitempty"`
}

// LiveNodesSnapshot represents a point-in-time node inventory for a cluster.
type LiveNodesSnapshot struct {
	Nodes              []LiveNode `json:"nodes"`
	MetricsAvailable   bool       `json:"metrics_available"`
	PodCountsAvailable bool       `json:"pod_counts_available"`
	NodesTruncated     bool       `json:"nodes_truncated,omitempty"`
	ObservedAt         time.Time  `json:"observed_at"`
}

// ClusterInspector queries live Kubernetes pods, nodes, and metrics-server data
// via a cluster's stored kubeconfig.
type ClusterInspector interface {
	ListPods(ctx context.Context, clusterID, kubeconfigYAML, namespace, nodeName string, forceRefresh bool) (PodsSnapshot, error)
	ListLiveNodes(ctx context.Context, clusterID, kubeconfigYAML string, forceRefresh bool) (LiveNodesSnapshot, error)
	ListWorkloads(ctx context.Context, clusterID, kubeconfigYAML, namespace string, forceRefresh bool) (WorkloadsSnapshot, error)
	ListEvents(ctx context.Context, clusterID, kubeconfigYAML, namespace, eventType string, forceRefresh bool) (EventsSnapshot, error)
	ListServices(ctx context.Context, clusterID, kubeconfigYAML, namespace string, forceRefresh bool) (ServicesSnapshot, error)
	GetClusterHealth(ctx context.Context, clusterID, kubeconfigYAML string, forceRefresh bool) (ClusterLiveHealth, error)
	GetPodLogs(ctx context.Context, clusterID, kubeconfigYAML, namespace, podName string, opts PodLogsOptions) (PodLogsResponse, error)
	DeletePod(ctx context.Context, clusterID, kubeconfigYAML, namespace, podName string) error
	RestartWorkload(ctx context.Context, clusterID, kubeconfigYAML, kind, namespace, name string) (WorkloadRestartResult, error)
	ScaleWorkload(ctx context.Context, clusterID, kubeconfigYAML, kind, namespace, name string, replicas int32) (WorkloadScaleResult, error)
	NodeAction(ctx context.Context, clusterID, kubeconfigYAML, nodeName, action string) (NodeActionResult, error)
}

type cachedPodsEntry struct {
	snapshot  PodsSnapshot
	expiresAt time.Time
}

type cachedNodesEntry struct {
	snapshot  LiveNodesSnapshot
	expiresAt time.Time
}

type cachedWorkloadsEntry struct {
	snapshot  WorkloadsSnapshot
	expiresAt time.Time
}

type cachedEventsEntry struct {
	snapshot  EventsSnapshot
	expiresAt time.Time
}

type cachedErrorEntry struct {
	err       error
	expiresAt time.Time
}

type inspectFlight[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// Inspector implements ClusterInspector with a bounded in-memory TTL cache
// and optional shared cache.Store (e.g. Valkey) for multi-controller HA.
type Inspector struct {
	ttl   time.Duration
	now   func() time.Time
	cache cache.Store

	mu          sync.Mutex
	pods        map[string]cachedPodsEntry
	nodes       map[string]cachedNodesEntry
	nodeErrors  map[string]cachedErrorEntry
	nodeFlights map[string]*inspectFlight[LiveNodesSnapshot]
	podFlights  map[string]*inspectFlight[PodsSnapshot]
	workloads   map[string]cachedWorkloadsEntry
	events      map[string]cachedEventsEntry
	services    map[string]cachedServicesEntry
}

// NewInspector creates a ClusterInspector with the given cache TTL.
func NewInspector(ttl time.Duration) *Inspector {
	if ttl <= 0 {
		ttl = defaultInspectCacheTTL
	}
	return &Inspector{
		ttl:         ttl,
		now:         time.Now,
		pods:        make(map[string]cachedPodsEntry),
		nodes:       make(map[string]cachedNodesEntry),
		nodeErrors:  make(map[string]cachedErrorEntry),
		nodeFlights: make(map[string]*inspectFlight[LiveNodesSnapshot]),
		podFlights:  make(map[string]*inspectFlight[PodsSnapshot]),
		workloads:   make(map[string]cachedWorkloadsEntry),
		events:      make(map[string]cachedEventsEntry),
		services:    make(map[string]cachedServicesEntry),
	}
}

// ValidNamespace checks that ns is either empty or a valid RFC-1123 label.
func ValidNamespace(ns string) bool {
	if ns == "" {
		return true
	}
	if len(ns) > 63 {
		return false
	}
	for i := 0; i < len(ns); i++ {
		c := ns[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return false
		}
		if (i == 0 || i == len(ns)-1) && !isAlphaNum {
			return false
		}
	}
	return true
}

// ValidNodeName checks that name is either empty or a valid RFC-1123 subdomain.
func ValidNodeName(name string) bool {
	if name == "" {
		return true
	}
	if len(name) > 253 {
		return false
	}
	for _, seg := range strings.Split(name, ".") {
		if seg == "" || !ValidNamespace(seg) {
			return false
		}
	}
	return true
}

func addInt64Checked(a, b int64) (int64, bool) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, false
	}
	return a + b, true
}

func roundToInt64Checked(v float64) (int64, bool) {
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	r := math.Round(v)
	// float64(math.MaxInt64) rounds up to 2^63, so >= rejects out-of-range values.
	if r < 0 || r >= float64(math.MaxInt64) {
		return 0, false
	}
	return int64(r), true
}

// ParseK8sCPUQuantity parses a Kubernetes CPU quantity string into millicores.
func ParseK8sCPUQuantity(q string) (int64, bool) {
	q = strings.TrimSpace(q)
	if q == "" {
		return 0, false
	}
	type suffixScale struct {
		suffix string
		scale  float64
	}
	scales := []suffixScale{
		{"Ei", 1000 * 1024 * 1024 * 1024 * 1024 * 1024 * 1024},
		{"Pi", 1000 * 1024 * 1024 * 1024 * 1024 * 1024},
		{"Ti", 1000 * 1024 * 1024 * 1024 * 1024},
		{"Gi", 1000 * 1024 * 1024 * 1024},
		{"Mi", 1000 * 1024 * 1024},
		{"Ki", 1000 * 1024},
		{"n", 1e-6},
		{"u", 1e-3},
		{"m", 1},
		{"E", 1000 * 1e18},
		{"P", 1000 * 1e15},
		{"T", 1000 * 1e12},
		{"G", 1000 * 1e9},
		{"M", 1000 * 1e6},
		{"K", 1000 * 1e3},
		{"k", 1000 * 1e3},
	}
	for _, s := range scales {
		if strings.HasSuffix(q, s.suffix) {
			numStr := strings.TrimSuffix(q, s.suffix)
			v, err := strconv.ParseFloat(numStr, 64)
			if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				return 0, false
			}
			return roundToInt64Checked(v * s.scale)
		}
	}
	v, err := strconv.ParseFloat(q, 64)
	if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return roundToInt64Checked(v * 1000)
}

// ParseK8sMemoryQuantity parses a Kubernetes memory/storage quantity into bytes.
func ParseK8sMemoryQuantity(q string) (int64, bool) {
	q = strings.TrimSpace(q)
	if q == "" {
		return 0, false
	}
	type suffixScale struct {
		suffix string
		scale  float64
	}
	scales := []suffixScale{
		{"Ei", 1024 * 1024 * 1024 * 1024 * 1024 * 1024},
		{"Pi", 1024 * 1024 * 1024 * 1024 * 1024},
		{"Ti", 1024 * 1024 * 1024 * 1024},
		{"Gi", 1024 * 1024 * 1024},
		{"Mi", 1024 * 1024},
		{"Ki", 1024},
		{"E", 1e18},
		{"P", 1e15},
		{"T", 1e12},
		{"G", 1e9},
		{"M", 1e6},
		{"K", 1e3},
		{"k", 1e3},
		{"m", 1e-3},
	}
	for _, s := range scales {
		if strings.HasSuffix(q, s.suffix) {
			numStr := strings.TrimSuffix(q, s.suffix)
			v, err := strconv.ParseFloat(numStr, 64)
			if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				return 0, false
			}
			return roundToInt64Checked(v * s.scale)
		}
	}
	v, err := strconv.ParseFloat(q, 64)
	if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return roundToInt64Checked(v)
}

func (i *Inspector) nowFn() time.Time {
	if i != nil && i.now != nil {
		return i.now()
	}
	return time.Now()
}

// SetCache configures an optional shared cache.Store (e.g. Valkey).
func (i *Inspector) SetCache(store cache.Store) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.cache = store
	i.mu.Unlock()
}

func (i *Inspector) sharedCache() cache.Store {
	if i == nil {
		return nil
	}
	i.mu.Lock()
	s := i.cache
	i.mu.Unlock()
	return s
}

func (i *Inspector) getCachedPods(clusterID string) (PodsSnapshot, bool) {
	if i == nil {
		return PodsSnapshot{}, false
	}
	if s := i.sharedCache(); s != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		data, ok, err := s.Get(cCtx, "k3s:pods:"+clusterID)
		cancel()
		if err == nil && ok {
			var snap PodsSnapshot
			if json.Unmarshal(data, &snap) == nil {
				return clonePodsSnapshot(snap), true
			}
		}
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	entry, ok := i.pods[clusterID]
	if !ok || !now.Before(entry.expiresAt) {
		if ok {
			delete(i.pods, clusterID)
		}
		return PodsSnapshot{}, false
	}
	return clonePodsSnapshot(entry.snapshot), true
}

func (i *Inspector) putCachedPods(clusterID string, snap PodsSnapshot) {
	if i == nil || clusterID == "" {
		return
	}
	if s := i.sharedCache(); s != nil {
		if data, err := json.Marshal(snap); err == nil {
			cCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			_ = s.Set(cCtx, "k3s:pods:"+clusterID, data, i.ttl)
			cancel()
		}
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.pods) >= maxInspectCacheEntries {
		for k, v := range i.pods {
			if !now.Before(v.expiresAt) {
				delete(i.pods, k)
			}
		}
		if len(i.pods) >= maxInspectCacheEntries {
			for k := range i.pods {
				delete(i.pods, k)
				break
			}
		}
	}
	i.pods[clusterID] = cachedPodsEntry{snapshot: clonePodsSnapshot(snap), expiresAt: now.Add(i.ttl)}
}

func (i *Inspector) getCachedNodes(clusterID string) (LiveNodesSnapshot, bool) {
	if i == nil {
		return LiveNodesSnapshot{}, false
	}
	if s := i.sharedCache(); s != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		data, ok, err := s.Get(cCtx, "k3s:nodes:"+clusterID)
		cancel()
		if err == nil && ok {
			var snap LiveNodesSnapshot
			if json.Unmarshal(data, &snap) == nil {
				return cloneNodesSnapshot(snap), true
			}
		}
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	entry, ok := i.nodes[clusterID]
	if !ok || !now.Before(entry.expiresAt) {
		if ok {
			delete(i.nodes, clusterID)
		}
		return LiveNodesSnapshot{}, false
	}
	return cloneNodesSnapshot(entry.snapshot), true
}

func (i *Inspector) putCachedNodes(clusterID string, snap LiveNodesSnapshot) {
	if i == nil || clusterID == "" {
		return
	}
	if s := i.sharedCache(); s != nil {
		if data, err := json.Marshal(snap); err == nil {
			cCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			_ = s.Set(cCtx, "k3s:nodes:"+clusterID, data, i.ttl)
			cancel()
		}
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.nodes) >= maxInspectCacheEntries {
		for k, v := range i.nodes {
			if !now.Before(v.expiresAt) {
				delete(i.nodes, k)
			}
		}
		if len(i.nodes) >= maxInspectCacheEntries {
			for k := range i.nodes {
				delete(i.nodes, k)
				break
			}
		}
	}
	i.nodes[clusterID] = cachedNodesEntry{snapshot: cloneNodesSnapshot(snap), expiresAt: now.Add(i.ttl)}
}

func (i *Inspector) getCachedNodeError(clusterID string) (error, bool) {
	if i == nil {
		return nil, false
	}
	if s := i.sharedCache(); s != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		data, ok, err := s.Get(cCtx, "k3s:nodes:err:"+clusterID)
		cancel()
		if err == nil && ok {
			return fmt.Errorf("%w: %s", ErrClusterAPIUnreachable, string(data)), true
		}
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	entry, ok := i.nodeErrors[clusterID]
	if !ok || !now.Before(entry.expiresAt) {
		if ok {
			delete(i.nodeErrors, clusterID)
		}
		return nil, false
	}
	return entry.err, true
}

func (i *Inspector) putCachedNodeError(clusterID string, err error) {
	if i == nil || clusterID == "" || err == nil {
		return
	}
	if s := i.sharedCache(); s != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = s.Set(cCtx, "k3s:nodes:err:"+clusterID, []byte(err.Error()), negativeCacheTTL)
		cancel()
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.nodeErrors == nil {
		i.nodeErrors = make(map[string]cachedErrorEntry)
	}
	if len(i.nodeErrors) >= maxInspectCacheEntries {
		for k, v := range i.nodeErrors {
			if !now.Before(v.expiresAt) {
				delete(i.nodeErrors, k)
			}
		}
		if len(i.nodeErrors) >= maxInspectCacheEntries {
			for k := range i.nodeErrors {
				delete(i.nodeErrors, k)
				break
			}
		}
	}
	i.nodeErrors[clusterID] = cachedErrorEntry{err: err, expiresAt: now.Add(negativeCacheTTL)}
}

func (i *Inspector) clearCachedNodeError(clusterID string) {
	if i == nil || clusterID == "" {
		return
	}
	if s := i.sharedCache(); s != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = s.Delete(cCtx, "k3s:nodes:err:"+clusterID)
		cancel()
	}
	i.mu.Lock()
	delete(i.nodeErrors, clusterID)
	i.mu.Unlock()
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func clonePodsSnapshot(s PodsSnapshot) PodsSnapshot {
	out := s
	out.Pods = make([]LivePod, len(s.Pods))
	for idx, p := range s.Pods {
		out.Pods[idx] = p
		out.Pods[idx].Containers = append([]string(nil), p.Containers...)
		out.Pods[idx].CPUMillicores = cloneInt64Ptr(p.CPUMillicores)
		out.Pods[idx].MemoryBytes = cloneInt64Ptr(p.MemoryBytes)
	}
	out.Namespaces = append([]string(nil), s.Namespaces...)
	out.Nodes = append([]string(nil), s.Nodes...)
	return out
}

func cloneNodesSnapshot(s LiveNodesSnapshot) LiveNodesSnapshot {
	out := s
	out.Nodes = make([]LiveNode, len(s.Nodes))
	for idx, n := range s.Nodes {
		out.Nodes[idx] = n
		out.Nodes[idx].Roles = append([]string(nil), n.Roles...)
		out.Nodes[idx].PodCount = cloneIntPtr(n.PodCount)
		out.Nodes[idx].CPUUsageMillicores = cloneInt64Ptr(n.CPUUsageMillicores)
		out.Nodes[idx].MemoryUsageBytes = cloneInt64Ptr(n.MemoryUsageBytes)
	}
	return out
}

func podsCacheKey(clusterID, namespace, nodeName string) string {
	if namespace == "" && nodeName == "" {
		return clusterID
	}
	return clusterID + "|" + namespace + "|" + nodeName
}

func filterPods(snap PodsSnapshot, namespace, nodeName string) PodsSnapshot {
	if namespace == "" && nodeName == "" {
		return snap
	}
	filtered := make([]LivePod, 0, len(snap.Pods))
	for _, p := range snap.Pods {
		if namespace != "" && p.Namespace != namespace {
			continue
		}
		if nodeName != "" && p.NodeName != nodeName {
			continue
		}
		filtered = append(filtered, p)
	}
	snap.Pods = filtered
	return snap
}

func mergeSortedUnique(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	for _, s := range b {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ListPods returns allowlisted live pods for a cluster, optionally filtered by
// namespace and/or nodeName, with best-effort metrics-server CPU/memory usage joined in.
func (i *Inspector) ListPods(ctx context.Context, clusterID, kubeconfigYAML, namespace, nodeName string, forceRefresh bool) (PodsSnapshot, error) {
	namespace = strings.TrimSpace(namespace)
	if !ValidNamespace(namespace) {
		return PodsSnapshot{}, ErrInvalidNamespace
	}
	nodeName = strings.TrimSpace(nodeName)
	if !ValidNodeName(nodeName) {
		return PodsSnapshot{}, ErrInvalidNodeName
	}
	cacheKey := podsCacheKey(clusterID, namespace, nodeName)
	if !forceRefresh {
		if cached, ok := i.getCachedPods(clusterID); ok && !cached.Truncated {
			return filterPods(cached, namespace, nodeName), nil
		}
		if cacheKey != clusterID {
			if cached, ok := i.getCachedPods(cacheKey); ok {
				return cached, nil
			}
		}
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return PodsSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// Filtered queries need the unfiltered namespace/node inventory so the UI
	// does not lose filter options when the first request is filtered. Seed the
	// unfiltered cache once when it is missing.
	if cacheKey != clusterID {
		if _, ok := i.getCachedPods(clusterID); !ok {
			if full, fullErr := fetchPodsSnapshot(reqCtx, server, client, token, "", "", i.nowFn()); fullErr == nil {
				i.putCachedPods(clusterID, full)
				if !full.Truncated {
					return filterPods(full, namespace, nodeName), nil
				}
			}
		}
	}

	snap, err := fetchPodsSnapshot(reqCtx, server, client, token, namespace, nodeName, i.nowFn())
	if err != nil {
		return PodsSnapshot{}, err
	}
	if cacheKey != clusterID {
		if unfiltered, ok := i.getCachedPods(clusterID); ok {
			snap.Namespaces = mergeSortedUnique(unfiltered.Namespaces, snap.Namespaces)
			snap.Nodes = mergeSortedUnique(unfiltered.Nodes, snap.Nodes)
		}
	}
	i.putCachedPods(cacheKey, snap)
	return snap, nil
}

// fetchNodePodCounts paginates /api/v1/pods decoding only spec.nodeName so
// ListLiveNodes does not incur container/status parsing or an unused pod-metrics call.
func fetchNodePodCounts(ctx context.Context, server string, client *http.Client, token string) (map[string]int, bool) {
	counts := make(map[string]int)
	continueTok := ""
	for page := 0; page < maxPodsPages; page++ {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(podsPageLimit))
		if continueTok != "" {
			q.Set("continue", continueTok)
		}
		code, data, err := k8sRequest(ctx, client, http.MethodGet, server+"/api/v1/pods?"+q.Encode(), token, "", nil)
		if err != nil || code != http.StatusOK {
			return nil, false
		}
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []struct {
				Spec struct {
					NodeName string `json:"nodeName"`
				} `json:"spec"`
			} `json:"items"`
		}
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, false
		}
		for _, item := range list.Items {
			if item.Spec.NodeName != "" {
				counts[item.Spec.NodeName]++
			}
		}
		if list.Metadata.Continue == "" {
			return counts, true
		}
		continueTok = list.Metadata.Continue
	}
	// Truncated past maxPodsPages; report pod counts as unavailable.
	return nil, false
}

// ListLiveNodes returns live Kubernetes node status, pod counts, and
// best-effort metrics-server CPU/memory usage. Upstream API calls run
// concurrently and are coalesced across callers for the same cluster.
func (i *Inspector) ListLiveNodes(ctx context.Context, clusterID, kubeconfigYAML string, forceRefresh bool) (LiveNodesSnapshot, error) {
	if !forceRefresh {
		if cached, ok := i.getCachedNodes(clusterID); ok {
			return cached, nil
		}
		if cachedErr, ok := i.getCachedNodeError(clusterID); ok {
			return LiveNodesSnapshot{}, cachedErr
		}
	}

	flightKey := clusterID
	if forceRefresh {
		flightKey = clusterID + "|force"
	}
	i.mu.Lock()
	if i.nodeFlights == nil {
		i.nodeFlights = make(map[string]*inspectFlight[LiveNodesSnapshot])
	}
	if flight, ok := i.nodeFlights[flightKey]; ok {
		i.mu.Unlock()
		select {
		case <-flight.done:
			if flight.err != nil {
				return LiveNodesSnapshot{}, flight.err
			}
			return cloneNodesSnapshot(flight.val), nil
		case <-ctx.Done():
			return LiveNodesSnapshot{}, ctx.Err()
		}
	}
	flight := &inspectFlight[LiveNodesSnapshot]{done: make(chan struct{})}
	i.nodeFlights[flightKey] = flight
	i.mu.Unlock()

	snap, err := i.fetchLiveNodesSnapshot(ctx, clusterID, kubeconfigYAML, forceRefresh)
	flight.val = snap
	flight.err = err
	i.mu.Lock()
	delete(i.nodeFlights, flightKey)
	i.mu.Unlock()
	close(flight.done)

	if err != nil {
		return LiveNodesSnapshot{}, err
	}
	return cloneNodesSnapshot(snap), nil
}

func (i *Inspector) fetchLiveNodesSnapshot(ctx context.Context, clusterID, kubeconfigYAML string, forceRefresh bool) (LiveNodesSnapshot, error) {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return LiveNodesSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	type rawNodeItem struct {
		Metadata struct {
			Name              string            `json:"name"`
			CreationTimestamp string            `json:"creationTimestamp"`
			Labels            map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			Unschedulable bool `json:"unschedulable"`
		} `json:"spec"`
		Status struct {
			Addresses []struct {
				Type    string `json:"type"`
				Address string `json:"address"`
			} `json:"addresses"`
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
			Capacity struct {
				CPU    string `json:"cpu"`
				Memory string `json:"memory"`
			} `json:"capacity"`
			NodeInfo struct {
				KubeletVersion string `json:"kubeletVersion"`
			} `json:"nodeInfo"`
		} `json:"status"`
	}

	var (
		wg                 sync.WaitGroup
		nodeItems          []rawNodeItem
		nodesTruncated     bool
		nodesErr           error
		podCounts          map[string]int
		podCountsAvailable bool
		nodeMetrics        map[string]usageSample
		metricsAvailable   bool
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		continueTok := ""
		for page := 0; page < maxNodesPages; page++ {
			q := url.Values{}
			q.Set("limit", strconv.Itoa(nodesPageLimit))
			if continueTok != "" {
				q.Set("continue", continueTok)
			}
			code, data, err := k8sRequest(reqCtx, client, http.MethodGet, server+"/api/v1/nodes?"+q.Encode(), token, "", nil)
			if err != nil {
				nodesErr = fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
				return
			}
			if code != http.StatusOK {
				nodesErr = fmt.Errorf("%w: kubernetes nodes API returned HTTP %d", ErrClusterAPIUnreachable, code)
				return
			}
			var nodeList struct {
				Metadata struct {
					Continue string `json:"continue"`
				} `json:"metadata"`
				Items []rawNodeItem `json:"items"`
			}
			if err := json.Unmarshal(data, &nodeList); err != nil {
				nodesErr = fmt.Errorf("%w: decode nodes response: %v", ErrClusterAPIUnreachable, err)
				return
			}
			nodeItems = append(nodeItems, nodeList.Items...)
			if nodeList.Metadata.Continue == "" {
				nodesTruncated = false
				return
			}
			continueTok = nodeList.Metadata.Continue
			nodesTruncated = true
		}
	}()

	if cachedPods, ok := i.getCachedPods(clusterID); ok && !forceRefresh && !cachedPods.Truncated {
		podCounts = make(map[string]int)
		podCountsAvailable = true
		for _, p := range cachedPods.Pods {
			if p.NodeName != "" {
				podCounts[p.NodeName]++
			}
		}
	} else {
		wg.Add(1)
		go func() {
			defer wg.Done()
			podCounts, podCountsAvailable = fetchNodePodCounts(reqCtx, server, client, token)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		nodeMetrics, metricsAvailable = fetchNodeMetrics(reqCtx, server, client, token)
	}()

	wg.Wait()
	if nodesErr != nil {
		i.putCachedNodeError(clusterID, nodesErr)
		return LiveNodesSnapshot{}, nodesErr
	}

	nodes := make([]LiveNode, 0, len(nodeItems))
	for _, item := range nodeItems {
		var internalIP string
		for _, addr := range item.Status.Addresses {
			if addr.Type == "InternalIP" {
				internalIP = addr.Address
				break
			}
		}
		ready := false
		for _, cond := range item.Status.Conditions {
			if cond.Type == "Ready" && cond.Status == "True" {
				ready = true
				break
			}
		}
		roles := make([]string, 0)
		for k := range item.Metadata.Labels {
			if strings.HasPrefix(k, "node-role.kubernetes.io/") {
				role := strings.TrimPrefix(k, "node-role.kubernetes.io/")
				if role != "" {
					roles = append(roles, role)
				}
			}
		}
		sort.Strings(roles)

		cpuCap, _ := ParseK8sCPUQuantity(item.Status.Capacity.CPU)
		memCap, _ := ParseK8sMemoryQuantity(item.Status.Capacity.Memory)

		ln := LiveNode{
			Name:                  item.Metadata.Name,
			InternalIP:            internalIP,
			Ready:                 ready,
			Unschedulable:         item.Spec.Unschedulable,
			KubeletVersion:        item.Status.NodeInfo.KubeletVersion,
			Roles:                 roles,
			CPUCapacityMillicores: cpuCap,
			MemoryCapacityBytes:   memCap,
			CreatedAt:             item.Metadata.CreationTimestamp,
		}
		if podCountsAvailable {
			cnt := podCounts[item.Metadata.Name]
			ln.PodCount = &cnt
		}
		if m, ok := nodeMetrics[item.Metadata.Name]; ok {
			if m.hasCPU {
				cpuVal := m.cpuMillicores
				ln.CPUUsageMillicores = &cpuVal
			}
			if m.hasMem {
				memVal := m.memoryBytes
				ln.MemoryUsageBytes = &memVal
			}
		}
		nodes = append(nodes, ln)
	}
	sort.Slice(nodes, func(a, b int) bool { return nodes[a].Name < nodes[b].Name })

	snap := LiveNodesSnapshot{
		Nodes:              nodes,
		MetricsAvailable:   metricsAvailable,
		PodCountsAvailable: podCountsAvailable,
		NodesTruncated:     nodesTruncated,
		ObservedAt:         i.nowFn().UTC(),
	}
	i.clearCachedNodeError(clusterID)
	i.putCachedNodes(clusterID, snap)
	return snap, nil
}

type usageSample struct {
	cpuMillicores int64
	hasCPU        bool
	memoryBytes   int64
	hasMem        bool
}

func fetchPodsSnapshot(ctx context.Context, server string, client *http.Client, token, namespace, nodeName string, now time.Time) (PodsSnapshot, error) {
	basePath := "/api/v1/pods"
	if namespace != "" {
		basePath = "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods"
	}

	type rawPodItem struct {
		Metadata struct {
			Name              string `json:"name"`
			Namespace         string `json:"namespace"`
			CreationTimestamp string `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			NodeName   string `json:"nodeName"`
			Containers []struct {
				Name string `json:"name"`
			} `json:"containers"`
		} `json:"spec"`
		Status struct {
			Phase      string `json:"phase"`
			PodIP      string `json:"podIP"`
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
				Reason string `json:"reason"`
			} `json:"conditions"`
			InitContainerStatuses []struct {
				RestartCount int32 `json:"restartCount"`
			} `json:"initContainerStatuses"`
			ContainerStatuses []struct {
				Ready        bool  `json:"ready"`
				RestartCount int32 `json:"restartCount"`
			} `json:"containerStatuses"`
		} `json:"status"`
	}

	var allItems []rawPodItem
	continueTok := ""
	truncated := false
	for page := 0; page < maxPodsPages; page++ {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(podsPageLimit))
		if nodeName != "" {
			q.Set("fieldSelector", "spec.nodeName="+nodeName)
		}
		if continueTok != "" {
			q.Set("continue", continueTok)
		}
		code, data, err := k8sRequest(ctx, client, http.MethodGet, server+basePath+"?"+q.Encode(), token, "", nil)
		if err != nil {
			return PodsSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
		}
		if code != http.StatusOK {
			return PodsSnapshot{}, fmt.Errorf("%w: kubernetes pods API returned HTTP %d", ErrClusterAPIUnreachable, code)
		}

		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []rawPodItem `json:"items"`
		}
		if err := json.Unmarshal(data, &list); err != nil {
			return PodsSnapshot{}, fmt.Errorf("%w: decode pods response: %v", ErrClusterAPIUnreachable, err)
		}
		allItems = append(allItems, list.Items...)
		if list.Metadata.Continue == "" {
			truncated = false
			break
		}
		continueTok = list.Metadata.Continue
		truncated = true
	}

	podMetrics, metricsAvailable := fetchPodMetrics(ctx, server, client, token, namespace)

	nsSet := make(map[string]struct{})
	nodeSet := make(map[string]struct{})
	pods := make([]LivePod, 0, len(allItems))
	for _, item := range allItems {
		if item.Metadata.Namespace != "" {
			nsSet[item.Metadata.Namespace] = struct{}{}
		}
		if item.Spec.NodeName != "" {
			nodeSet[item.Spec.NodeName] = struct{}{}
		}
		total := len(item.Spec.Containers)
		if total == 0 {
			total = len(item.Status.ContainerStatuses)
		}
		ready := 0
		var restarts int64
		for _, ics := range item.Status.InitContainerStatuses {
			if ics.RestartCount > 0 {
				if sum, ok := addInt64Checked(restarts, int64(ics.RestartCount)); ok {
					restarts = sum
				} else {
					restarts = math.MaxInt32
				}
			}
		}
		for _, cs := range item.Status.ContainerStatuses {
			if cs.Ready {
				ready++
			}
			if cs.RestartCount > 0 {
				if sum, ok := addInt64Checked(restarts, int64(cs.RestartCount)); ok {
					restarts = sum
				} else {
					restarts = math.MaxInt32
				}
			}
		}
		if restarts > math.MaxInt32 {
			restarts = math.MaxInt32
		}
		containers := make([]string, 0, len(item.Spec.Containers))
		for _, c := range item.Spec.Containers {
			if c.Name != "" {
				containers = append(containers, c.Name)
			}
		}
		unschedulable := false
		if item.Status.Phase == "Pending" {
			for _, cond := range item.Status.Conditions {
				if cond.Type == "PodScheduled" && cond.Status == "False" && cond.Reason == "Unschedulable" {
					unschedulable = true
					break
				}
			}
		}
		pod := LivePod{
			Name:            item.Metadata.Name,
			Namespace:       item.Metadata.Namespace,
			Phase:           item.Status.Phase,
			Ready:           fmt.Sprintf("%d/%d", ready, total),
			ReadyContainers: ready,
			TotalContainers: total,
			Restarts:        int32(restarts),
			NodeName:        item.Spec.NodeName,
			PodIP:           item.Status.PodIP,
			Containers:      containers,
			Unschedulable:   unschedulable,
			CreatedAt:       item.Metadata.CreationTimestamp,
		}
		if m, ok := podMetrics[item.Metadata.Namespace+"/"+item.Metadata.Name]; ok {
			if m.hasCPU {
				cpuVal := m.cpuMillicores
				pod.CPUMillicores = &cpuVal
			}
			if m.hasMem {
				memVal := m.memoryBytes
				pod.MemoryBytes = &memVal
			}
		}
		pods = append(pods, pod)
	}
	sort.Slice(pods, func(a, b int) bool {
		if pods[a].Namespace != pods[b].Namespace {
			return pods[a].Namespace < pods[b].Namespace
		}
		return pods[a].Name < pods[b].Name
	})

	namespaces := make([]string, 0, len(nsSet))
	for ns := range nsSet {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)

	nodeNames := make([]string, 0, len(nodeSet))
	for n := range nodeSet {
		nodeNames = append(nodeNames, n)
	}
	sort.Strings(nodeNames)

	return PodsSnapshot{
		Pods:             pods,
		Namespaces:       namespaces,
		Nodes:            nodeNames,
		MetricsAvailable: metricsAvailable,
		Truncated:        truncated,
		ObservedAt:       now.UTC(),
	}, nil
}

func fetchPodMetrics(ctx context.Context, server string, client *http.Client, token, namespace string) (map[string]usageSample, bool) {
	target := server + "/apis/metrics.k8s.io/v1beta1/pods?limit=500"
	if namespace != "" {
		target = server + "/apis/metrics.k8s.io/v1beta1/namespaces/" + url.PathEscape(namespace) + "/pods?limit=500"
	}
	code, data, err := k8sRequest(ctx, client, http.MethodGet, target, token, "", nil)
	if err != nil || code != http.StatusOK {
		return nil, false
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Containers []struct {
				Usage struct {
					CPU    string `json:"cpu"`
					Memory string `json:"memory"`
				} `json:"usage"`
			} `json:"containers"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, false
	}
	out := make(map[string]usageSample, len(list.Items))
	for _, item := range list.Items {
		var sample usageSample
		cpuValid, memValid := true, true
		for _, c := range item.Containers {
			if cpu, ok := ParseK8sCPUQuantity(c.Usage.CPU); ok && cpuValid {
				if sum, sumOK := addInt64Checked(sample.cpuMillicores, cpu); sumOK {
					sample.cpuMillicores = sum
					sample.hasCPU = true
				} else {
					cpuValid = false
					sample.cpuMillicores = 0
					sample.hasCPU = false
				}
			}
			if mem, ok := ParseK8sMemoryQuantity(c.Usage.Memory); ok && memValid {
				if sum, sumOK := addInt64Checked(sample.memoryBytes, mem); sumOK {
					sample.memoryBytes = sum
					sample.hasMem = true
				} else {
					memValid = false
					sample.memoryBytes = 0
					sample.hasMem = false
				}
			}
		}
		if sample.hasCPU || sample.hasMem {
			out[item.Metadata.Namespace+"/"+item.Metadata.Name] = sample
		}
	}
	if len(list.Items) > 0 && len(out) == 0 {
		return nil, false
	}
	return out, true
}

func fetchNodeMetrics(ctx context.Context, server string, client *http.Client, token string) (map[string]usageSample, bool) {
	target := server + "/apis/metrics.k8s.io/v1beta1/nodes?limit=250"
	code, data, err := k8sRequest(ctx, client, http.MethodGet, target, token, "", nil)
	if err != nil || code != http.StatusOK {
		return nil, false
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Usage struct {
				CPU    string `json:"cpu"`
				Memory string `json:"memory"`
			} `json:"usage"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, false
	}
	out := make(map[string]usageSample, len(list.Items))
	for _, item := range list.Items {
		var sample usageSample
		if cpu, ok := ParseK8sCPUQuantity(item.Usage.CPU); ok {
			sample.cpuMillicores = cpu
			sample.hasCPU = true
		}
		if mem, ok := ParseK8sMemoryQuantity(item.Usage.Memory); ok {
			sample.memoryBytes = mem
			sample.hasMem = true
		}
		if sample.hasCPU || sample.hasMem {
			out[item.Metadata.Name] = sample
		}
	}
	if len(list.Items) > 0 && len(out) == 0 {
		return nil, false
	}
	return out, true
}
