package k3s

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	servicesPageLimit = 500
	maxServicesPages  = 4
)

// ServicePort is an allowlisted summary of a Kubernetes Service port.
type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol"`
	Port       int32  `json:"port"`
	TargetPort string `json:"target_port,omitempty"`
	NodePort   int32  `json:"node_port,omitempty"`
}

// LiveService is an allowlisted summary of a Kubernetes Service joined with
// ready/total Endpoints counts.
type LiveService struct {
	Name           string        `json:"name"`
	Namespace      string        `json:"namespace"`
	Type           string        `json:"type"`
	ClusterIP      string        `json:"cluster_ip,omitempty"`
	ExternalIPs    []string      `json:"external_ips,omitempty"`
	Ports          []ServicePort `json:"ports"`
	ReadyEndpoints *int          `json:"ready_endpoints,omitempty"`
	TotalEndpoints *int          `json:"total_endpoints,omitempty"`
	CreatedAt      string        `json:"created_at,omitempty"`
}

// ServicesSnapshot represents a point-in-time Service & Endpoints inventory.
type ServicesSnapshot struct {
	Services           []LiveService `json:"services"`
	Namespaces         []string      `json:"namespaces"`
	EndpointsAvailable bool          `json:"endpoints_available"`
	Truncated          bool          `json:"truncated,omitempty"`
	ObservedAt         time.Time     `json:"observed_at"`
}

// ClusterLiveHealth aggregates live Kubernetes health, capacity, and pressure
// signals for a cluster, degrading cleanly when metrics or the API are absent.
type ClusterLiveHealth struct {
	APIReachable            bool      `json:"api_reachable"`
	APIError                string    `json:"api_error,omitempty"`
	NodesReady              int       `json:"nodes_ready"`
	NodesTotal              int       `json:"nodes_total"`
	NodesCordoned           int       `json:"nodes_cordoned"`
	NodesTruncated          bool      `json:"nodes_truncated,omitempty"`
	PodsTotal               int       `json:"pods_total"`
	PodsRunning             int       `json:"pods_running"`
	PodsPending             int       `json:"pods_pending"`
	PodsFailed              int       `json:"pods_failed"`
	UnschedulablePendingPods int      `json:"unschedulable_pending_pods"`
	PodsTruncated           bool      `json:"pods_truncated,omitempty"`
	WarningEvents           int       `json:"warning_events"`
	WarningEventsAvailable  bool      `json:"warning_events_available"`
	MetricsAvailable        bool      `json:"metrics_available"`
	CPUCapacityMillicores   int64     `json:"cpu_capacity_millicores,omitempty"`
	CPUUsageMillicores      *int64    `json:"cpu_usage_millicores,omitempty"`
	MemoryCapacityBytes     int64     `json:"memory_capacity_bytes,omitempty"`
	MemoryUsageBytes        *int64    `json:"memory_usage_bytes,omitempty"`
	ObservedAt              time.Time `json:"observed_at"`
}

type cachedServicesEntry struct {
	snapshot  ServicesSnapshot
	expiresAt time.Time
}

func cloneServicesSnapshot(s ServicesSnapshot) ServicesSnapshot {
	out := s
	out.Services = make([]LiveService, len(s.Services))
	for idx, svc := range s.Services {
		out.Services[idx] = svc
		out.Services[idx].ExternalIPs = append([]string(nil), svc.ExternalIPs...)
		out.Services[idx].Ports = append([]ServicePort(nil), svc.Ports...)
		if svc.ReadyEndpoints != nil {
			v := *svc.ReadyEndpoints
			out.Services[idx].ReadyEndpoints = &v
		}
		if svc.TotalEndpoints != nil {
			v := *svc.TotalEndpoints
			out.Services[idx].TotalEndpoints = &v
		}
	}
	out.Namespaces = append([]string(nil), s.Namespaces...)
	return out
}

func (i *Inspector) getCachedServices(key string) (ServicesSnapshot, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	entry, ok := i.services[key]
	if !ok {
		return ServicesSnapshot{}, false
	}
	if !i.nowFn().Before(entry.expiresAt) {
		delete(i.services, key)
		return ServicesSnapshot{}, false
	}
	return cloneServicesSnapshot(entry.snapshot), true
}

func (i *Inspector) putCachedServices(key string, snap ServicesSnapshot) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.services) >= maxInspectCacheEntries {
		now := i.nowFn()
		for k, v := range i.services {
			if !now.Before(v.expiresAt) {
				delete(i.services, k)
			}
		}
		if len(i.services) >= maxInspectCacheEntries {
			for k := range i.services {
				delete(i.services, k)
				break
			}
		}
	}
	i.services[key] = cachedServicesEntry{
		snapshot:  cloneServicesSnapshot(snap),
		expiresAt: i.nowFn().Add(i.ttl),
	}
}

func decodeTargetPort(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var num int32
	if err := json.Unmarshal(raw, &num); err == nil {
		if num > 0 {
			return strconv.FormatInt(int64(num), 10)
		}
		return ""
	}
	var name string
	if err := json.Unmarshal(raw, &name); err == nil {
		return strings.TrimSpace(name)
	}
	return ""
}

func addInt64Clamped(a, b int64) int64 {
	if sum, ok := addInt64Checked(a, b); ok {
		return sum
	}
	if b > 0 {
		return math.MaxInt64
	}
	return math.MinInt64
}

// ListServices returns allowlisted Kubernetes Services joined with Endpoints readiness counts.
func (i *Inspector) ListServices(ctx context.Context, clusterID, kubeconfigYAML, namespace string, forceRefresh bool) (ServicesSnapshot, error) {
	namespace = strings.TrimSpace(namespace)
	if !ValidNamespace(namespace) {
		return ServicesSnapshot{}, ErrInvalidNamespace
	}
	cacheKey := clusterID + "\x00" + namespace
	if !forceRefresh {
		if cached, ok := i.getCachedServices(cacheKey); ok {
			return cached, nil
		}
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return ServicesSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	svcBasePath := "/api/v1/services"
	epBasePath := "/api/v1/endpoints"
	if namespace != "" {
		esc := url.PathEscape(namespace)
		svcBasePath = "/api/v1/namespaces/" + esc + "/services"
		epBasePath = "/api/v1/namespaces/" + esc + "/endpoints"
	}

	type rawServicePort struct {
		Name       string          `json:"name"`
		Protocol   string          `json:"protocol"`
		Port       int32           `json:"port"`
		TargetPort json.RawMessage `json:"targetPort"`
		NodePort   int32           `json:"nodePort"`
	}
	type rawServiceItem struct {
		Metadata struct {
			Name              string `json:"name"`
			Namespace         string `json:"namespace"`
			CreationTimestamp string `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			Type         string           `json:"type"`
			ClusterIP    string           `json:"clusterIP"`
			ExternalIPs  []string         `json:"externalIPs"`
			ExternalName string           `json:"externalName"`
			Ports        []rawServicePort `json:"ports"`
		} `json:"spec"`
		Status struct {
			LoadBalancer struct {
				Ingress []struct {
					IP       string `json:"ip"`
					Hostname string `json:"hostname"`
				} `json:"ingress"`
			} `json:"loadBalancer"`
		} `json:"status"`
	}

	var rawServices []rawServiceItem
	continueTok := ""
	truncated := false
	for page := 0; page < maxServicesPages; page++ {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(servicesPageLimit))
		if continueTok != "" {
			q.Set("continue", continueTok)
		}
		code, data, err := k8sRequest(reqCtx, client, http.MethodGet, server+svcBasePath+"?"+q.Encode(), token, "", nil)
		if err != nil {
			return ServicesSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
		}
		if code != http.StatusOK {
			return ServicesSnapshot{}, fmt.Errorf("%w: kubernetes services API returned HTTP %d", ErrClusterAPIUnreachable, code)
		}
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []rawServiceItem `json:"items"`
		}
		if err := json.Unmarshal(data, &list); err != nil {
			return ServicesSnapshot{}, fmt.Errorf("%w: decode services response: %v", ErrClusterAPIUnreachable, err)
		}
		rawServices = append(rawServices, list.Items...)
		if list.Metadata.Continue == "" {
			truncated = false
			break
		}
		continueTok = list.Metadata.Continue
		truncated = true
	}

	type epKey struct {
		namespace string
		name      string
	}
	type epSets struct {
		ready    map[string]struct{}
		notReady map[string]struct{}
	}
	epCounts := make(map[epKey]epSets)
	endpointsAvailable := true
	epContinue := ""
	for page := 0; page < maxServicesPages; page++ {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(servicesPageLimit))
		if epContinue != "" {
			q.Set("continue", epContinue)
		}
		code, data, err := k8sRequest(reqCtx, client, http.MethodGet, server+epBasePath+"?"+q.Encode(), token, "", nil)
		if err != nil || code != http.StatusOK {
			endpointsAvailable = false
			break
		}
		var epList struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Subsets []struct {
					Addresses []struct {
						IP string `json:"ip"`
					} `json:"addresses"`
					NotReadyAddresses []struct {
						IP string `json:"ip"`
					} `json:"notReadyAddresses"`
				} `json:"subsets"`
			} `json:"items"`
		}
		if err := json.Unmarshal(data, &epList); err != nil {
			endpointsAvailable = false
			break
		}
		for _, item := range epList.Items {
			k := epKey{namespace: item.Metadata.Namespace, name: item.Metadata.Name}
			s, ok := epCounts[k]
			if !ok {
				s = epSets{ready: make(map[string]struct{}), notReady: make(map[string]struct{})}
				epCounts[k] = s
			}
			for _, sub := range item.Subsets {
				for _, a := range sub.Addresses {
					if a.IP != "" {
						s.ready[a.IP] = struct{}{}
					}
				}
				for _, a := range sub.NotReadyAddresses {
					if a.IP != "" {
						s.notReady[a.IP] = struct{}{}
					}
				}
			}
		}
		if epList.Metadata.Continue == "" {
			break
		}
		if page == maxServicesPages-1 {
			endpointsAvailable = false
			break
		}
		epContinue = epList.Metadata.Continue
	}

	nsSet := make(map[string]struct{})
	if namespace != "" {
		if unfiltered, ok := i.getCachedServices(clusterID + "\x00"); ok {
			for _, ns := range unfiltered.Namespaces {
				nsSet[ns] = struct{}{}
			}
		}
	}

	services := make([]LiveService, 0, len(rawServices))
	for _, item := range rawServices {
		if item.Metadata.Namespace != "" {
			nsSet[item.Metadata.Namespace] = struct{}{}
		}
		svcType := item.Spec.Type
		if svcType == "" {
			svcType = "ClusterIP"
		}
		var extIPs []string
		seenExt := make(map[string]struct{})
		addExt := func(v string) {
			v = strings.TrimSpace(v)
			if v == "" {
				return
			}
			if _, ok := seenExt[v]; !ok {
				seenExt[v] = struct{}{}
				extIPs = append(extIPs, v)
			}
		}
		for _, ip := range item.Spec.ExternalIPs {
			addExt(ip)
		}
		for _, ing := range item.Status.LoadBalancer.Ingress {
			addExt(ing.IP)
			addExt(ing.Hostname)
		}
		if svcType == "ExternalName" {
			addExt(item.Spec.ExternalName)
		}

		ports := make([]ServicePort, 0, len(item.Spec.Ports))
		for _, p := range item.Spec.Ports {
			proto := p.Protocol
			if proto == "" {
				proto = "TCP"
			}
			ports = append(ports, ServicePort{
				Name:       p.Name,
				Protocol:   proto,
				Port:       p.Port,
				TargetPort: decodeTargetPort(p.TargetPort),
				NodePort:   p.NodePort,
			})
		}

		svc := LiveService{
			Name:        item.Metadata.Name,
			Namespace:   item.Metadata.Namespace,
			Type:        svcType,
			ClusterIP:   item.Spec.ClusterIP,
			ExternalIPs: extIPs,
			Ports:       ports,
			CreatedAt:   item.Metadata.CreationTimestamp,
		}
		if endpointsAvailable {
			k := epKey{namespace: item.Metadata.Namespace, name: item.Metadata.Name}
			readyCount := 0
			totalCount := 0
			if sets, ok := epCounts[k]; ok {
				readyCount = len(sets.ready)
				totalCount = len(sets.ready)
				for ip := range sets.notReady {
					if _, alsoReady := sets.ready[ip]; !alsoReady {
						totalCount++
					}
				}
			}
			svc.ReadyEndpoints = &readyCount
			svc.TotalEndpoints = &totalCount
		}
		services = append(services, svc)
	}

	sort.Slice(services, func(a, b int) bool {
		if services[a].Namespace != services[b].Namespace {
			return services[a].Namespace < services[b].Namespace
		}
		return services[a].Name < services[b].Name
	})
	namespaces := make([]string, 0, len(nsSet))
	for ns := range nsSet {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)

	snap := ServicesSnapshot{
		Services:           services,
		Namespaces:         namespaces,
		EndpointsAvailable: endpointsAvailable,
		Truncated:          truncated,
		ObservedAt:         i.nowFn().UTC(),
	}
	i.putCachedServices(cacheKey, snap)
	return snap, nil
}

// GetClusterHealth aggregates live node, pod, warning event, and metrics-server
// health signals for a cluster without failing when optional APIs are down.
func (i *Inspector) GetClusterHealth(ctx context.Context, clusterID, kubeconfigYAML string, forceRefresh bool) (ClusterLiveHealth, error) {
	observed := i.nowFn().UTC()
	nodesSnap, err := i.ListLiveNodes(ctx, clusterID, kubeconfigYAML, forceRefresh)
	if err != nil {
		return ClusterLiveHealth{
			APIReachable: false,
			APIError:     "cluster kubernetes API is unreachable",
			ObservedAt:   observed,
		}, nil
	}

	health := ClusterLiveHealth{
		APIReachable:     true,
		NodesTotal:       len(nodesSnap.Nodes),
		NodesTruncated:   nodesSnap.NodesTruncated,
		MetricsAvailable: nodesSnap.MetricsAvailable,
		ObservedAt:       nodesSnap.ObservedAt,
	}

	var cpuUsedSum, memUsedSum int64
	var hasCPUUsage, hasMemUsage bool
	for _, n := range nodesSnap.Nodes {
		if n.Ready {
			health.NodesReady++
		}
		if n.Unschedulable {
			health.NodesCordoned++
		}
		if n.CPUCapacityMillicores > 0 {
			health.CPUCapacityMillicores = addInt64Clamped(health.CPUCapacityMillicores, n.CPUCapacityMillicores)
		}
		if n.MemoryCapacityBytes > 0 {
			health.MemoryCapacityBytes = addInt64Clamped(health.MemoryCapacityBytes, n.MemoryCapacityBytes)
		}
		if nodesSnap.MetricsAvailable && n.CPUUsageMillicores != nil {
			hasCPUUsage = true
			cpuUsedSum = addInt64Clamped(cpuUsedSum, *n.CPUUsageMillicores)
		}
		if nodesSnap.MetricsAvailable && n.MemoryUsageBytes != nil {
			hasMemUsage = true
			memUsedSum = addInt64Clamped(memUsedSum, *n.MemoryUsageBytes)
		}
	}
	if hasCPUUsage {
		health.CPUUsageMillicores = &cpuUsedSum
	}
	if hasMemUsage {
		health.MemoryUsageBytes = &memUsedSum
	}

	if podsSnap, podsErr := i.ListPods(ctx, clusterID, kubeconfigYAML, "", "", false); podsErr == nil {
		health.PodsTotal = len(podsSnap.Pods)
		health.PodsTruncated = podsSnap.Truncated
		for _, p := range podsSnap.Pods {
			switch p.Phase {
			case "Running":
				health.PodsRunning++
			case "Pending":
				health.PodsPending++
				if p.Unschedulable {
					health.UnschedulablePendingPods++
				}
			case "Failed":
				health.PodsFailed++
			}
		}
	}

	if evSnap, evErr := i.ListEvents(ctx, clusterID, kubeconfigYAML, "", "Warning", forceRefresh); evErr == nil {
		health.WarningEventsAvailable = true
		health.WarningEvents = len(evSnap.Events)
	}

	return health, nil
}
