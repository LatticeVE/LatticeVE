package k3s

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

// LoadBalancerCluster carries the minimal cluster and node info needed to
// sync Kubernetes type=LoadBalancer services to OVN L4 load balancers.
type LoadBalancerCluster struct {
	ID             string
	ProjectID      string
	NetworkID      string
	Name           string
	KubeconfigYAML string
	Nodes          []NodeState
}

// LoadBalancerServicePort describes a single port on a Kubernetes LoadBalancer service.
type LoadBalancerServicePort struct {
	Name     string
	Protocol string
	Port     int32
	NodePort int32
}

// LoadBalancerService describes a Kubernetes Service of type LoadBalancer.
type LoadBalancerService struct {
	Namespace  string
	Name       string
	Ports      []LoadBalancerServicePort
	IngressIPs []string
}

// LoadBalancerStore persists K3s-backed OVN load balancers.
type LoadBalancerStore interface {
	ListK3sClustersForLoadBalancerSync(ctx context.Context) ([]LoadBalancerCluster, error)
	SyncK3sClusterLoadBalancerPort(ctx context.Context, clusterID, serviceNamespace, serviceName, portName, protocol string, vipPort int, backends []catalog.LoadBalancerBackend) (catalog.LoadBalancer, error)
	PruneK3sClusterLoadBalancers(ctx context.Context, clusterID string, keepIDs []string) error
}

// LoadBalancerClient queries and updates Kubernetes LoadBalancer services.
type LoadBalancerClient interface {
	ListLoadBalancerServices(ctx context.Context, kubeconfigYAML string) ([]LoadBalancerService, error)
	PatchServiceLoadBalancerIngress(ctx context.Context, kubeconfigYAML, namespace, name, vip string) error
}

// HTTPLoadBalancerClient talks to a cluster's Kubernetes API using its kubeconfig.
type HTTPLoadBalancerClient struct{}

func (HTTPLoadBalancerClient) ListLoadBalancerServices(ctx context.Context, kubeconfigYAML string) ([]LoadBalancerService, error) {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	type rawPort struct {
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
		Port     int32  `json:"port"`
		NodePort int32  `json:"nodePort"`
	}
	type rawList struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				Type  string    `json:"type"`
				Ports []rawPort `json:"ports"`
			} `json:"spec"`
			Status struct {
				LoadBalancer struct {
					Ingress []struct {
						IP string `json:"ip"`
					} `json:"ingress"`
				} `json:"loadBalancer"`
			} `json:"status"`
		} `json:"items"`
	}

	code, body, err := k8sRequest(reqCtx, client, http.MethodGet, server+"/api/v1/services?limit=500", token, "", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("kubernetes services list returned HTTP %d", code)
	}
	var parsed rawList
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}

	out := make([]LoadBalancerService, 0)
	for _, item := range parsed.Items {
		if item.Spec.Type != "LoadBalancer" {
			continue
		}
		svc := LoadBalancerService{
			Namespace: item.Metadata.Namespace,
			Name:      item.Metadata.Name,
		}
		for _, p := range item.Spec.Ports {
			proto := strings.ToLower(strings.TrimSpace(p.Protocol))
			if proto == "" {
				proto = "tcp"
			}
			svc.Ports = append(svc.Ports, LoadBalancerServicePort{
				Name:     p.Name,
				Protocol: proto,
				Port:     p.Port,
				NodePort: p.NodePort,
			})
		}
		for _, ing := range item.Status.LoadBalancer.Ingress {
			if ip := strings.TrimSpace(ing.IP); ip != "" {
				svc.IngressIPs = append(svc.IngressIPs, ip)
			}
		}
		out = append(out, svc)
	}
	return out, nil
}

func (HTTPLoadBalancerClient) PatchServiceLoadBalancerIngress(ctx context.Context, kubeconfigYAML, namespace, name, vip string) error {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	payload, err := json.Marshal(map[string]any{
		"status": map[string]any{
			"loadBalancer": map[string]any{
				"ingress": []map[string]string{
					{"ip": vip},
				},
			},
		},
	})
	if err != nil {
		return err
	}
	path := fmt.Sprintf("%s/api/v1/namespaces/%s/services/%s/status", server, url.PathEscape(namespace), url.PathEscape(name))
	code, _, err := k8sRequest(reqCtx, client, http.MethodPatch, path, token, "application/merge-patch+json", payload)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("kubernetes service status patch returned HTTP %d", code)
	}
	return nil
}

// SyncClusterLoadBalancers reconciles Kubernetes type=LoadBalancer services
// into LatticeVE OVN L4 load balancers and patches service.status.loadBalancer.ingress.
func SyncClusterLoadBalancers(ctx context.Context, store LoadBalancerStore, client LoadBalancerClient, cluster LoadBalancerCluster) error {
	if store == nil || client == nil || cluster.KubeconfigYAML == "" {
		return nil
	}
	services, err := client.ListLoadBalancerServices(ctx, cluster.KubeconfigYAML)
	if err != nil {
		return err
	}

	workerIPs := make([]string, 0, len(cluster.Nodes))
	allIPs := make([]string, 0, len(cluster.Nodes))
	for _, n := range cluster.Nodes {
		if n.State == "deleted" || strings.TrimSpace(n.NodeIP) == "" {
			continue
		}
		allIPs = append(allIPs, strings.TrimSpace(n.NodeIP))
		if n.Role == "agent" {
			workerIPs = append(workerIPs, strings.TrimSpace(n.NodeIP))
		}
	}
	targetIPs := workerIPs
	if len(targetIPs) == 0 {
		targetIPs = allIPs
	}

	keepIDs := make([]string, 0)
	for _, svc := range services {
		var assignedVIP string
		for _, p := range svc.Ports {
			if p.Port < 1 || p.Port > 65535 || p.NodePort < 1 || p.NodePort > 65535 {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(p.Protocol))
			if proto != "tcp" && proto != "udp" {
				continue
			}
			backends := make([]catalog.LoadBalancerBackend, 0, len(targetIPs))
			for _, ip := range targetIPs {
				backends = append(backends, catalog.LoadBalancerBackend{IP: ip, Port: int(p.NodePort)})
			}
			lb, err := store.SyncK3sClusterLoadBalancerPort(ctx, cluster.ID, svc.Namespace, svc.Name, p.Name, proto, int(p.Port), backends)
			if err != nil {
				return err
			}
			keepIDs = append(keepIDs, lb.ID)
			if assignedVIP == "" {
				assignedVIP = lb.VIP
			}
		}
		if assignedVIP != "" && !(len(svc.IngressIPs) == 1 && svc.IngressIPs[0] == assignedVIP) {
			if err := client.PatchServiceLoadBalancerIngress(ctx, cluster.KubeconfigYAML, svc.Namespace, svc.Name, assignedVIP); err != nil {
				return err
			}
		}
	}
	return store.PruneK3sClusterLoadBalancers(ctx, cluster.ID, keepIDs)
}
