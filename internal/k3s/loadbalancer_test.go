package k3s

import (
	"context"
	"fmt"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeLBStore struct {
	clusters []LoadBalancerCluster
	lbs      map[string]catalog.LoadBalancer
	pruned   []string
	nextVIP  int
}

func (f *fakeLBStore) ListK3sClustersForLoadBalancerSync(context.Context) ([]LoadBalancerCluster, error) {
	return f.clusters, nil
}

func (f *fakeLBStore) SyncK3sClusterLoadBalancerPort(_ context.Context, clusterID, ns, name, portName, proto string, vipPort int, backends []catalog.LoadBalancerBackend) (catalog.LoadBalancer, error) {
	if f.lbs == nil {
		f.lbs = make(map[string]catalog.LoadBalancer)
	}
	svcKey := ns + "/" + name
	var sharedVIP string
	for _, lb := range f.lbs {
		if lb.K3sClusterID == clusterID && lb.K3sServiceNamespace == ns && lb.K3sServiceName == name {
			sharedVIP = lb.VIP
			break
		}
	}
	if sharedVIP == "" {
		f.nextVIP++
		sharedVIP = fmt.Sprintf("10.10.0.%d", 100+f.nextVIP)
	}
	portKey := fmt.Sprintf("%s/%s:%d", svcKey, proto, vipPort)
	lb := catalog.LoadBalancer{
		ID:                  portKey,
		K3sClusterID:        clusterID,
		K3sServiceNamespace: ns,
		K3sServiceName:      name,
		K3sPortName:         portName,
		VIP:                 sharedVIP,
		Protocol:            proto,
		VIPPort:             vipPort,
		Backends:            backends,
	}
	f.lbs[portKey] = lb
	return lb, nil
}

func (f *fakeLBStore) PruneK3sClusterLoadBalancers(_ context.Context, _ string, keepIDs []string) error {
	keep := make(map[string]bool, len(keepIDs))
	for _, id := range keepIDs {
		keep[id] = true
	}
	for id := range f.lbs {
		if !keep[id] {
			f.pruned = append(f.pruned, id)
			delete(f.lbs, id)
		}
	}
	return nil
}

type fakeLBClient struct {
	services []LoadBalancerService
	patched  map[string]string
}

func (f *fakeLBClient) ListLoadBalancerServices(context.Context, string) ([]LoadBalancerService, error) {
	return f.services, nil
}

func (f *fakeLBClient) PatchServiceLoadBalancerIngress(_ context.Context, _, ns, name, vip string) error {
	if f.patched == nil {
		f.patched = make(map[string]string)
	}
	f.patched[ns+"/"+name] = vip
	return nil
}

func TestSyncClusterLoadBalancersMultiPortAndPrune(t *testing.T) {
	store := &fakeLBStore{}
	store.lbs = map[string]catalog.LoadBalancer{
		"default/old:80": {ID: "default/old:80", K3sClusterID: "c1"},
	}
	client := &fakeLBClient{
		services: []LoadBalancerService{
			{
				Namespace: "app",
				Name:      "web",
				Ports: []LoadBalancerServicePort{
					{Name: "http", Protocol: "TCP", Port: 80, NodePort: 30080},
					{Name: "https", Protocol: "TCP", Port: 443, NodePort: 30443},
				},
			},
			{
				Namespace:  "app",
				Name:       "already-patched",
				IngressIPs: []string{"10.10.0.102"},
				Ports: []LoadBalancerServicePort{
					{Name: "dns", Protocol: "UDP", Port: 53, NodePort: 30053},
				},
			},
		},
	}
	cluster := LoadBalancerCluster{
		ID:             "c1",
		KubeconfigYAML: "fake",
		Nodes: []NodeState{
			{Role: "server", NodeIP: "10.10.0.10", State: "ready", VMState: "running"},
			{Role: "agent", NodeIP: "10.10.0.20", State: "ready", VMState: "running"},
			{Role: "agent", NodeIP: "10.10.0.21", State: "ready", VMState: "stopped"},
			{Role: "agent", NodeIP: "10.10.0.22", State: "provisioning", VMState: "running"},
			{Role: "agent", NodeIP: "", State: "ready", VMState: "running"},
		},
	}
	if err := SyncClusterLoadBalancers(context.Background(), store, client, cluster); err != nil {
		t.Fatalf("SyncClusterLoadBalancers error = %v", err)
	}

	httpLB := store.lbs["app/web/tcp:80"]
	httpsLB := store.lbs["app/web/tcp:443"]
	if httpLB.VIP == "" || httpLB.VIP != httpsLB.VIP {
		t.Fatalf("multi-port service did not share VIP: http=%q https=%q", httpLB.VIP, httpsLB.VIP)
	}
	if len(httpLB.Backends) != 1 || httpLB.Backends[0].IP != "10.10.0.20" || httpLB.Backends[0].Port != 30080 {
		t.Fatalf("unexpected backends (expected only ready running worker IP): %#v", httpLB.Backends)
	}
	if client.patched["app/web"] != httpLB.VIP {
		t.Fatalf("patched[app/web] = %q, want %q", client.patched["app/web"], httpLB.VIP)
	}
	if _, ok := client.patched["app/already-patched"]; ok {
		t.Fatalf("did not expect redundant patch for already-patched service: %#v", client.patched)
	}
	if len(store.pruned) != 1 || store.pruned[0] != "default/old:80" {
		t.Fatalf("pruned = %v, want [default/old:80]", store.pruned)
	}
}

func TestSyncClusterLoadBalancersFallsBackToReadyServersWhenNoWorkersReady(t *testing.T) {
	store := &fakeLBStore{}
	client := &fakeLBClient{services: []LoadBalancerService{{
		Namespace: "app", Name: "web",
		Ports: []LoadBalancerServicePort{{Name: "http", Protocol: "TCP", Port: 80, NodePort: 30080}},
	}}}
	cluster := LoadBalancerCluster{
		ID:             "c1",
		KubeconfigYAML: "fake",
		Nodes: []NodeState{
			{Role: "server", NodeIP: "10.10.0.10", State: "ready", VMState: "running"},
			{Role: "server", NodeIP: "10.10.0.11", State: "ready", VMState: "stopped"},
			{Role: "agent", NodeIP: "10.10.0.20", State: "ready", VMState: "provisioning"},
		},
	}
	if err := SyncClusterLoadBalancers(context.Background(), store, client, cluster); err != nil {
		t.Fatalf("SyncClusterLoadBalancers error = %v", err)
	}
	lb := store.lbs["app/web/tcp:80"]
	if len(lb.Backends) != 1 || lb.Backends[0].IP != "10.10.0.10" {
		t.Fatalf("backends = %#v, want ready running server only", lb.Backends)
	}
}
