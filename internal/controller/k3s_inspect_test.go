package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

type fakeK3sInspector struct {
	pods      k3s.PodsSnapshot
	nodes     k3s.LiveNodesSnapshot
	workloads k3s.WorkloadsSnapshot
	events    k3s.EventsSnapshot
	services  k3s.ServicesSnapshot
	health    k3s.ClusterLiveHealth
	logs      k3s.PodLogsResponse
	nodeRes   k3s.NodeActionResult
	err       error
	lastNS    string
	lastNode  string
	lastForce bool
}

func (f *fakeK3sInspector) ListPods(_ context.Context, _, _, namespace, nodeName string, forceRefresh bool) (k3s.PodsSnapshot, error) {
	f.lastNS = namespace
	f.lastNode = nodeName
	f.lastForce = forceRefresh
	if f.err != nil {
		return k3s.PodsSnapshot{}, f.err
	}
	return f.pods, nil
}

func (f *fakeK3sInspector) ListLiveNodes(_ context.Context, _, _ string, forceRefresh bool) (k3s.LiveNodesSnapshot, error) {
	f.lastForce = forceRefresh
	if f.err != nil {
		return k3s.LiveNodesSnapshot{}, f.err
	}
	return f.nodes, nil
}

func (f *fakeK3sInspector) ListWorkloads(_ context.Context, _, _, namespace string, forceRefresh bool) (k3s.WorkloadsSnapshot, error) {
	f.lastNS = namespace
	f.lastForce = forceRefresh
	if f.err != nil {
		return k3s.WorkloadsSnapshot{}, f.err
	}
	return f.workloads, nil
}

func (f *fakeK3sInspector) ListEvents(_ context.Context, _, _, namespace, _ string, forceRefresh bool) (k3s.EventsSnapshot, error) {
	f.lastNS = namespace
	f.lastForce = forceRefresh
	if f.err != nil {
		return k3s.EventsSnapshot{}, f.err
	}
	return f.events, nil
}

func (f *fakeK3sInspector) ListServices(_ context.Context, _, _, namespace string, forceRefresh bool) (k3s.ServicesSnapshot, error) {
	f.lastNS = namespace
	f.lastForce = forceRefresh
	if f.err != nil {
		return k3s.ServicesSnapshot{}, f.err
	}
	return f.services, nil
}

func (f *fakeK3sInspector) GetClusterHealth(_ context.Context, _, _ string, forceRefresh bool) (k3s.ClusterLiveHealth, error) {
	f.lastForce = forceRefresh
	if f.err != nil {
		return k3s.ClusterLiveHealth{}, f.err
	}
	return f.health, nil
}

func (f *fakeK3sInspector) GetPodLogs(_ context.Context, _, _, namespace, podName string, _ k3s.PodLogsOptions) (k3s.PodLogsResponse, error) {
	f.lastNS = namespace
	if f.err != nil {
		return k3s.PodLogsResponse{}, f.err
	}
	res := f.logs
	if res.Namespace == "" {
		res.Namespace = namespace
	}
	if res.Pod == "" {
		res.Pod = podName
	}
	return res, nil
}

func (f *fakeK3sInspector) DeletePod(_ context.Context, _, _, namespace, _ string) error {
	f.lastNS = namespace
	return f.err
}

func (f *fakeK3sInspector) RestartWorkload(_ context.Context, _, _, kind, namespace, name string) (k3s.WorkloadRestartResult, error) {
	f.lastNS = namespace
	if f.err != nil {
		return k3s.WorkloadRestartResult{}, f.err
	}
	return k3s.WorkloadRestartResult{Kind: kind, Namespace: namespace, Name: name, RestartedAt: time.Now().UTC()}, nil
}

func (f *fakeK3sInspector) ScaleWorkload(_ context.Context, _, _, kind, namespace, name string, replicas int32) (k3s.WorkloadScaleResult, error) {
	f.lastNS = namespace
	if f.err != nil {
		return k3s.WorkloadScaleResult{}, f.err
	}
	return k3s.WorkloadScaleResult{Kind: kind, Namespace: namespace, Name: name, Replicas: replicas}, nil
}

func (f *fakeK3sInspector) NodeAction(_ context.Context, _, _, nodeName, action string) (k3s.NodeActionResult, error) {
	f.lastNode = nodeName
	if f.err != nil {
		return k3s.NodeActionResult{}, f.err
	}
	res := f.nodeRes
	res.Node = nodeName
	res.Action = action
	res.Unschedulable = action != "uncordon"
	return res, nil
}

func TestK3sClusterInspectRoutes(t *testing.T) {
	const projectID = "00000000-0000-4000-8000-000000000003"
	const clusterID = "00000000-0000-4000-8000-000000000050"

	cpu := int64(25)
	mem := int64(64 << 20)
	podCount := 4
	inspector := &fakeK3sInspector{
		pods: k3s.PodsSnapshot{
			Pods:             []k3s.LivePod{{Name: "nginx-0", Namespace: "default", Phase: "Running", Ready: "1/1", ReadyContainers: 1, TotalContainers: 1, CPUMillicores: &cpu, MemoryBytes: &mem}},
			Namespaces:       []string{"default"},
			MetricsAvailable: true,
			ObservedAt:       time.Now().UTC(),
		},
		nodes: k3s.LiveNodesSnapshot{
			Nodes:              []k3s.LiveNode{{Name: "server-0", InternalIP: "10.20.0.1", Ready: true, Roles: []string{"control-plane"}, PodCount: &podCount}},
			MetricsAvailable:   true,
			PodCountsAvailable: true,
			ObservedAt:         time.Now().UTC(),
		},
	}

	clusters := &fakeK3sClusters{cluster: catalog.K3sCluster{KubeconfigReady: true}, nodes: []catalog.K3sNode{{ID: "server: https://10.20.0.1:6443\n"}}}
	handler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "viewer", Type: "user"}},
		AccountAuthorizer: permissionOnlyAuthorizer{allowed: authz.View},
		K3sClusters:       clusters,
		K3sInspector:      inspector,
	})

	// View permission succeeds for pods and live-nodes.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/pods?namespace=default&node=server-0&refresh=true", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("pods GET = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	if inspector.lastNS != "default" || inspector.lastNode != "server-0" || !inspector.lastForce {
		t.Fatalf("unexpected inspector args: ns=%q node=%q force=%t", inspector.lastNS, inspector.lastNode, inspector.lastForce)
	}
	var gotPods k3s.PodsSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &gotPods); err != nil || len(gotPods.Pods) != 1 || gotPods.Pods[0].Name != "nginx-0" {
		t.Fatalf("unexpected pods JSON: %v %#v", err, gotPods)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/live-nodes", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("live-nodes GET = %d body=%s", rec.Code, rec.Body.String())
	}

	// Invalid namespace or node returns 400.
	for _, query := range []string{"namespace=Bad_NS", "node=Bad_Node"} {
		req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/pods?"+query, nil)
		req.Header.Set("Authorization", "Bearer good")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400", query, rec.Code)
		}
	}

	// Unreachable cluster API returns 502.
	inspector.err = errors.New("dial timeout")
	for _, ep := range []string{"/pods", "/live-nodes"} {
		req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+ep, nil)
		req.Header.Set("Authorization", "Bearer good")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("unreachable API %s = %d, want 502", ep, rec.Code)
		}
	}
	inspector.err = nil

	// 404, 409, and 500 from GetK3sKubeconfig on both endpoints.
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"not found", catalog.ErrNotFound, http.StatusNotFound},
		{"kubeconfig not ready", catalog.ErrInvalidState, http.StatusConflict},
		{"db error", errors.New("db down"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clusters.err = tc.err
			defer func() { clusters.err = nil }()
			for _, ep := range []string{"/pods", "/live-nodes"} {
				req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+ep, nil)
				req.Header.Set("Authorization", "Bearer good")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Fatalf("%s %s = %d, want %d", tc.name, ep, rec.Code, tc.want)
				}
			}
		})
	}

	// 403 when authorizer denies View.
	deniedHandler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "viewer", Type: "user"}},
		AccountAuthorizer: permissionOnlyAuthorizer{allowed: authz.Permission("")},
		K3sClusters:       clusters,
		K3sInspector:      inspector,
	})
	for _, ep := range []string{"/pods", "/live-nodes"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+ep, nil)
		req.Header.Set("Authorization", "Bearer good")
		rec := httptest.NewRecorder()
		deniedHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("denied %s = %d, want 403", ep, rec.Code)
		}
	}

	// 503 when K3sClusters is nil.
	unconfiguredHandler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "viewer", Type: "user"}},
		AccountAuthorizer: permissionOnlyAuthorizer{allowed: authz.View},
		K3sInspector:      inspector,
	})
	for _, ep := range []string{"/pods", "/live-nodes"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+ep, nil)
		req.Header.Set("Authorization", "Bearer good")
		rec := httptest.NewRecorder()
		unconfiguredHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("unconfigured %s = %d, want 503", ep, rec.Code)
		}
	}
}

func TestK3sClusterPhase2RoutesAndRBAC(t *testing.T) {
	const projectID = "00000000-0000-4000-8000-000000000003"
	const clusterID = "00000000-0000-4000-8000-000000000050"
	base := "/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID

	inspector := &fakeK3sInspector{
		workloads: k3s.WorkloadsSnapshot{
			Workloads:  []k3s.LiveWorkload{{Kind: "Deployment", Name: "web", Namespace: "default", Desired: 2, Ready: 2, Available: 2, Updated: 2, Images: []string{"nginx:alpine"}}},
			Namespaces: []string{"default"},
			ObservedAt: time.Now().UTC(),
		},
		events: k3s.EventsSnapshot{
			Events:     []k3s.LiveEvent{{Type: "Warning", Reason: "BackOff", Message: "restarting", Namespace: "default", Count: 2}},
			Namespaces: []string{"default"},
			ObservedAt: time.Now().UTC(),
		},
		logs: k3s.PodLogsResponse{Logs: "hello\n", ObservedAt: time.Now().UTC()},
	}
	clusters := &fakeK3sClusters{cluster: catalog.K3sCluster{KubeconfigReady: true}, nodes: []catalog.K3sNode{{ID: "server: https://10.20.0.1:6443\n"}}}

	viewHandler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "reader", Type: "user"}},
		AccountAuthorizer: permissionOnlyAuthorizer{allowed: authz.View},
		K3sClusters:       clusters,
		K3sInspector:      inspector,
	})
	operateHandler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "operator", Type: "user"}},
		AccountAuthorizer: permissionOnlyAuthorizer{allowed: authz.Operate},
		K3sClusters:       clusters,
		K3sInspector:      inspector,
	})

	// View allows workloads and events, but denies logs and all mutating controls with 403.
	for _, path := range []string{"/workloads?namespace=default", "/events?type=Warning"} {
		req := httptest.NewRequest(http.MethodGet, base+path, nil)
		req.Header.Set("Authorization", "Bearer good")
		rec := httptest.NewRecorder()
		viewHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("view GET %s = %d body=%s", path, rec.Code, rec.Body.String())
		}
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/pods/default/web-0/logs", ""},
		{http.MethodDelete, "/pods/default/web-0", ""},
		{http.MethodPost, "/workloads/deployments/default/web/restart", ""},
		{http.MethodPost, "/workloads/deployments/default/web/scale", `{"replicas":3}`},
		{http.MethodPost, "/live-nodes/worker-0/action", `{"action":"cordon"}`},
	} {
		req := httptest.NewRequest(tc.method, base+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer good")
		rec := httptest.NewRecorder()
		viewHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("view %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}

	// Operate succeeds on logs, delete pod, restart, scale, and node action.
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, "/pods/default/web-0/logs?tail_lines=100&previous=true", "", http.StatusOK},
		{http.MethodDelete, "/pods/default/web-0", "", http.StatusNoContent},
		{http.MethodPost, "/workloads/deployments/default/web/restart", "", http.StatusOK},
		{http.MethodPost, "/workloads/deployments/default/web/scale", `{"replicas":3}`, http.StatusOK},
		{http.MethodPost, "/live-nodes/worker-0/action", `{"action":"drain"}`, http.StatusOK},
	} {
		req := httptest.NewRequest(tc.method, base+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer good")
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		operateHandler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("operate %s %s = %d, want %d body=%s", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Validation and 404 mapping.
	req := httptest.NewRequest(http.MethodPost, base+"/workloads/deployments/default/web/scale", strings.NewReader(`{"replicas":101}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	operateHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("scale >100 = %d, want 400", rec.Code)
	}

	inspector.err = k3s.ErrResourceNotFound
	req = httptest.NewRequest(http.MethodDelete, base+"/pods/default/missing", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	operateHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing pod delete = %d, want 404", rec.Code)
	}
}

func TestK3sClusterServicesAndHealthRoutes(t *testing.T) {
	projectID := "00000000-0000-4000-8000-000000000003"
	clusterID := "00000000-0000-4000-8000-000000000050"
	now := time.Now().UTC()
	recentScale := now.Add(-30 * time.Second)
	readyEp := 2
	totalEp := 2

	clusters := &fakeK3sClusters{
		cluster: catalog.K3sCluster{
			ID: clusterID, ProjectID: projectID, Name: "c1", State: "ready",
			KubeconfigReady: true, WorkerCount: 1, AutoscaleEnabled: true,
			MinWorkers: 1, MaxWorkers: 3, ScaleUpCPUPercent: 80, ScaleDownCPUPercent: 25,
			CooldownSeconds: 300, LastScaledAt: &recentScale, LastScaleReason: "pending_pods=2",
			DesiredGeneration: 2, ObservedGeneration: 2,
		},
		nodes: []catalog.K3sNode{
			{ID: "server: https://10.0.0.1:6443\n", ClusterID: clusterID, ProjectID: projectID, Role: "server", State: "ready"},
			{ID: "n2", ClusterID: clusterID, ProjectID: projectID, Role: "agent", State: "ready"},
		},
	}
	inspector := &fakeK3sInspector{
		services: k3s.ServicesSnapshot{
			Services: []k3s.LiveService{{
				Name: "web", Namespace: "default", Type: "ClusterIP", ClusterIP: "10.43.0.10",
				Ports:          []k3s.ServicePort{{Protocol: "TCP", Port: 80, TargetPort: "8080"}},
				ReadyEndpoints: &readyEp, TotalEndpoints: &totalEp,
			}},
			Namespaces:         []string{"default"},
			EndpointsAvailable: true,
			ObservedAt:         now,
		},
		health: k3s.ClusterLiveHealth{
			APIReachable: true, NodesReady: 2, NodesTotal: 2,
			PodsTotal: 4, PodsRunning: 3, PodsPending: 1, UnschedulablePendingPods: 2,
			WarningEventsAvailable: true, WarningEvents: 1, MetricsAvailable: true,
			ObservedAt: now,
		},
	}

	viewHandler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "viewer", Type: "user"}},
		AccountAuthorizer: permissionOnlyAuthorizer{allowed: authz.View},
		K3sClusters:       clusters,
		K3sInspector:      inspector,
	})

	base := "/api/v1/projects/" + projectID + "/k3s-clusters/" + clusterID

	// View permission can read /services and /health.
	req := httptest.NewRequest(http.MethodGet, base+"/services?namespace=default&refresh=true", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec := httptest.NewRecorder()
	viewHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || inspector.lastNS != "default" || !inspector.lastForce || !strings.Contains(rec.Body.String(), `"ready_endpoints":2`) {
		t.Fatalf("GET /services = %d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, base+"/health", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	viewHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health = %d body=%s", rec.Code, rec.Body.String())
	}
	var hResp k3sClusterHealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &hResp); err != nil {
		t.Fatal(err)
	}
	if !hResp.Live.APIReachable || hResp.Autoscaler.Status != "cooldown" || hResp.Autoscaler.CooldownRemainingSeconds <= 0 || hResp.Autoscaler.ObservedWorkers != 1 {
		t.Fatalf("unexpected health response: %+v", hResp)
	}

	// Pressure status when cooldown expired and unschedulable pending pods > 0.
	clusters.cluster.LastScaledAt = nil
	req = httptest.NewRequest(http.MethodGet, base+"/health", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	viewHandler.ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &hResp)
	if hResp.Autoscaler.Status != "pressure" {
		t.Fatalf("expected pressure status, got %q", hResp.Autoscaler.Status)
	}

	// Kubeconfig not ready: /services returns 409, /health still returns 200 with api_reachable=false.
	clusters.cluster.KubeconfigReady = false
	clusters.cluster.AutoscaleEnabled = false
	req = httptest.NewRequest(http.MethodGet, base+"/services", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	viewHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("GET /services when kubeconfig not ready = %d, want 409", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, base+"/health", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	viewHandler.ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &hResp)
	if rec.Code != http.StatusOK || hResp.Live.APIReachable || hResp.Autoscaler.Status != "disabled" {
		t.Fatalf("GET /health when kubeconfig not ready = %d %+v", rec.Code, hResp)
	}
}
