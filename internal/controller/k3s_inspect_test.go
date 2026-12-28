package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
