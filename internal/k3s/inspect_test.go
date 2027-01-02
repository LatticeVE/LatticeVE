package k3s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/cache"
)

func TestParseK8sQuantities(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
		ok   bool
	}{
		{"250m", 250, true},
		{"1", 1000, true},
		{"1.5", 1500, true},
		{"1e1", 10000, true},
		{"2Ki", 2 * 1024 * 1000, true},
		{"1k", 1000 * 1000, true},
		{"5000000n", 5, true},
		{"2500u", 3, true},
		{"", 0, false},
		{"-10m", 0, false},
		{"1e30", 0, false},
		{"1Ei", 0, false},
	} {
		got, ok := ParseK8sCPUQuantity(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ParseK8sCPUQuantity(%q) = (%d, %t), want (%d, %t)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	for _, tc := range []struct {
		in   string
		want int64
		ok   bool
	}{
		{"1024Ki", 1024 * 1024, true},
		{"128Mi", 128 * 1024 * 1024, true},
		{"2Gi", 2 * 1024 * 1024 * 1024, true},
		{"1Pi", 1024 * 1024 * 1024 * 1024 * 1024, true},
		{"1Ei", 1024 * 1024 * 1024 * 1024 * 1024 * 1024, true},
		{"500M", 500_000_000, true},
		{"2000m", 2, true},
		{"1.5e3", 1500, true},
		{"4096", 4096, true},
		{"", 0, false},
		{"-5Mi", 0, false},
		{"16Ei", 0, false},
		{"1e25", 0, false},
	} {
		got, ok := ParseK8sMemoryQuantity(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ParseK8sMemoryQuantity(%q) = (%d, %t), want (%d, %t)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestValidNodeName(t *testing.T) {
	for _, valid := range []string{"", "node-0", "worker-1.cluster.local", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63)} {
		if !ValidNodeName(valid) {
			t.Fatalf("expected ValidNodeName(%q) = true", valid)
		}
	}
	for _, invalid := range []string{"a..b", ".a", "a.", "a.-b", "-a.b", "Bad_Node", strings.Repeat("a", 64), strings.Repeat("a.", 127) + "a"} {
		if ValidNodeName(invalid) {
			t.Fatalf("expected ValidNodeName(%q) = false", invalid)
		}
	}
}

func TestValidNamespace(t *testing.T) {
	for _, valid := range []string{"", "default", "kube-system", "e2e-1"} {
		if !ValidNamespace(valid) {
			t.Fatalf("expected ValidNamespace(%q) = true", valid)
		}
	}
	for _, invalid := range []string{"-bad", "bad-", "Upper", "a/b", "ns?x=1"} {
		if ValidNamespace(invalid) {
			t.Fatalf("expected ValidNamespace(%q) = false", invalid)
		}
	}
}

func TestInspectorListPodsAndLiveNodesWithMetricsAndFallback(t *testing.T) {
	var metricsStatus atomic.Int32
	metricsStatus.Store(http.StatusOK)
	var podHits atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pods":
			podHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "coredns-1", "namespace": "kube-system", "creationTimestamp": "2026-12-28T10:00:00Z"},
						"spec": map[string]any{
							"nodeName": "server-0",
							// Sensitive env must never be copied into LivePod.
							"containers": []map[string]any{{"name": "coredns", "env": []map[string]string{{"name": "SECRET", "value": "topsecret"}}}},
						},
						"status": map[string]any{
							"phase": "Running",
							"podIP": "10.42.0.2",
							"containerStatuses": []map[string]any{
								{"ready": true, "restartCount": 1},
							},
						},
					},
					{
						"metadata": map[string]any{"name": "web-0", "namespace": "default", "creationTimestamp": "2026-12-28T10:05:00Z"},
						"spec":     map[string]any{"nodeName": "agent-0"},
						"status": map[string]any{
							"phase": "Running",
							"podIP": "10.42.1.5",
							"containerStatuses": []map[string]any{
								{"ready": true, "restartCount": 0},
								{"ready": false, "restartCount": 2},
							},
						},
					},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/pods":
			if metricsStatus.Load() != http.StatusOK {
				w.WriteHeader(int(metricsStatus.Load()))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata":   map[string]any{"name": "web-0", "namespace": "default"},
						"containers": []map[string]any{{"usage": map[string]string{"cpu": "15m", "memory": "64Mi"}}, {"usage": map[string]string{"cpu": "5m", "memory": "32Mi"}}},
					},
				},
			})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{
							"name":              "server-0",
							"creationTimestamp": "2026-12-28T09:55:00Z",
							"labels": map[string]string{
								"node-role.kubernetes.io/control-plane": "true",
								"node-role.kubernetes.io/master":        "true",
							},
						},
						"spec": map[string]any{"unschedulable": false},
						"status": map[string]any{
							"addresses":  []map[string]string{{"type": "InternalIP", "address": "10.20.0.10"}},
							"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
							"capacity":   map[string]string{"cpu": "2", "memory": "4Gi"},
							"nodeInfo":   map[string]string{"kubeletVersion": "v1.37.4+k3s1"},
						},
					},
					{
						"metadata": map[string]any{"name": "agent-0", "creationTimestamp": "2026-12-28T09:56:00Z"},
						"spec":     map[string]any{"unschedulable": true},
						"status": map[string]any{
							"addresses":  []map[string]string{{"type": "InternalIP", "address": "10.20.0.11"}},
							"conditions": []map[string]string{{"type": "Ready", "status": "False"}},
							"capacity":   map[string]string{"cpu": "4", "memory": "8Gi"},
							"nodeInfo":   map[string]string{"kubeletVersion": "v1.37.4+k3s1"},
						},
					},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/nodes":
			if metricsStatus.Load() != http.StatusOK {
				w.WriteHeader(int(metricsStatus.Load()))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "server-0"}, "usage": map[string]string{"cpu": "250m", "memory": "512Mi"}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	inspector := NewInspector(15 * time.Second)
	now := time.Date(2026, 12, 28, 10, 10, 0, 0, time.UTC)
	inspector.now = func() time.Time { return now }

	if _, err := inspector.ListPods(context.Background(), "c1", kc, "Bad_NS", "", false); !errors.Is(err, ErrInvalidNamespace) {
		t.Fatalf("expected ErrInvalidNamespace, got %v", err)
	}
	if _, err := inspector.ListPods(context.Background(), "c1", kc, "", "Bad_Node", false); !errors.Is(err, ErrInvalidNodeName) {
		t.Fatalf("expected ErrInvalidNodeName, got %v", err)
	}

	snap, err := inspector.ListPods(context.Background(), "c1", kc, "", "", false)
	if err != nil {
		t.Fatalf("ListPods: %v", err)
	}
	if !snap.MetricsAvailable || len(snap.Pods) != 2 || len(snap.Namespaces) != 2 || len(snap.Nodes) != 2 {
		t.Fatalf("unexpected PodsSnapshot: %#v", snap)
	}
	if snap.Pods[0].Namespace != "default" || snap.Pods[0].Ready != "1/2" || snap.Pods[0].Restarts != 2 ||
		snap.Pods[0].CPUMillicores == nil || *snap.Pods[0].CPUMillicores != 20 ||
		snap.Pods[0].MemoryBytes == nil || *snap.Pods[0].MemoryBytes != 96*1024*1024 {
		t.Fatalf("unexpected web-0 pod: %#v", snap.Pods[0])
	}

	// Second call within TTL hits cache and applies namespace/node filter.
	filtered, err := inspector.ListPods(context.Background(), "c1", kc, "kube-system", "", false)
	if err != nil || len(filtered.Pods) != 1 || filtered.Pods[0].Name != "coredns-1" || podHits.Load() != 1 {
		t.Fatalf("cached filtered pods = %#v hits=%d err=%v", filtered, podHits.Load(), err)
	}
	nodeFiltered, err := inspector.ListPods(context.Background(), "c1", kc, "", "agent-0", false)
	if err != nil || len(nodeFiltered.Pods) != 1 || nodeFiltered.Pods[0].Name != "web-0" || podHits.Load() != 1 {
		t.Fatalf("cached node-filtered pods = %#v hits=%d err=%v", nodeFiltered, podHits.Load(), err)
	}

	// Live nodes should reuse cached pod counts and join node metrics.
	nodesSnap, err := inspector.ListLiveNodes(context.Background(), "c1", kc, false)
	if err != nil {
		t.Fatalf("ListLiveNodes: %v", err)
	}
	if !nodesSnap.MetricsAvailable || !nodesSnap.PodCountsAvailable || len(nodesSnap.Nodes) != 2 || podHits.Load() != 1 {
		t.Fatalf("unexpected LiveNodesSnapshot: %#v podHits=%d", nodesSnap, podHits.Load())
	}
	// Sorted by name: agent-0 first, server-0 second.
	if nodesSnap.Nodes[0].Name != "agent-0" || !nodesSnap.Nodes[0].Unschedulable || nodesSnap.Nodes[0].Ready ||
		nodesSnap.Nodes[0].PodCount == nil || *nodesSnap.Nodes[0].PodCount != 1 {
		t.Fatalf("unexpected agent-0: %#v", nodesSnap.Nodes[0])
	}
	if nodesSnap.Nodes[1].Name != "server-0" || !nodesSnap.Nodes[1].Ready || len(nodesSnap.Nodes[1].Roles) != 2 ||
		nodesSnap.Nodes[1].CPUUsageMillicores == nil || *nodesSnap.Nodes[1].CPUUsageMillicores != 250 {
		t.Fatalf("unexpected server-0: %#v", nodesSnap.Nodes[1])
	}

	// Mutating returned pointer fields must not corrupt cached entries.
	*nodesSnap.Nodes[1].CPUUsageMillicores = 99999
	*nodesSnap.Nodes[0].PodCount = 999
	cachedNodesAgain, err := inspector.ListLiveNodes(context.Background(), "c1", kc, false)
	if err != nil || *cachedNodesAgain.Nodes[1].CPUUsageMillicores != 250 || *cachedNodesAgain.Nodes[0].PodCount != 1 {
		t.Fatalf("cache was mutated via returned pointers: %#v err=%v", cachedNodesAgain, err)
	}

	// Graceful degradation when metrics-server is unavailable (404).
	metricsStatus.Store(http.StatusNotFound)
	degradedPods, err := inspector.ListPods(context.Background(), "c1", kc, "", "", true)
	if err != nil || degradedPods.MetricsAvailable || len(degradedPods.Pods) != 2 {
		t.Fatalf("expected graceful degradation on 404 metrics, got %#v err=%v", degradedPods, err)
	}
	degradedNodes, err := inspector.ListLiveNodes(context.Background(), "c1", kc, true)
	if err != nil || degradedNodes.MetricsAvailable || !degradedNodes.PodCountsAvailable || len(degradedNodes.Nodes) != 2 {
		t.Fatalf("expected graceful degradation on 404 node metrics, got %#v err=%v", degradedNodes, err)
	}

	// Cache expiry triggers a fresh fetch.
	now = now.Add(20 * time.Second)
	if _, err := inspector.ListPods(context.Background(), "c1", kc, "", "", false); err != nil {
		t.Fatalf("ListPods after expiry: %v", err)
	}
	if podHits.Load() < 3 {
		t.Fatalf("expected fresh pod fetch after TTL expiry, podHits=%d", podHits.Load())
	}
}

func TestInspectorPaginationServerFilteringPendingAndMalformedMetrics(t *testing.T) {
	var seenMu sync.Mutex
	var seenPaths []string
	var seenQueries []string
	var unfilteredPodHits atomic.Int32
	var failPods atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMu.Lock()
		seenPaths = append(seenPaths, r.URL.Path)
		seenQueries = append(seenQueries, r.URL.RawQuery)
		seenMu.Unlock()
		switch r.URL.Path {
		case "/api/v1/pods":
			unfilteredPodHits.Add(1)
			if failPods.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			cont := r.URL.Query().Get("continue")
			page := 0
			if cont != "" {
				_, _ = fmt.Sscanf(cont, "p%d", &page)
			}
			next := fmt.Sprintf("p%d", page+1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": next},
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": fmt.Sprintf("pending-%d", page), "namespace": "default"},
						"spec": map[string]any{
							"nodeName":   "worker-0",
							"containers": []map[string]any{{"name": "app"}, {"name": "sidecar"}},
						},
						"status": map[string]any{
							"phase":                 "Pending",
							"initContainerStatuses": []map[string]any{{"restartCount": 2}},
						},
					},
				},
			})
		case "/api/v1/namespaces/app-ns/pods":
			cont := r.URL.Query().Get("continue")
			if cont == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"metadata": map[string]any{"continue": "page2"},
					"items": []map[string]any{
						{
							"metadata": map[string]any{"name": "api-0", "namespace": "app-ns"},
							"spec":     map[string]any{"nodeName": "worker-1", "containers": []map[string]any{{"name": "api"}}},
							"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"ready": true, "restartCount": 0}}},
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "api-1", "namespace": "app-ns"},
						"spec":     map[string]any{"nodeName": "worker-1", "containers": []map[string]any{{"name": "api"}}},
						"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"ready": true, "restartCount": 0}}},
					},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/pods", "/apis/metrics.k8s.io/v1beta1/namespaces/app-ns/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata":   map[string]any{"name": "api-0", "namespace": "app-ns"},
						"containers": []map[string]any{{"usage": map[string]string{"cpu": "not-a-number", "memory": "bogus"}}},
					},
				},
			})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "worker-0"}, "status": map[string]any{"conditions": []map[string]string{{"type": "Ready", "status": "True"}}}},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "worker-0"}, "usage": map[string]string{"cpu": "invalid", "memory": "invalid"}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	inspector := NewInspector(15 * time.Second)

	// Unfiltered call hits maxPodsPages (4), sets Truncated=true, preserves Pending 0/2 & init restarts,
	// and rejects malformed metrics instead of emitting false 0m/0B.
	unfiltered, err := inspector.ListPods(context.Background(), "c2", kc, "", "", false)
	if err != nil {
		t.Fatalf("ListPods unfiltered: %v", err)
	}
	if !unfiltered.Truncated || len(unfiltered.Pods) != 4 || unfiltered.MetricsAvailable {
		t.Fatalf("unexpected unfiltered truncated snapshot: %#v", unfiltered)
	}
	if unfiltered.Pods[0].Ready != "0/2" || unfiltered.Pods[0].Restarts != 2 || unfiltered.Pods[0].CPUMillicores != nil {
		t.Fatalf("unexpected pending pod: %#v", unfiltered.Pods[0])
	}
	hitsBeforeFiltered := unfilteredPodHits.Load()

	// Filtered call when unfiltered cache is truncated MUST query K8s with namespace path + fieldSelector + pagination,
	// and MUST NOT re-fetch the 4 unfiltered pages.
	filtered, err := inspector.ListPods(context.Background(), "c2", kc, "app-ns", "worker-1", false)
	if err != nil {
		t.Fatalf("ListPods filtered: %v", err)
	}
	if filtered.Truncated || len(filtered.Pods) != 2 || filtered.MetricsAvailable {
		t.Fatalf("unexpected filtered paginated snapshot: %#v", filtered)
	}
	if unfilteredPodHits.Load() != hitsBeforeFiltered {
		t.Fatalf("filtered request re-fetched unfiltered pods: before=%d after=%d", hitsBeforeFiltered, unfilteredPodHits.Load())
	}
	foundFilteredPath := false
	seenMu.Lock()
	for idx, p := range seenPaths {
		if p == "/api/v1/namespaces/app-ns/pods" && strings.Contains(seenQueries[idx], "fieldSelector=spec.nodeName%3Dworker-1") {
			foundFilteredPath = true
		}
	}
	seenMu.Unlock()
	if !foundFilteredPath {
		t.Fatalf("expected server-side namespace + fieldSelector query, got paths=%v queries=%v", seenPaths, seenQueries)
	}

	// Cold filtered-first request seeds Namespaces/Nodes from the unfiltered fetch.
	coldFiltered, err := inspector.ListPods(context.Background(), "c2-cold", kc, "app-ns", "worker-1", false)
	if err != nil {
		t.Fatalf("ListPods cold filtered: %v", err)
	}
	if len(coldFiltered.Namespaces) < 2 || len(coldFiltered.Nodes) < 2 {
		t.Fatalf("expected seeded namespaces/nodes on cold filtered request, got ns=%v nodes=%v", coldFiltered.Namespaces, coldFiltered.Nodes)
	}

	// ListLiveNodes when /api/v1/pods fails sets PodCountsAvailable=false and PodCount=nil.
	failPods.Store(true)
	nodes, err := inspector.ListLiveNodes(context.Background(), "c2", kc, true)
	if err != nil {
		t.Fatalf("ListLiveNodes with failing pods API: %v", err)
	}
	if nodes.PodCountsAvailable || nodes.MetricsAvailable || len(nodes.Nodes) != 1 || nodes.Nodes[0].PodCount != nil {
		t.Fatalf("expected degraded pod counts & metrics, got %#v", nodes)
	}
}

func TestInspectorFilteredFirstSeedsFilterMetadata(t *testing.T) {
	var unfilteredHits, filteredHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pods":
			unfilteredHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "api-0", "namespace": "app"},
						"spec":     map[string]any{"nodeName": "worker-0", "containers": []map[string]any{{"name": "api"}}},
						"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"ready": true}}},
					},
					{
						"metadata": map[string]any{"name": "coredns-0", "namespace": "other"},
						"spec":     map[string]any{"nodeName": "worker-1", "containers": []map[string]any{{"name": "coredns"}}},
						"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"ready": true}}},
					},
				},
			})
		case "/api/v1/namespaces/app/pods":
			filteredHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	inspector := NewInspector(15 * time.Second)
	snap, err := inspector.ListPods(context.Background(), "c3", testKubeconfigFromServer(srv), "app", "", false)
	if err != nil {
		t.Fatalf("filtered-first ListPods: %v", err)
	}
	if unfilteredHits.Load() != 1 || filteredHits.Load() != 0 {
		t.Fatalf("unexpected requests: unfiltered=%d filtered=%d", unfilteredHits.Load(), filteredHits.Load())
	}
	if len(snap.Pods) != 1 || snap.Pods[0].Name != "api-0" {
		t.Fatalf("unexpected filtered pods: %#v", snap)
	}
	if len(snap.Namespaces) != 2 || snap.Namespaces[0] != "app" || snap.Namespaces[1] != "other" {
		t.Fatalf("filter metadata was not seeded from unfiltered snapshot: %#v", snap.Namespaces)
	}
	if len(snap.Nodes) != 2 {
		t.Fatalf("node metadata was not seeded from unfiltered snapshot: %#v", snap.Nodes)
	}
}

func TestInspectorNodePaginationAndTruncation(t *testing.T) {
	var nodeRequests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes":
			nodeRequests.Add(1)
			page := 0
			if cont := r.URL.Query().Get("continue"); cont != "" {
				_, _ = fmt.Sscanf(cont, "n%d", &page)
			}
			next := fmt.Sprintf("n%d", page+1)
			if page >= maxNodesPages-1 {
				next = ""
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": next},
				"items": []map[string]any{
					{"metadata": map[string]any{"name": fmt.Sprintf("node-%d", page)}, "status": map[string]any{"conditions": []map[string]string{{"type": "Ready", "status": "True"}}}},
				},
			})
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"continue": ""}, "items": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	inspector := NewInspector(15 * time.Second)
	snap, err := inspector.ListLiveNodes(context.Background(), "c4", testKubeconfigFromServer(srv), true)
	if err != nil {
		t.Fatalf("ListLiveNodes paginated: %v", err)
	}
	if nodeRequests.Load() != maxNodesPages || len(snap.Nodes) != maxNodesPages || snap.NodesTruncated {
		t.Fatalf("unexpected paginated nodes: requests=%d nodes=%d truncated=%t", nodeRequests.Load(), len(snap.Nodes), snap.NodesTruncated)
	}

	// Keep returning a continue token beyond the cap to surface truncation.
	srvTruncated := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": "next"},
				"items":    []map[string]any{{"metadata": map[string]any{"name": "node-x"}}},
			})
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"continue": ""}, "items": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvTruncated.Close()
	inspectorTruncated := NewInspector(15 * time.Second)
	truncated, err := inspectorTruncated.ListLiveNodes(context.Background(), "c5", testKubeconfigFromServer(srvTruncated), true)
	if err != nil {
		t.Fatalf("ListLiveNodes truncated: %v", err)
	}
	if !truncated.NodesTruncated {
		t.Fatalf("expected NodesTruncated=true: %#v", truncated)
	}
}

func TestInspectorMetricAccumulationOverflow(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "huge", "namespace": "default"},
					"spec":     map[string]any{"nodeName": "worker-0", "containers": []map[string]any{{"name": "a"}, {"name": "b"}}},
					"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"ready": true}}},
				}},
			})
		case "/apis/metrics.k8s.io/v1beta1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "huge", "namespace": "default"},
					"containers": []map[string]any{
						{"usage": map[string]string{"cpu": "9000000000000000000m", "memory": "8000000000000000000"}},
						{"usage": map[string]string{"cpu": "9000000000000000000m", "memory": "8000000000000000000"}},
					},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	inspector := NewInspector(15 * time.Second)
	snap, err := inspector.ListPods(context.Background(), "c6", testKubeconfigFromServer(srv), "", "", false)
	if err != nil {
		t.Fatalf("ListPods overflow: %v", err)
	}
	if snap.MetricsAvailable || len(snap.Pods) != 1 || snap.Pods[0].CPUMillicores != nil || snap.Pods[0].MemoryBytes != nil {
		t.Fatalf("expected overflowed metrics to be omitted, got %#v", snap)
	}
}

func TestInspectorCacheEviction(t *testing.T) {
	inspector := NewInspector(15 * time.Second)
	for i := 0; i < maxInspectCacheEntries+10; i++ {
		inspector.putCachedPods(fmt.Sprintf("c-%d", i), PodsSnapshot{})
	}
	if len(inspector.pods) > maxInspectCacheEntries {
		t.Fatalf("cache size %d exceeded max %d", len(inspector.pods), maxInspectCacheEntries)
	}
}

func TestInspectorWorkloadsEventsLogsAndControls(t *testing.T) {
	var (
		restartPatchBody string
		scalePatchBody   string
		nodePatchBody    string
		deletedNode      bool
		deletedPod       bool
		evictedPods      []string
		workloadFetches  int
		eventsFetches    int
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/deployments":
			workloadFetches++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "web", "namespace": "app", "creationTimestamp": "2026-12-29T00:00:00Z"},
					"spec": map[string]any{
						"replicas": 2,
						"template": map[string]any{"spec": map[string]any{"containers": []map[string]any{{"image": "nginx:1.27", "env": []map[string]any{{"name": "SECRET", "value": "x"}}}}}},
					},
					"status": map[string]any{"readyReplicas": 2, "availableReplicas": 2, "updatedReplicas": 2},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/statefulsets":
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"continue": ""}, "items": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/daemonsets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "cilium", "namespace": "kube-system"},
					"spec":     map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []map[string]any{{"image": "cilium:v1.20"}}}}},
					"status":   map[string]any{"desiredNumberScheduled": 2, "numberReady": 2, "numberAvailable": 2, "updatedNumberScheduled": 2},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/events":
			eventsFetches++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{
					{
						"metadata":       map[string]any{"namespace": "app"},
						"type":           "Normal",
						"reason":         "Scheduled",
						"message":        "Assigned pod",
						"count":          1,
						"lastTimestamp":  "2026-12-29T00:01:00Z",
						"involvedObject": map[string]any{"kind": "Pod", "name": "web-0", "namespace": "app"},
					},
					{
						"metadata":       map[string]any{"namespace": "app"},
						"type":           "Warning",
						"reason":         "BackOff\x00",
						"message":        "Back-off restarting\x07 failed container",
						"count":          3,
						"lastTimestamp":  "2026-12-29T00:02:00Z",
						"involvedObject": map[string]any{"kind": "Pod", "name": "web-0", "namespace": "app"},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/app/pods/web-0/log":
			if r.URL.Query().Get("tailLines") == "999" {
				_, _ = w.Write([]byte(strings.Repeat("a", maxPodLogBytes+20)))
				return
			}
			_, _ = w.Write([]byte("line1\x00\nline2\n"))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/namespaces/app/pods/web-0":
			deletedPod = true
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "Success"})
		case r.Method == http.MethodPatch && r.URL.Path == "/apis/apps/v1/namespaces/app/deployments/web":
			b, _ := io.ReadAll(r.Body)
			restartPatchBody = string(b)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPatch && r.URL.Path == "/apis/apps/v1/namespaces/app/deployments/web/scale":
			b, _ := io.ReadAll(r.Body)
			scalePatchBody = string(b)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/nodes/worker-0":
			b, _ := io.ReadAll(r.Body)
			nodePatchBody = string(b)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/nodes/worker-0":
			deletedNode = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "web-0", "namespace": "app"},
						"status":   map[string]any{"phase": "Running"},
					},
					{
						"metadata": map[string]any{"name": "web-pdb", "namespace": "app"},
						"status":   map[string]any{"phase": "Running"},
					},
					{
						"metadata": map[string]any{"name": "cilium-abc", "namespace": "kube-system", "ownerReferences": []map[string]any{{"kind": "DaemonSet"}}},
						"status":   map[string]any{"phase": "Running"},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/app/pods/web-0/eviction":
			evictedPods = append(evictedPods, "web-0")
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/app/pods/web-pdb/eviction":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	inspector := NewInspector(15 * time.Second)

	// Workloads: list, cache, deep-clone isolation.
	wSnap, err := inspector.ListWorkloads(context.Background(), "c1", kc, "", false)
	if err != nil || len(wSnap.Workloads) != 2 || len(wSnap.Namespaces) != 2 {
		t.Fatalf("ListWorkloads = %#v err=%v", wSnap, err)
	}
	wSnap.Workloads[0].Images[0] = "mutated"
	wSnapCached, err := inspector.ListWorkloads(context.Background(), "c1", kc, "app", false)
	if err != nil || len(wSnapCached.Workloads) != 1 || wSnapCached.Workloads[0].Images[0] != "nginx:1.27" || workloadFetches != 1 {
		t.Fatalf("cached filtered ListWorkloads = %#v fetches=%d err=%v", wSnapCached, workloadFetches, err)
	}

	// Events: newest-first sort + sanitization + type filter.
	evSnap, err := inspector.ListEvents(context.Background(), "c1", kc, "", "", false)
	if err != nil || len(evSnap.Events) != 2 || evSnap.Events[0].Reason != "BackOff" || strings.Contains(evSnap.Events[0].Message, "\x07") {
		t.Fatalf("ListEvents = %#v err=%v", evSnap, err)
	}
	evWarn, err := inspector.ListEvents(context.Background(), "c1", kc, "", "Warning", false)
	if err != nil || len(evWarn.Events) != 1 || eventsFetches != 1 {
		t.Fatalf("cached Warning ListEvents = %#v fetches=%d err=%v", evWarn, eventsFetches, err)
	}

	// Pod logs: sanitization + truncation + validation.
	logs, err := inspector.GetPodLogs(context.Background(), "c1", kc, "app", "web-0", PodLogsOptions{Container: "nginx", TailLines: 100})
	if err != nil || logs.Truncated || logs.Logs != "line1\nline2\n" {
		t.Fatalf("GetPodLogs = %#v err=%v", logs, err)
	}
	truncLogs, err := inspector.GetPodLogs(context.Background(), "c1", kc, "app", "web-0", PodLogsOptions{TailLines: 999})
	if err != nil || !truncLogs.Truncated || len(truncLogs.Logs) != maxPodLogBytes {
		t.Fatalf("truncated GetPodLogs = len=%d trunc=%t err=%v", len(truncLogs.Logs), truncLogs.Truncated, err)
	}
	if _, err := inspector.GetPodLogs(context.Background(), "c1", kc, "app", "missing", PodLogsOptions{}); !errors.Is(err, ErrResourceNotFound) {
		t.Fatalf("missing pod logs err = %v, want ErrResourceNotFound", err)
	}
	if _, err := inspector.GetPodLogs(context.Background(), "c1", kc, "app", "web-0", PodLogsOptions{TailLines: 2000}); !errors.Is(err, ErrInvalidLogOptions) {
		t.Fatalf("invalid tail lines err = %v, want ErrInvalidLogOptions", err)
	}

	// Controls + cache invalidation.
	if err := inspector.DeletePod(context.Background(), "c1", kc, "app", "web-0"); err != nil || !deletedPod {
		t.Fatalf("DeletePod = %v deletedPod=%t", err, deletedPod)
	}
	if _, err := inspector.ListWorkloads(context.Background(), "c1", kc, "", false); err != nil || workloadFetches != 2 {
		t.Fatalf("expected cache invalidation after DeletePod: fetches=%d err=%v", workloadFetches, err)
	}
	if res, err := inspector.RestartWorkload(context.Background(), "c1", kc, "deployments", "app", "web"); err != nil || res.Kind != "deployments" || !strings.Contains(restartPatchBody, "restartedAt") {
		t.Fatalf("RestartWorkload = %#v body=%q err=%v", res, restartPatchBody, err)
	}
	if res, err := inspector.ScaleWorkload(context.Background(), "c1", kc, "deployments", "app", "web", 3); err != nil || res.Replicas != 3 || !strings.Contains(scalePatchBody, `"replicas":3`) {
		t.Fatalf("ScaleWorkload = %#v body=%q err=%v", res, scalePatchBody, err)
	}
	if _, err := inspector.ScaleWorkload(context.Background(), "c1", kc, "daemonsets", "kube-system", "cilium", 2); !errors.Is(err, ErrInvalidWorkloadKind) {
		t.Fatalf("DaemonSet scale err = %v, want ErrInvalidWorkloadKind", err)
	}

	// NodeAction: drain cordons, evicts non-DaemonSet pods, counts PDB 429, and never deletes Node.
	drainRes, err := inspector.NodeAction(context.Background(), "c1", kc, "worker-0", "drain")
	if err != nil || !drainRes.Unschedulable || drainRes.Evicted != 1 || drainRes.PDBBlocked != 1 || deletedNode || !strings.Contains(nodePatchBody, `"unschedulable":true`) || len(evictedPods) != 1 {
		t.Fatalf("NodeAction drain = %#v deletedNode=%t evicted=%v patch=%q err=%v", drainRes, deletedNode, evictedPods, nodePatchBody, err)
	}
	if _, err := inspector.NodeAction(context.Background(), "c1", kc, "missing-node", "cordon"); !errors.Is(err, ErrResourceNotFound) {
		t.Fatalf("missing node cordon err = %v, want ErrResourceNotFound", err)
	}
}

func TestInspectorServicesEndpointsAndHealth(t *testing.T) {
	endpointsFail := false
	metricsFail := false
	serviceFetches := 0

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/services":
			serviceFetches++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "web", "namespace": "app", "creationTimestamp": "2026-12-29T00:00:00Z"},
						"spec": map[string]any{
							"type":        "LoadBalancer",
							"clusterIP":   "10.43.0.10",
							"externalIPs": []string{"192.168.1.220"},
							"ports": []map[string]any{
								{"name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080, "nodePort": 30080},
								{"name": "metrics", "protocol": "TCP", "port": 9090, "targetPort": "metrics"},
							},
						},
						"status": map[string]any{
							"loadBalancer": map[string]any{
								"ingress": []map[string]any{{"ip": "192.168.1.221"}, {"ip": "192.168.1.220"}},
							},
						},
					},
					{
						"metadata": map[string]any{"name": "ext-db", "namespace": "default"},
						"spec": map[string]any{
							"type":         "ExternalName",
							"externalName": "db.example.internal",
							"ports":        []map[string]any{{"port": 5432, "targetPort": 5432}},
						},
					},
				},
			})
		case "/api/v1/namespaces/app/services":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "web", "namespace": "app"},
					"spec":     map[string]any{"type": "ClusterIP", "clusterIP": "10.43.0.10"},
				}},
			})
		case "/api/v1/endpoints", "/api/v1/namespaces/app/endpoints":
			if endpointsFail {
				http.Error(w, "endpoints error", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "web", "namespace": "app"},
					"subsets": []map[string]any{
						{
							"addresses":         []map[string]any{{"ip": "10.42.0.5"}, {"ip": "10.42.0.6"}},
							"notReadyAddresses": []map[string]any{{"ip": "10.42.0.7"}, {"ip": "10.42.0.5"}},
						},
					},
				}},
			})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "n1", "labels": map[string]string{"node-role.kubernetes.io/control-plane": ""}},
						"spec":     map[string]any{"unschedulable": false},
						"status": map[string]any{
							"conditions": []map[string]any{{"type": "Ready", "status": "True"}},
							"capacity":   map[string]any{"cpu": "2", "memory": "4Gi"},
						},
					},
					{
						"metadata": map[string]any{"name": "n2"},
						"spec":     map[string]any{"unschedulable": true},
						"status": map[string]any{
							"conditions": []map[string]any{{"type": "Ready", "status": "False"}},
							"capacity":   map[string]any{"cpu": "2000m", "memory": "4Gi"},
						},
					},
				},
			})
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "p1", "namespace": "app"}, "spec": map[string]any{"nodeName": "n1", "containers": []map[string]any{{"name": "c"}}}, "status": map[string]any{"phase": "Running"}},
					{
						"metadata": map[string]any{"name": "p2", "namespace": "app"},
						"spec":     map[string]any{"containers": []map[string]any{{"name": "c"}}},
						"status": map[string]any{
							"phase":      "Pending",
							"conditions": []map[string]any{{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}},
						},
					},
					{"metadata": map[string]any{"name": "p3", "namespace": "app"}, "spec": map[string]any{"containers": []map[string]any{{"name": "c"}}}, "status": map[string]any{"phase": "Failed"}},
				},
			})
		case "/api/v1/events":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"namespace": "app"}, "type": "Warning", "reason": "FailedScheduling", "message": "0/2 nodes available", "count": 2},
					{"metadata": map[string]any{"namespace": "app"}, "type": "Normal", "reason": "Pulled", "message": "pulled", "count": 1},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/nodes":
			if metricsFail {
				http.Error(w, "metrics absent", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "n1"}, "usage": map[string]any{"cpu": "500m", "memory": "1Gi"}},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/pods":
			if metricsFail {
				http.Error(w, "metrics absent", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	inspector := NewInspector(30 * time.Second)

	svcs, err := inspector.ListServices(context.Background(), "c1", kc, "", false)
	if err != nil || !svcs.EndpointsAvailable || len(svcs.Services) != 2 || len(svcs.Namespaces) != 2 {
		t.Fatalf("ListServices = %#v err=%v", svcs, err)
	}
	web := svcs.Services[0]
	if web.Name != "web" || len(web.ExternalIPs) != 2 || len(web.Ports) != 2 || web.Ports[0].TargetPort != "8080" || web.Ports[1].TargetPort != "metrics" ||
		web.ReadyEndpoints == nil || *web.ReadyEndpoints != 2 || web.TotalEndpoints == nil || *web.TotalEndpoints != 3 {
		t.Fatalf("unexpected web service: %#v", web)
	}
	if svcs.Services[1].Name != "ext-db" || len(svcs.Services[1].ExternalIPs) != 1 || svcs.Services[1].ExternalIPs[0] != "db.example.internal" ||
		svcs.Services[1].ReadyEndpoints == nil || *svcs.Services[1].ReadyEndpoints != 0 {
		t.Fatalf("unexpected ext-db service: %#v", svcs.Services[1])
	}

	// Cache hit avoids second fetch; filtered request seeds namespaces from unfiltered cache.
	if _, err := inspector.ListServices(context.Background(), "c1", kc, "", false); err != nil || serviceFetches != 1 {
		t.Fatalf("expected service cache hit: fetches=%d err=%v", serviceFetches, err)
	}
	filtered, err := inspector.ListServices(context.Background(), "c1", kc, "app", false)
	if err != nil || len(filtered.Services) != 1 || len(filtered.Namespaces) != 2 {
		t.Fatalf("filtered ListServices = %#v err=%v", filtered, err)
	}

	// Endpoints failure degrades gracefully.
	endpointsFail = true
	degradedSvcs, err := inspector.ListServices(context.Background(), "c1", kc, "", true)
	if err != nil || degradedSvcs.EndpointsAvailable || degradedSvcs.Services[0].ReadyEndpoints != nil {
		t.Fatalf("expected endpoints graceful degradation: %#v err=%v", degradedSvcs, err)
	}

	// ClusterHealth aggregates nodes, unschedulable pending pods, warning events, and metrics.
	health, err := inspector.GetClusterHealth(context.Background(), "c1", kc, true)
	if err != nil || !health.APIReachable || health.NodesReady != 1 || health.NodesTotal != 2 || health.NodesCordoned != 1 ||
		health.PodsTotal != 3 || health.PodsRunning != 1 || health.PodsPending != 1 || health.PodsFailed != 1 ||
		health.UnschedulablePendingPods != 1 || !health.WarningEventsAvailable || health.WarningEvents != 1 ||
		!health.MetricsAvailable || health.CPUUsageMillicores == nil || *health.CPUUsageMillicores != 500 {
		t.Fatalf("GetClusterHealth = %#v err=%v", health, err)
	}

	// Metrics absence degrades without failing health.
	metricsFail = true
	noMetricsHealth, err := inspector.GetClusterHealth(context.Background(), "c1", kc, true)
	if err != nil || !noMetricsHealth.APIReachable || noMetricsHealth.MetricsAvailable || noMetricsHealth.CPUUsageMillicores != nil {
		t.Fatalf("expected metrics degradation in GetClusterHealth: %#v err=%v", noMetricsHealth, err)
	}

	// Unreachable API degrades cleanly in GetClusterHealth.
	srv.Close()
	downHealth, err := inspector.GetClusterHealth(context.Background(), "c1", kc, true)
	if err != nil || downHealth.APIReachable || downHealth.APIError == "" {
		t.Fatalf("expected API-down graceful degradation: %#v err=%v", downHealth, err)
	}
}

func TestParseKubeconfigClientReusesKeepAliveClient(t *testing.T) {
	prev := kubeconfigAllowLoopbackForTest
	kubeconfigAllowLoopbackForTest = true
	defer func() { kubeconfigAllowLoopbackForTest = prev }()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	s1, c1, t1, err := ParseKubeconfigClient(kc)
	if err != nil {
		t.Fatalf("first ParseKubeconfigClient: %v", err)
	}
	s2, c2, t2, err := ParseKubeconfigClient(kc)
	if err != nil {
		t.Fatalf("second ParseKubeconfigClient: %v", err)
	}
	if s1 != s2 || t1 != t2 || c1 != c2 {
		t.Fatalf("expected identical cached client pointer, got c1=%p c2=%p", c1, c2)
	}
	if tr, ok := c1.Transport.(*http.Transport); !ok || tr.DisableKeepAlives {
		t.Fatalf("expected keep-alive *http.Transport, got %#v", c1.Transport)
	}
}

func TestInspectorListLiveNodesParallelSkipsPodMetricsSingleflightAndNegativeCache(t *testing.T) {
	prev := kubeconfigAllowLoopbackForTest
	kubeconfigAllowLoopbackForTest = true
	defer func() { kubeconfigAllowLoopbackForTest = prev }()

	var (
		nodeHits       atomic.Int32
		podHits        atomic.Int32
		nodeMetricHits atomic.Int32
		podMetricHits  atomic.Int32
		failNodes      atomic.Bool
		allStarted     = make(chan struct{})
		startMu        sync.Mutex
		startedCount   int
	)
	recordParallelStart := func() {
		startMu.Lock()
		startedCount++
		if startedCount == 3 {
			close(allStarted)
		}
		startMu.Unlock()
		select {
		case <-allStarted:
		case <-time.After(2 * time.Second):
		}
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes":
			hit := nodeHits.Add(1)
			if failNodes.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if hit == 1 {
				recordParallelStart()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "server-0"},
						"status": map[string]any{
							"addresses":  []map[string]any{{"type": "InternalIP", "address": "10.0.0.1"}},
							"conditions": []map[string]any{{"type": "Ready", "status": "True"}},
						},
					},
				},
			})
		case "/api/v1/pods":
			if podHits.Add(1) == 1 {
				recordParallelStart()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"spec": map[string]any{"nodeName": "server-0"}},
					{"spec": map[string]any{"nodeName": "server-0"}},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/nodes":
			if nodeMetricHits.Add(1) == 1 {
				recordParallelStart()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "server-0"},
						"usage":    map[string]any{"cpu": "125m", "memory": "64Mi"},
					},
				},
			})
		case "/apis/metrics.k8s.io/v1beta1/pods":
			podMetricHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	now := time.Date(2027, 1, 2, 6, 0, 0, 0, time.UTC)
	inspector := NewInspector(15 * time.Second)
	inspector.now = func() time.Time { return now }
	kc := testKubeconfigFromServer(srv)

	// 4 concurrent callers coalesce into 1 parallel fetch (singleflight).
	var wg sync.WaitGroup
	errs := make([]error, 4)
	snaps := make([]LiveNodesSnapshot, 4)
	for idx := 0; idx < 4; idx++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			snaps[n], errs[n] = inspector.ListLiveNodes(context.Background(), "c-par", kc, false)
		}(idx)
	}
	wg.Wait()
	for idx := 0; idx < 4; idx++ {
		if errs[idx] != nil || len(snaps[idx].Nodes) != 1 || snaps[idx].Nodes[0].PodCount == nil || *snaps[idx].Nodes[0].PodCount != 2 {
			t.Fatalf("caller %d = %#v err=%v", idx, snaps[idx], errs[idx])
		}
	}
	select {
	case <-allStarted:
	default:
		t.Fatal("expected /nodes, /pods, and node metrics to run concurrently")
	}
	if nodeHits.Load() != 1 || podHits.Load() != 1 || nodeMetricHits.Load() != 1 {
		t.Fatalf("singleflight failed: nodeHits=%d podHits=%d nodeMetricHits=%d", nodeHits.Load(), podHits.Load(), nodeMetricHits.Load())
	}
	if podMetricHits.Load() != 0 {
		t.Fatalf("ListLiveNodes must not fetch unused pod metrics (got %d)", podMetricHits.Load())
	}

	// Expire positive cache and verify negative cache short-circuits repeated failures.
	now = now.Add(20 * time.Second)
	failNodes.Store(true)
	if _, err := inspector.ListLiveNodes(context.Background(), "c-par", kc, false); err == nil {
		t.Fatal("expected error when nodes API fails")
	}
	hitsAfterFail := nodeHits.Load()
	if _, err := inspector.ListLiveNodes(context.Background(), "c-par", kc, false); err == nil {
		t.Fatal("expected cached negative error")
	}
	if nodeHits.Load() != hitsAfterFail {
		t.Fatalf("negative cache missed: before=%d after=%d", hitsAfterFail, nodeHits.Load())
	}
	// forceRefresh bypasses negative cache.
	failNodes.Store(false)
	if snap, err := inspector.ListLiveNodes(context.Background(), "c-par", kc, true); err != nil || len(snap.Nodes) != 1 {
		t.Fatalf("forceRefresh should bypass negative cache, snap=%#v err=%v", snap, err)
	}
}

func TestInspectorSharedCacheAcrossReplicas(t *testing.T) {
	prev := kubeconfigAllowLoopbackForTest
	kubeconfigAllowLoopbackForTest = true
	defer func() { kubeconfigAllowLoopbackForTest = prev }()

	var nodeHits, podHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes":
			nodeHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "server-0"},
					"status": map[string]any{
						"addresses":  []map[string]any{{"type": "InternalIP", "address": "10.0.0.1"}},
						"conditions": []map[string]any{{"type": "Ready", "status": "True"}},
					},
				}},
			})
		case "/api/v1/pods":
			podHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "coredns-0", "namespace": "kube-system"},
					"spec":     map[string]any{"nodeName": "server-0", "containers": []map[string]any{{"name": "coredns"}}},
					"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"ready": true}}},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	shared := cache.NewMemoryStore()
	defer shared.Close()
	kc := testKubeconfigFromServer(srv)

	repA := NewInspector(15 * time.Second)
	repA.SetCache(shared)
	repB := NewInspector(15 * time.Second)
	repB.SetCache(shared)

	if _, err := repA.ListLiveNodes(context.Background(), "c-shared", kc, false); err != nil {
		t.Fatalf("repA ListLiveNodes: %v", err)
	}
	if _, err := repA.ListPods(context.Background(), "c-shared", kc, "", "", false); err != nil {
		t.Fatalf("repA ListPods: %v", err)
	}
	nodesBeforeB := nodeHits.Load()
	podsBeforeB := podHits.Load()

	// Replica B must hit shared cache with zero additional upstream HTTP requests.
	if snap, err := repB.ListLiveNodes(context.Background(), "c-shared", kc, false); err != nil || len(snap.Nodes) != 1 {
		t.Fatalf("repB ListLiveNodes = %#v err=%v", snap, err)
	}
	if snap, err := repB.ListPods(context.Background(), "c-shared", kc, "", "", false); err != nil || len(snap.Pods) != 1 {
		t.Fatalf("repB ListPods = %#v err=%v", snap, err)
	}
	if nodeHits.Load() != nodesBeforeB || podHits.Load() != podsBeforeB {
		t.Fatalf("replica B missed shared cache: nodeHits %d->%d podHits %d->%d", nodesBeforeB, nodeHits.Load(), podsBeforeB, podHits.Load())
	}
}

func TestInspectorSharedValkeyCacheIntegration(t *testing.T) {
	valkeyURL := os.Getenv("LATTICEVE_TEST_VALKEY_URL")
	if valkeyURL == "" {
		t.Skip("LATTICEVE_TEST_VALKEY_URL not set")
	}
	prev := kubeconfigAllowLoopbackForTest
	kubeconfigAllowLoopbackForTest = true
	defer func() { kubeconfigAllowLoopbackForTest = prev }()

	var nodeHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/nodes" {
			nodeHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "server-0"},
					"status": map[string]any{
						"addresses":  []map[string]any{{"type": "InternalIP", "address": "10.0.0.1"}},
						"conditions": []map[string]any{{"type": "Ready", "status": "True"}},
					},
				}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	prefix := fmt.Sprintf("lvetest-k3s-%d:", time.Now().UnixNano())
	sA, err := cache.NewValkeyStore(ctx, cache.ValkeyConfig{URL: valkeyURL, Prefix: prefix})
	if err != nil {
		t.Fatalf("NewValkeyStore sA: %v", err)
	}
	defer sA.Close()
	sB, err := cache.NewValkeyStore(ctx, cache.ValkeyConfig{URL: valkeyURL, Prefix: prefix})
	if err != nil {
		t.Fatalf("NewValkeyStore sB: %v", err)
	}
	defer sB.Close()

	inspA := NewInspector(30 * time.Second)
	inspA.SetCache(sA)
	inspB := NewInspector(30 * time.Second)
	inspB.SetCache(sB)
	kc := testKubeconfigFromServer(srv)

	snapA, err := inspA.ListLiveNodes(ctx, "c-valkey-ha", kc, false)
	if err != nil || len(snapA.Nodes) != 1 {
		t.Fatalf("inspA ListLiveNodes = (%#v, %v)", snapA, err)
	}
	if nodeHits.Load() != 1 {
		t.Fatalf("expected 1 upstream /api/v1/nodes hit after inspA, got %d", nodeHits.Load())
	}
	snapB, err := inspB.ListLiveNodes(ctx, "c-valkey-ha", kc, false)
	if err != nil || len(snapB.Nodes) != 1 || snapB.Nodes[0].Name != "server-0" {
		t.Fatalf("inspB ListLiveNodes = (%#v, %v)", snapB, err)
	}
	if nodeHits.Load() != 1 {
		t.Fatalf("expected inspB to hit shared Valkey cache (still 1 hit), got %d", nodeHits.Load())
	}
}
