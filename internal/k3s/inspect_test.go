package k3s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
	var seenPaths []string
	var seenQueries []string
	var unfilteredPodHits atomic.Int32
	var failPods atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.URL.Path)
		seenQueries = append(seenQueries, r.URL.RawQuery)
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
	for idx, p := range seenPaths {
		if p == "/api/v1/namespaces/app-ns/pods" && strings.Contains(seenQueries[idx], "fieldSelector=spec.nodeName%3Dworker-1") {
			foundFilteredPath = true
		}
	}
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
