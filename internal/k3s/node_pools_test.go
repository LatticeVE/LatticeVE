package k3s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestNodePoolValidationAndFormatting(t *testing.T) {
	if !ValidNodePoolName("gpu-pool") || !ValidNodePoolName("a") {
		t.Fatal("expected valid node pool names")
	}
	if ValidNodePoolName("GPU_Pool") || ValidNodePoolName("-bad") || ValidNodePoolName("") {
		t.Fatal("expected invalid node pool names to be rejected")
	}

	if err := ValidateNodeLabels(map[string]string{"latticeve.io/tier": "gpu", "env": "prod"}); err != nil {
		t.Fatalf("unexpected label validation error: %v", err)
	}
	if err := ValidateNodeLabels(map[string]string{"bad key": "v"}); err == nil {
		t.Fatal("expected invalid label key error")
	}
	if err := ValidateNodePoolLabels(map[string]string{NodePoolLabelKey: "user"}); err == nil {
		t.Fatal("expected managed node pool label key to be rejected")
	}
	tooMany := map[string]string{}
	for i := 0; i < 32; i++ {
		tooMany[fmt.Sprintf("label-%d", i)] = "v"
	}
	if err := ValidateNodePoolLabels(tooMany); err == nil {
		t.Fatal("expected 32 custom labels to exceed pool limit after reserving managed label")
	}
	delete(tooMany, "label-31")
	if err := ValidateNodePoolLabels(tooMany); err != nil {
		t.Fatalf("expected 31 custom labels to be accepted: %v", err)
	}

	taints := []catalog.K3sNodeTaint{
		{Key: "nvidia.com/gpu", Value: "true", Effect: "NoSchedule"},
		{Key: "dedicated", Effect: "NoExecute"},
	}
	if err := ValidateNodeTaints(taints); err != nil {
		t.Fatalf("unexpected taint validation error: %v", err)
	}
	if err := ValidateNodeTaints([]catalog.K3sNodeTaint{{Key: "x", Effect: "NoSchedule"}, {Key: "x", Effect: "NoSchedule"}}); err == nil {
		t.Fatal("expected duplicate taint rejection")
	}
	formatted := FormatNodeTaints(taints)
	if len(formatted) != 2 || formatted[0] != "dedicated:NoExecute" || formatted[1] != "nvidia.com/gpu=true:NoSchedule" {
		t.Fatalf("unexpected formatted taints: %v", formatted)
	}

	eff := EffectivePoolLabels("gpu-pool", map[string]string{"tier": "ml"})
	if eff[NodePoolLabelKey] != "gpu-pool" || eff["tier"] != "ml" {
		t.Fatalf("unexpected effective labels: %v", eff)
	}
}

func TestRenderCloudInitIncludesLabelsAndTaints(t *testing.T) {
	raw, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName: "prod",
		NodeName:    "k3s-prod-gpu-0",
		Role:        "agent",
		CNI:         "cilium",
		K3sVersion:  "v1.32.1+k3s1",
		ServerURL:   "https://10.0.0.10:6443",
		JoinToken:   "secret-token",
		NodeIP:      "10.0.0.20",
		NodeLabels:  EffectivePoolLabels("gpu", map[string]string{"workload": "ml"}),
		NodeTaints:  FormatNodeTaints([]catalog.K3sNodeTaint{{Key: "nvidia.com/gpu", Value: "true", Effect: "NoSchedule"}}),
	})
	if err != nil {
		t.Fatalf("RenderCloudInitUserData: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"node-label:",
		`"latticeve.io/node-pool=gpu"`,
		`"workload=ml"`,
		"node-taint:",
		`"nvidia.com/gpu=true:NoSchedule"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("cloud-init missing %s:\n%s", want, text)
		}
	}
}

type fakePoolReconcileStore struct {
	fakeReplaceReconcileStore
	poolProvisioned []struct {
		poolID  string
		ordinal int
	}
}

func (f *fakePoolReconcileStore) ProvisionK3sPoolNode(_ context.Context, clusterID, poolID string, ordinal int) (NodeState, error) {
	f.poolProvisioned = append(f.poolProvisioned, struct {
		poolID  string
		ordinal int
	}{poolID, ordinal})
	n := NodeState{
		ID:         "pool-node-" + string(rune('a'+len(f.poolProvisioned))),
		ClusterID:  clusterID,
		NodePoolID: poolID,
		Role:       "agent",
		Ordinal:    ordinal,
		VMID:       "vm-pool",
		VMState:    "running",
		NodeName:   "k3s-prod-gpu-new",
		NodeIP:     "10.0.0.30",
		K3sVersion: f.cluster.K3sVersion,
		State:      "ready",
	}
	f.cluster.Nodes = append(f.cluster.Nodes, n)
	return n, nil
}

func TestReconcileNodePoolScaleReplaceAndDelete(t *testing.T) {
	store := &fakePoolReconcileStore{
		fakeReplaceReconcileStore: fakeReplaceReconcileStore{
			cluster: ClusterState{
				ID:                "c1",
				Name:              "prod",
				K3sVersion:        "v1.32.1+k3s1",
				ControlPlaneCount: 1,
				WorkerCount:       0,
				State:             "reconciling",
				KubeconfigYAML:    "fake",
				Nodes: []NodeState{
					{ID: "srv-0", ClusterID: "c1", Role: "server", Ordinal: 0, VMState: "running", NodeName: "srv-0", NodeIP: "10.0.0.10", K3sVersion: "v1.32.1+k3s1", State: "ready"},
				},
				NodePools: []NodePoolState{
					{ID: "pool-gpu", ClusterID: "c1", Name: "gpu", Architecture: "amd64", DesiredCount: 2, State: "reconciling"},
				},
			},
		},
	}
	probe := &fakeProbeClient{ready: true}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(probe)

	// Scale up from 0 -> 2.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.poolProvisioned) != 2 || store.poolProvisioned[0].ordinal != 0 || store.poolProvisioned[1].ordinal != 1 {
		t.Fatalf("expected pool scale up ordinals 0,1, got %+v", store.poolProvisioned)
	}

	// Mark first pool node for replacement -> surges ordinal 2 first, then deletes old node.
	store.cluster.Nodes[1].ReplaceRequested = true
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.poolProvisioned) != 3 || store.poolProvisioned[2].ordinal != 2 || len(store.deleted) != 0 {
		t.Fatalf("expected surge ordinal 2 before delete, prov=%+v deleted=%+v", store.poolProvisioned, store.deleted)
	}
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.deleted) != 1 || store.deleted[0] != store.cluster.Nodes[1].ID {
		t.Fatalf("expected old pool node deleted, got %+v", store.deleted)
	}

	// Delete pool -> drains/deletes remaining active nodes one per tick.
	store.cluster.NodePools[0].State = "deleting"
	store.cluster.Nodes[1].State = "deleted"
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.deleted) != 2 {
		t.Fatalf("expected pool delete to remove one node per tick, got %+v", store.deleted)
	}
}

type failingLabelProbeClient struct {
	fakeProbeClient
	err error
}

func (f *failingLabelProbeClient) EnsureNodeLabelsAndTaints(context.Context, string, string, string, map[string]string, []catalog.K3sNodeTaint) error {
	return f.err
}

func TestReconcileNodePoolLabelErrorDoesNotBlockScaling(t *testing.T) {
	store := &fakePoolReconcileStore{
		fakeReplaceReconcileStore: fakeReplaceReconcileStore{
			cluster: ClusterState{
				ID:                "c1",
				Name:              "prod",
				K3sVersion:        "v1.32.1+k3s1",
				ControlPlaneCount: 1,
				WorkerCount:       0,
				State:             "reconciling",
				KubeconfigYAML:    "fake",
				Nodes: []NodeState{
					{ID: "srv-0", ClusterID: "c1", Role: "server", Ordinal: 0, VMState: "running", NodeName: "srv-0", NodeIP: "10.0.0.10", K3sVersion: "v1.32.1+k3s1", State: "ready"},
					{ID: "pool-0", ClusterID: "c1", NodePoolID: "pool-gpu", Role: "agent", Ordinal: 0, VMState: "running", NodeName: "pool-0", NodeIP: "10.0.0.20", K3sVersion: "v1.32.1+k3s1", State: "ready"},
				},
				NodePools: []NodePoolState{
					{ID: "pool-gpu", ClusterID: "c1", Name: "gpu", Architecture: "amd64", DesiredCount: 2, State: "reconciling"},
				},
			},
		},
	}
	wantErr := errors.New("k8s api patch failed")
	probe := &failingLabelProbeClient{fakeProbeClient: fakeProbeClient{ready: true}, err: wantErr}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(probe)

	err = rec.ReconcileOnce(context.Background())
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected label/taint error %v, got %v", wantErr, err)
	}
	if len(store.poolProvisioned) != 1 || store.poolProvisioned[0].ordinal != 1 {
		t.Fatalf("expected pool to still scale up ordinal 1 despite label error, got %+v", store.poolProvisioned)
	}
}

func TestEnsureNodeLabelsAndTaintsRemovesStaleManagedMetadata(t *testing.T) {
	prev := kubeconfigAllowLoopbackForTest
	kubeconfigAllowLoopbackForTest = true
	defer func() { kubeconfigAllowLoopbackForTest = prev }()

	var gotPatch map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "k3s-gpu-0"},
					"status": map[string]any{
						"addresses":  []map[string]any{{"type": "InternalIP", "address": "10.0.0.30"}},
						"conditions": []map[string]any{{"type": "Ready", "status": "True"}},
					},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes/k3s-gpu-0":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"labels": map[string]string{
						"existing":               "yes",
						"latticeve.io/node-pool": "old-pool",
						"old-label":              "stale",
					},
					"annotations": map[string]string{
						"latticeve.io/managed-labels": `["latticeve.io/node-pool","old-label"]`,
						"latticeve.io/managed-taints": `["old-taint\u0000NoSchedule"]`,
					},
				},
				"spec": map[string]any{
					"taints": []map[string]string{
						{"key": "node.cilium.io/agent-not-ready", "effect": "NoExecute"},
						{"key": "old-taint", "effect": "NoSchedule"},
					},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/nodes/k3s-gpu-0":
			_ = json.NewDecoder(r.Body).Decode(&gotPatch)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	caPEM := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	kc := "apiVersion: v1\nclusters:\n- cluster:\n    server: " + srv.URL + "\n    certificate-authority-data: " + caPEM + "\nusers:\n- user:\n    token: test\n"

	err := (HTTPUpgradeClient{}).EnsureNodeLabelsAndTaints(
		context.Background(), kc, "10.0.0.30", "k3s-gpu-0",
		map[string]string{"latticeve.io/node-pool": "new-pool"},
		[]catalog.K3sNodeTaint{{Key: "new-taint", Value: "v", Effect: "NoSchedule"}},
	)
	if err != nil {
		t.Fatalf("EnsureNodeLabelsAndTaints: %v", err)
	}
	metadata := gotPatch["metadata"].(map[string]any)
	labelsPatch := metadata["labels"].(map[string]any)
	if labelsPatch["latticeve.io/node-pool"] != "new-pool" {
		t.Fatalf("new pool label not patched: %+v", labelsPatch)
	}
	if _, ok := labelsPatch["old-label"]; !ok || labelsPatch["old-label"] != nil {
		t.Fatalf("stale managed label was not removed: %+v", labelsPatch)
	}
	if _, ok := labelsPatch["existing"]; ok {
		t.Fatalf("unmanaged label should be preserved, got patch: %+v", labelsPatch)
	}
	annotations := metadata["annotations"].(map[string]any)
	if annotations["latticeve.io/managed-labels"] != `["latticeve.io/node-pool"]` {
		t.Fatalf("managed labels annotation = %v", annotations["latticeve.io/managed-labels"])
	}
	taints := gotPatch["spec"].(map[string]any)["taints"].([]any)
	if len(taints) != 2 {
		t.Fatalf("expected system taint plus new pool taint, got %+v", taints)
	}
	for _, raw := range taints {
		taint := raw.(map[string]any)
		if taint["key"] == "old-taint" {
			t.Fatalf("stale managed taint was not removed: %+v", taints)
		}
	}
}

func TestEnsureNodeLabelsAndTaintsDiffsOnlyWhenNeeded(t *testing.T) {
	prev := kubeconfigAllowLoopbackForTest
	kubeconfigAllowLoopbackForTest = true
	defer func() { kubeconfigAllowLoopbackForTest = prev }()

	var patchCount int
	var gotPatch map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "k3s-gpu-0"},
					"status": map[string]any{
						"addresses":  []map[string]any{{"type": "InternalIP", "address": "10.0.0.30"}},
						"conditions": []map[string]any{{"type": "Ready", "status": "True"}},
					},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes/k3s-gpu-0":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"labels": map[string]string{"existing": "yes"}},
				"spec": map[string]any{
					"taints": []map[string]string{{"key": "node.cilium.io/agent-not-ready", "effect": "NoExecute"}},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/nodes/k3s-gpu-0":
			patchCount++
			_ = json.NewDecoder(r.Body).Decode(&gotPatch)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	caPEM := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	kc := "apiVersion: v1\nclusters:\n- cluster:\n    server: " + srv.URL + "\n    certificate-authority-data: " + caPEM + "\nusers:\n- user:\n    token: test\n"

	err := (HTTPUpgradeClient{}).EnsureNodeLabelsAndTaints(
		context.Background(), kc, "10.0.0.30", "k3s-gpu-0",
		map[string]string{"latticeve.io/node-pool": "gpu"},
		[]catalog.K3sNodeTaint{{Key: "nvidia.com/gpu", Value: "true", Effect: "NoSchedule"}},
	)
	if err != nil {
		t.Fatalf("EnsureNodeLabelsAndTaints: %v", err)
	}
	if patchCount != 1 {
		t.Fatalf("expected 1 PATCH, got %d", patchCount)
	}
	spec := gotPatch["spec"].(map[string]any)
	taints := spec["taints"].([]any)
	if len(taints) != 2 {
		t.Fatalf("expected existing system taint preserved alongside pool taint, got %+v", taints)
	}
}
