package k3s

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseKubeconfigClient(t *testing.T) {
	kc := `apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://10.20.0.10:6443
  name: default
users:
- name: default
  user:
    token: test-token-123
`
	server, client, token, err := ParseKubeconfigClient(kc)
	if err != nil {
		t.Fatal(err)
	}
	if server != "https://10.20.0.10:6443" || client == nil || token != "test-token-123" {
		t.Fatalf("unexpected kubeconfig parse: server=%q token=%q", server, token)
	}
}

func TestValidateKubeconfigForCluster(t *testing.T) {
	allowed := []string{"10.20.0.10"}
	kc := "server: https://10.20.0.10:6443"
	got, err := ValidateKubeconfigForCluster(kc, allowed)
	if err != nil || got != "https://10.20.0.10:6443" {
		t.Fatalf("valid kubeconfig = %q, %v", got, err)
	}
	localhost := "server: https://127.0.0.1:6443"
	got, err = ValidateKubeconfigForCluster(localhost, allowed)
	if err != nil || got != "https://10.20.0.10:6443" {
		t.Fatalf("localhost kubeconfig = %q, %v", got, err)
	}
	if _, err := ValidateKubeconfigForCluster("server: https://10.20.0.99:6443", allowed); err == nil {
		t.Fatal("accepted kubeconfig for a non-cluster server")
	}
	if _, err := ValidateKubeconfigForCluster("server: https://127.0.0.1:6443", nil); err == nil {
		t.Fatal("accepted localhost kubeconfig without a cluster server IP")
	}
	if _, err := ValidateKubeconfigForCluster("server: http://10.20.0.10:6443", allowed); err == nil {
		t.Fatal("accepted non-HTTPS kubeconfig server")
	}
	if _, err := ValidateKubeconfigForCluster("server: https://10.20.0.10:6443\ncertificate-authority-data: not-base64", allowed); err == nil {
		t.Fatal("accepted malformed CA data")
	}
}

func TestEvaluateAutoscale(t *testing.T) {
	now := time.Unix(5000, 0)
	base := AutoscaleClusterState{
		ID: "c1", State: "ready", DesiredGeneration: 2, ObservedGeneration: 2,
		WorkerCount: 2, AutoscaleEnabled: true, MinWorkers: 1, MaxWorkers: 4,
		ScaleUpCPUPercent: 80, ScaleDownCPUPercent: 25, CooldownSeconds: 300,
		AllNodesRunning: true,
	}

	// Unschedulable pending pods trigger scale up.
	if next, _, ok := EvaluateAutoscale(base, 3, now); !ok || next != 3 {
		t.Fatalf("pending pods scale up = (%d, %t), want (3, true)", next, ok)
	}

	// High worker CPU triggers scale up.
	hi := base
	hi.HasWorkerMetrics = true
	hi.AvgWorkerCPUPercent = 85
	if next, _, ok := EvaluateAutoscale(hi, 0, now); !ok || next != 3 {
		t.Fatalf("high CPU scale up = (%d, %t), want (3, true)", next, ok)
	}

	// Low worker CPU triggers scale down when no pending pods.
	lo := base
	lo.HasWorkerMetrics = true
	lo.AvgWorkerCPUPercent = 10
	if next, _, ok := EvaluateAutoscale(lo, 0, now); !ok || next != 1 {
		t.Fatalf("low CPU scale down = (%d, %t), want (1, true)", next, ok)
	}

	// Cooldown blocks scaling.
	recent := now.Add(-30 * time.Second)
	lo.LastScaledAt = &recent
	if _, _, ok := EvaluateAutoscale(lo, 2, now); ok {
		t.Fatal("expected cooldown to block scaling")
	}

	// Reconciler integration with injected pending pod probe.
	store := &fakeK3sAutoscaleStore{
		baseStore: &noopK3sStore{},
		clusters:  []AutoscaleClusterState{base},
	}
	rec, err := NewReconciler(store.baseStore)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetAutoscaleStore(store)
	rec.pendingPodsFn = func(context.Context, string) (int, error) { return 1, nil }
	base.KubeconfigYAML = "server: https://10.0.0.1:6443"
	store.clusters[0] = base
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.appliedWorkers != 3 {
		t.Fatalf("appliedWorkers = %d, want 3", store.appliedWorkers)
	}

	// A pending-pod probe error must not be treated as zero pending pods and
	// trigger a scale-down from stale low CPU metrics.
	loState := base
	loState.HasWorkerMetrics = true
	loState.AvgWorkerCPUPercent = 10
	loState.WorkerCount = 2
	loState.KubeconfigYAML = "server: https://10.0.0.1:6443"
	store = &fakeK3sAutoscaleStore{baseStore: &noopK3sStore{}, clusters: []AutoscaleClusterState{loState}}
	rec.SetAutoscaleStore(store)
	rec.pendingPodsFn = func(context.Context, string) (int, error) { return 0, errors.New("probe failed") }
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.appliedWorkers != 0 {
		t.Fatalf("appliedWorkers = %d on probe failure, want no scale decision", store.appliedWorkers)
	}
}

type noopK3sStore struct{}

func (noopK3sStore) ListK3sClustersToReconcile(context.Context) ([]ClusterState, error) {
	return nil, nil
}
func (noopK3sStore) ProvisionK3sNode(context.Context, string, string, int) (NodeState, error) {
	return NodeState{}, nil
}
func (noopK3sStore) StartK3sNodeVM(context.Context, string) error      { return nil }
func (noopK3sStore) DeleteK3sNode(context.Context, string) error       { return nil }
func (noopK3sStore) SyncK3sClusterState(context.Context, string) error { return nil }

type fakeK3sAutoscaleStore struct {
	baseStore      *noopK3sStore
	clusters       []AutoscaleClusterState
	appliedWorkers int
}

func (f *fakeK3sAutoscaleStore) ListK3sClustersForAutoscaling(context.Context) ([]AutoscaleClusterState, error) {
	return f.clusters, nil
}
func (f *fakeK3sAutoscaleStore) ApplyK3sAutoscaleDecision(_ context.Context, _ string, newWorkerCount int, _ string) error {
	f.appliedWorkers = newWorkerCount
	return nil
}

func TestParseKubeconfigClientBlocksRedirectsAndLoopback(t *testing.T) {
	secretTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("SECRET_METADATA"))
	}))
	defer secretTarget.Close()

	maliciousAPI := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secretTarget.URL, http.StatusFound)
	}))
	defer maliciousAPI.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: maliciousAPI.Certificate().Raw})
	kc := fmt.Sprintf("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: %s\n    server: %s\n  name: default\nusers:\n- name: default\n  user:\n    token: test-tok\n",
		base64.StdEncoding.EncodeToString(caPEM), maliciousAPI.URL)

	insp := NewInspector(5 * time.Second)
	if resp, err := insp.GetPodLogs(context.Background(), "c-redir", kc, "default", "web", PodLogsOptions{TailLines: 100}); err == nil || strings.Contains(resp.Logs, "SECRET_METADATA") {
		t.Fatalf("GetPodLogs followed redirect: resp=%+v err=%v", resp, err)
	}

	// Verify loopback is blocked when production dial guard is active.
	prev := kubeconfigAllowLoopbackForTest
	kubeconfigAllowLoopbackForTest = false
	defer func() { kubeconfigAllowLoopbackForTest = prev }()
	_, client, _, err := ParseKubeconfigClient(kc)
	if err != nil {
		t.Fatalf("ParseKubeconfigClient: %v", err)
	}
	if _, err := client.Get(maliciousAPI.URL + "/version"); err == nil {
		t.Fatal("expected ParseKubeconfigClient to block loopback when test override is disabled")
	}
}
