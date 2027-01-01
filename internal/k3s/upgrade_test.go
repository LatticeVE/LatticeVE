package k3s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testKubeconfigFromServer(srv *httptest.Server) string {
	caDER := srv.Certificate().Raw
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: default
  cluster:
    certificate-authority-data: %s
    server: %s
users:
- name: default
  user:
    token: test-token
`, base64.StdEncoding.EncodeToString(caPEM), srv.URL)
}

func TestHTTPUpgradeClientReadinessAndPDBDrain(t *testing.T) {
	cordoned := false
	deletedNode := false
	evictionAttempts := 0
	podRemaining := true

	readyStatus := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			w.WriteHeader(readyStatus)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			if deletedNode {
				_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "node-1"},
						"status": map[string]any{
							"addresses":  []map[string]string{{"type": "InternalIP", "address": "10.20.0.10"}},
							"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
							"nodeInfo":   map[string]string{"kubeletVersion": "v1.32.2+k3s1"},
						},
					},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/nodes/node-1":
			cordoned = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/pods":
			items := []map[string]any{
				{
					"metadata": map[string]any{
						"name":            "cilium-ds",
						"namespace":       "kube-system",
						"ownerReferences": []map[string]string{{"kind": "DaemonSet"}},
					},
					"status": map[string]string{"phase": "Running"},
				},
			}
			if podRemaining {
				items = append(items, map[string]any{
					"metadata": map[string]any{"name": "web-0", "namespace": "default"},
					"status":   map[string]string{"phase": "Running"},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/default/pods/web-0/eviction":
			evictionAttempts++
			if evictionAttempts == 1 {
				// Simulate PodDisruptionBudget rejecting eviction on first attempt.
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			podRemaining = false
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/nodes/node-1":
			deletedNode = true
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	client := HTTPUpgradeClient{}

	ready, err := client.IsNodeReadyAtVersion(context.Background(), kc, "10.20.0.10", "node-1", "v1.32.2+k3s1")
	if err != nil || !ready {
		t.Fatalf("IsNodeReadyAtVersion = %t, %v", ready, err)
	}
	readyOld, err := client.IsNodeReadyAtVersion(context.Background(), kc, "10.20.0.10", "node-1", "v1.33.0+k3s1")
	if err != nil || readyOld {
		t.Fatalf("expected false for mismatched version, got %t, %v", readyOld, err)
	}

	// Pass 1: PDB returns 429 -> drained=false, node NOT deleted.
	drained, err := client.CordonAndDrainNode(context.Background(), kc, "10.20.0.10", "node-1")
	if err != nil || drained || !cordoned || deletedNode {
		t.Fatalf("pass 1: drained=%t err=%v cordoned=%t deleted=%t", drained, err, cordoned, deletedNode)
	}
	// Pass 2: eviction accepted (201), wait one tick for pod termination -> drained=false, node NOT deleted.
	drained, err = client.CordonAndDrainNode(context.Background(), kc, "10.20.0.10", "node-1")
	if err != nil || drained || deletedNode {
		t.Fatalf("pass 2: drained=%t err=%v deleted=%t", drained, err, deletedNode)
	}
	// Pass 3: only DaemonSet pod remains -> deletes node and reports drained.
	drained, err = client.CordonAndDrainNode(context.Background(), kc, "10.20.0.10", "node-1")
	if err != nil || !drained || !deletedNode {
		t.Fatalf("pass 3: drained=%t err=%v deleted=%t", drained, err, deletedNode)
	}
	// Pass 4: node is gone from /api/v1/nodes -> drained=true.
	drained, err = client.CordonAndDrainNode(context.Background(), kc, "10.20.0.10", "node-1")
	if err != nil || !drained {
		t.Fatalf("pass 4: drained=%t err=%v", drained, err)
	}

	apiOK, err := client.IsServerAPIReady(context.Background(), kc, "")
	if err != nil || !apiOK {
		t.Fatalf("IsServerAPIReady 200 = %t, %v", apiOK, err)
	}
	readyStatus = http.StatusServiceUnavailable
	apiOK, err = client.IsServerAPIReady(context.Background(), kc, "")
	if err != nil || apiOK {
		t.Fatalf("IsServerAPIReady 503 = %t, %v", apiOK, err)
	}
}

type fakeUpgradeClient struct {
	readyVersions  map[string]string
	drainWait      map[string]int
	cordoned       []string
	serverReady    map[string]bool
	checkedServers []string
}

func (f *fakeUpgradeClient) IsNodeReadyAtVersion(_ context.Context, _, _, nodeName, wantVersion string) (bool, error) {
	return f.readyVersions[nodeName] == wantVersion, nil
}

func (f *fakeUpgradeClient) CordonAndDrainNode(_ context.Context, _, _, nodeName string) (bool, error) {
	f.cordoned = append(f.cordoned, nodeName)
	if f.drainWait[nodeName] > 0 {
		f.drainWait[nodeName]--
		return false, nil
	}
	return true, nil
}

func (f *fakeUpgradeClient) IsServerAPIReady(_ context.Context, _, serverIP string) (bool, error) {
	f.checkedServers = append(f.checkedServers, serverIP)
	if f.serverReady == nil {
		return true, nil
	}
	return f.serverReady[serverIP], nil
}

type rollingStore struct {
	cluster ClusterState
	nextID  int
}

func (s *rollingStore) ListK3sClustersToReconcile(context.Context) ([]ClusterState, error) {
	return []ClusterState{s.cluster}, nil
}

func (s *rollingStore) ProvisionK3sNode(_ context.Context, clusterID, role string, ordinal int) (NodeState, error) {
	s.nextID++
	n := NodeState{
		ID:         fmt.Sprintf("n-%s-%d", role, s.nextID),
		ClusterID:  clusterID,
		Role:       role,
		Ordinal:    ordinal,
		NodeName:   fmt.Sprintf("%s-%d", role, ordinal),
		NodeIP:     fmt.Sprintf("10.20.0.%d", 10+s.nextID),
		VMState:    "running",
		K3sVersion: s.cluster.K3sVersion,
		State:      "ready",
	}
	s.cluster.Nodes = append(s.cluster.Nodes, n)
	return n, nil
}

func (s *rollingStore) StartK3sNodeVM(context.Context, string) error { return nil }

func (s *rollingStore) DeleteK3sNode(_ context.Context, nodeID string) error {
	for i := range s.cluster.Nodes {
		if s.cluster.Nodes[i].ID == nodeID {
			s.cluster.Nodes[i].State = "deleted"
		}
	}
	return nil
}

func (s *rollingStore) SyncK3sClusterState(context.Context, string) error {
	active := 0
	outdated := false
	for _, n := range s.cluster.Nodes {
		if n.State == "deleted" {
			continue
		}
		active++
		if n.K3sVersion != s.cluster.K3sVersion {
			outdated = true
		}
	}
	if !outdated && active == s.cluster.ControlPlaneCount+s.cluster.WorkerCount {
		s.cluster.State = "ready"
	}
	return nil
}

func TestZeroDowntimeSurgeRollingUpgrade(t *testing.T) {
	store := &rollingStore{
		cluster: ClusterState{
			ID:                "c1",
			K3sVersion:        "v1.32.2+k3s1",
			ControlPlaneCount: 3,
			WorkerCount:       2,
			State:             "upgrading",
			KubeconfigYAML:    "server: https://10.0.0.1:6443",
			Nodes: []NodeState{
				{ID: "s0", Role: "server", Ordinal: 0, NodeName: "server-0", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "s1", Role: "server", Ordinal: 1, NodeName: "server-1", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "s2", Role: "server", Ordinal: 2, NodeName: "server-2", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "a0", Role: "agent", Ordinal: 0, NodeName: "agent-0", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "a1", Role: "agent", Ordinal: 1, NodeName: "agent-1", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
			},
		},
	}
	up := &fakeUpgradeClient{
		readyVersions: map[string]string{},
		drainWait:     map[string]int{"server-0": 1},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(up)

	for tick := 0; tick < 20 && store.cluster.State != "ready"; tick++ {
		if err := rec.ReconcileOnce(context.Background()); err != nil {
			t.Fatalf("tick %d: %v", tick, err)
		}
		// Mark any newly surged nodes Ready at target version for next tick,
		// and assert workers never start upgrading while any server is still outdated.
		outdatedServers := 0
		activeAgents := 0
		for _, n := range store.cluster.Nodes {
			if n.State == "deleted" {
				continue
			}
			if n.K3sVersion == "v1.32.2+k3s1" {
				up.readyVersions[n.NodeName] = "v1.32.2+k3s1"
			}
			if n.Role == "server" && n.K3sVersion != "v1.32.2+k3s1" {
				outdatedServers++
			}
			if n.Role == "agent" {
				activeAgents++
			}
		}
		if outdatedServers > 0 && activeAgents > 2 {
			t.Fatalf("tick %d: surged worker before control-plane upgrade finished", tick)
		}
	}

	if store.cluster.State != "ready" {
		t.Fatalf("cluster did not finish upgrading: state=%s nodes=%#v", store.cluster.State, store.cluster.Nodes)
	}
	if !strings.Contains(strings.Join(up.cordoned, ","), "server-0") || !strings.Contains(strings.Join(up.cordoned, ","), "agent-1") {
		t.Fatalf("expected all old nodes to be cordoned/drained, got %v", up.cordoned)
	}
}

func TestUpgradeRequiresKubeconfigBeforeDeletingNodes(t *testing.T) {
	store := &rollingStore{
		cluster: ClusterState{
			ID:                "c-no-kubeconfig",
			K3sVersion:        "v1.32.2+k3s1",
			ControlPlaneCount: 1,
			State:             "upgrading",
			Nodes: []NodeState{
				{ID: "s0", Role: "server", Ordinal: 0, NodeName: "server-0", NodeIP: "10.20.0.1", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
			},
		},
	}
	up := &fakeUpgradeClient{readyVersions: map[string]string{}}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(up)

	if err := rec.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("expected rolling upgrade without kubeconfig to fail safely")
	}
	if store.cluster.Nodes[0].State == "deleted" {
		t.Fatal("node was deleted without kubeconfig verification")
	}
	if len(up.cordoned) != 0 {
		t.Fatalf("unexpected cordon/drain calls: %v", up.cordoned)
	}
}

func TestUpgradeScaleDownWithVersionBumpCompletes(t *testing.T) {
	store := &rollingStore{
		cluster: ClusterState{
			ID:                "c-scale-upgrade",
			K3sVersion:        "v1.32.2+k3s1",
			ControlPlaneCount: 1,
			WorkerCount:       1,
			State:             "upgrading",
			KubeconfigYAML:    "server: https://10.20.0.1:6443",
			Nodes: []NodeState{
				{ID: "s0", Role: "server", Ordinal: 0, NodeName: "server-0", NodeIP: "10.20.0.1", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "s1", Role: "server", Ordinal: 1, NodeName: "server-1", NodeIP: "10.20.0.2", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "s2", Role: "server", Ordinal: 2, NodeName: "server-2", NodeIP: "10.20.0.3", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "a0", Role: "agent", Ordinal: 0, NodeName: "agent-0", NodeIP: "10.20.0.4", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "a1", Role: "agent", Ordinal: 1, NodeName: "agent-1", NodeIP: "10.20.0.5", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
			},
		},
	}
	up := &fakeUpgradeClient{readyVersions: map[string]string{}}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(up)

	for tick := 0; tick < 40 && store.cluster.State != "ready"; tick++ {
		if err := rec.ReconcileOnce(context.Background()); err != nil {
			t.Fatalf("tick %d: %v", tick, err)
		}
		for _, node := range store.cluster.Nodes {
			if node.State == "deleted" {
				continue
			}
			if node.K3sVersion == store.cluster.K3sVersion {
				up.readyVersions[node.NodeName] = node.K3sVersion
			}
		}
	}
	if store.cluster.State != "ready" {
		t.Fatalf("cluster did not finish scale-down upgrade: state=%s nodes=%#v", store.cluster.State, store.cluster.Nodes)
	}
	activeServers, activeAgents := 0, 0
	for _, node := range store.cluster.Nodes {
		if node.State == "deleted" {
			continue
		}
		if node.K3sVersion != store.cluster.K3sVersion {
			t.Fatalf("outdated node remains after upgrade: %#v", node)
		}
		if node.Role == "server" {
			activeServers++
		} else {
			activeAgents++
		}
	}
	if activeServers != 1 || activeAgents != 1 {
		t.Fatalf("active nodes = %d servers, %d agents; want 1 and 1", activeServers, activeAgents)
	}
}

func TestSingleControlPlaneSurgeChecksSurvivingServerReady(t *testing.T) {
	store := &rollingStore{
		cluster: ClusterState{
			ID:                "c-single",
			K3sVersion:        "v1.32.2+k3s1",
			ControlPlaneCount: 1,
			WorkerCount:       1,
			State:             "upgrading",
			KubeconfigYAML:    "server: https://10.20.0.1:6443",
			Nodes: []NodeState{
				{ID: "s0", Role: "server", Ordinal: 0, NodeName: "server-0", NodeIP: "10.20.0.1", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
				{ID: "a0", Role: "agent", Ordinal: 0, NodeName: "agent-0", NodeIP: "10.20.0.2", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
			},
		},
	}
	up := &fakeUpgradeClient{
		readyVersions: map[string]string{"server-1": "v1.32.2+k3s1", "agent-1": "v1.32.2+k3s1"},
		serverReady:   map[string]bool{"10.20.0.11": false},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(up)

	// Tick 1: surge server-1 (10.20.0.11).
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Tick 2: server-1 node is Ready, s0 drained, but surviving server /readyz is false -> s0 NOT deleted yet.
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.cluster.Nodes[0].State == "deleted" {
		t.Fatal("expected s0 to remain alive while surviving server /readyz is false")
	}
	// Tick 3: surviving server /readyz becomes true -> s0 deleted.
	up.serverReady["10.20.0.11"] = true
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.cluster.Nodes[0].State != "deleted" {
		t.Fatalf("expected s0 deleted once surviving server /readyz is true, got %s", store.cluster.Nodes[0].State)
	}
	// Finish worker upgrade.
	for tick := 0; tick < 5 && store.cluster.State != "ready"; tick++ {
		if err := rec.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if store.cluster.State != "ready" || len(up.checkedServers) == 0 {
		t.Fatalf("state=%s checkedServers=%v", store.cluster.State, up.checkedServers)
	}
}

type multiRollingStore struct {
	clusters []*rollingStore
}

func (m *multiRollingStore) ListK3sClustersToReconcile(context.Context) ([]ClusterState, error) {
	out := make([]ClusterState, 0, len(m.clusters))
	for _, s := range m.clusters {
		out = append(out, s.cluster)
	}
	return out, nil
}

func (m *multiRollingStore) find(clusterID string) *rollingStore {
	for _, s := range m.clusters {
		if s.cluster.ID == clusterID {
			return s
		}
	}
	return nil
}

func (m *multiRollingStore) ProvisionK3sNode(ctx context.Context, clusterID, role string, ordinal int) (NodeState, error) {
	return m.find(clusterID).ProvisionK3sNode(ctx, clusterID, role, ordinal)
}

func (m *multiRollingStore) StartK3sNodeVM(ctx context.Context, nodeID string) error {
	for _, s := range m.clusters {
		if err := s.StartK3sNodeVM(ctx, nodeID); err != nil {
			return err
		}
	}
	return nil
}

func (m *multiRollingStore) DeleteK3sNode(ctx context.Context, nodeID string) error {
	for _, s := range m.clusters {
		if err := s.DeleteK3sNode(ctx, nodeID); err != nil {
			return err
		}
	}
	return nil
}

func (m *multiRollingStore) SyncK3sClusterState(ctx context.Context, clusterID string) error {
	return m.find(clusterID).SyncK3sClusterState(ctx, clusterID)
}

func TestReconcileOnceContinuesAfterClusterError(t *testing.T) {
	blocked := &rollingStore{
		cluster: ClusterState{
			ID:                "c-blocked",
			K3sVersion:        "v1.32.2+k3s1",
			ControlPlaneCount: 1,
			State:             "upgrading",
			Nodes: []NodeState{
				{ID: "s0", Role: "server", Ordinal: 0, NodeName: "server-0", NodeIP: "10.20.0.1", VMState: "running", K3sVersion: "v1.31.4+k3s1", State: "ready"},
			},
		},
	}
	healthy := &rollingStore{
		cluster: ClusterState{
			ID:                "c-healthy",
			K3sVersion:        "v1.32.2+k3s1",
			ControlPlaneCount: 1,
			WorkerCount:       1,
			State:             "provisioning",
			KubeconfigYAML:    "server: https://10.20.0.2:6443",
			Nodes: []NodeState{
				{ID: "s1", Role: "server", Ordinal: 0, NodeName: "server-0", NodeIP: "10.20.0.2", VMState: "running", K3sVersion: "v1.32.2+k3s1", State: "ready"},
			},
		},
	}
	rec, err := NewReconciler(&multiRollingStore{clusters: []*rollingStore{blocked, healthy}})
	if err != nil {
		t.Fatal(err)
	}
	rec.SetUpgradeClient(&fakeUpgradeClient{})

	if err := rec.ReconcileOnce(context.Background()); err == nil {
		t.Fatal("expected error from blocked cluster")
	}
	if len(healthy.cluster.Nodes) != 2 || healthy.cluster.State != "ready" {
		t.Fatalf("healthy cluster was not reconciled: state=%s nodes=%#v", healthy.cluster.State, healthy.cluster.Nodes)
	}
}

func TestHTTPUpgradeClientMatchesSanitizedFirecrackerNodeName(t *testing.T) {
	longName := "k3s-A-Very-Long-Cluster-Name-With-Strong-Characters-Agent-0-0500aee1"
	sanitized := SanitizeHostname(longName, "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/nodes" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{{
				"metadata": map[string]any{"name": sanitized},
				"status": map[string]any{
					"addresses":  []map[string]string{{"type": "InternalIP", "address": "192.168.1.201"}},
					"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
					"nodeInfo":   map[string]string{"kubeletVersion": "v1.37.4+k3s1"},
				},
			}},
		})
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	ready, err := (HTTPUpgradeClient{}).IsNodeReadyAtVersion(context.Background(), kc, "192.168.1.201", longName, "v1.37.4+k3s1")
	if err != nil || !ready {
		t.Fatalf("expected sanitized Firecracker node match, got ready=%v err=%v", ready, err)
	}
}

func TestHTTPUpgradeClientMatchesNameBeforeRecycledIPAndDeletesStaleNode(t *testing.T) {
	var deleted []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "k3s-fc-k3s-agent-0-8a6d54df"},
						"status": map[string]any{
							"addresses":  []map[string]string{{"type": "InternalIP", "address": "192.168.1.201"}},
							"conditions": []map[string]string{{"type": "Ready", "status": "False"}},
							"nodeInfo":   map[string]string{"kubeletVersion": "v1.37.4+k3s1"},
						},
					},
					{
						"metadata": map[string]any{"name": "k3s-fc-k3s-agent-0-b53b2ee9"},
						"status": map[string]any{
							"addresses":  []map[string]string{{"type": "InternalIP", "address": "192.168.1.201"}},
							"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
							"nodeInfo":   map[string]string{"kubeletVersion": "v1.37.4+k3s1"},
						},
					},
				},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/nodes/"):
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/"))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	kc := testKubeconfigFromServer(srv)
	client := HTTPUpgradeClient{}

	ready, err := client.IsNodeReadyAtVersion(context.Background(), kc, "192.168.1.201", "k3s-fc-k3s-agent-0-b53b2ee9", "v1.37.4+k3s1")
	if err != nil || !ready {
		t.Fatalf("expected active node matched by name to be ready despite stale node at same IP, got ready=%v err=%v", ready, err)
	}
	if err := client.DeleteK8sNode(context.Background(), kc, "k3s-fc-k3s-agent-0-8a6d54df"); err != nil {
		t.Fatalf("DeleteK8sNode failed: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "k3s-fc-k3s-agent-0-8a6d54df" {
		t.Fatalf("unexpected deleted nodes: %v", deleted)
	}
}
