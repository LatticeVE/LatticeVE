package k3s

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateK3sUpgrade(t *testing.T) {
	for _, tc := range []struct {
		cur, tgt string
		wantErr  bool
	}{
		{"v1.31.4+k3s1", "v1.31.4+k3s1", false},
		{"v1.31.4+k3s1", "v1.31.4+k3s2", false},
		{"v1.31.4+k3s1", "v1.31.5+k3s1", false},
		{"v1.31.4+k3s1", "v1.32.2+k3s1", false},
		{"v1.31.4+k3s1", "v1.31.3+k3s1", true}, // patch downgrade
		{"v1.31.4+k3s2", "v1.31.4+k3s1", true}, // k3s rev downgrade
		{"v1.32.2+k3s1", "v1.31.9+k3s1", true}, // minor downgrade
		{"v1.31.4+k3s1", "v1.33.0+k3s1", true}, // +2 minor skip
		{"v1.31.4+k3s1", "v2.0.0+k3s1", true},  // major change
		{"v1.31.4+k3s1", "bad-version", true},  // malformed
	} {
		err := ValidateK3sUpgrade(tc.cur, tc.tgt)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateK3sUpgrade(%q, %q) err=%v, wantErr=%t", tc.cur, tc.tgt, err, tc.wantErr)
		}
	}
}

func TestEvaluateAutoUpgrade(t *testing.T) {
	channels := map[string]string{
		"stable": "v1.32.2+k3s1",
		"latest": "v1.33.0+k3s1",
		"v1.31":  "v1.31.6+k3s1",
		"v1.32":  "v1.32.2+k3s1",
		"v1.33":  "v1.33.0+k3s1",
	}

	// Disabled or not ready -> no upgrade.
	if _, _, ok := EvaluateAutoUpgrade(AutoUpgradeClusterState{
		AutoUpgradeEnabled: false, State: "ready", K3sVersion: "v1.31.4+k3s1", UpgradeChannel: "stable", AllNodesRunning: true,
	}, channels); ok {
		t.Fatal("expected false when auto-upgrade disabled")
	}
	if _, _, ok := EvaluateAutoUpgrade(AutoUpgradeClusterState{
		AutoUpgradeEnabled: true, State: "upgrading", K3sVersion: "v1.31.4+k3s1", UpgradeChannel: "stable", AllNodesRunning: true,
	}, channels); ok {
		t.Fatal("expected false when cluster not ready")
	}

	// Patch channel stays in v1.31.
	tgt, _, ok := EvaluateAutoUpgrade(AutoUpgradeClusterState{
		AutoUpgradeEnabled: true, State: "ready", K3sVersion: "v1.31.4+k3s1", UpgradeChannel: "patch", AllNodesRunning: true,
	}, channels)
	if !ok || tgt != "v1.31.6+k3s1" {
		t.Fatalf("patch channel = (%q, %t), want v1.31.6+k3s1", tgt, ok)
	}

	// Latest channel steps +1 minor at a time (v1.31.4 -> v1.32.2, not v1.33.0).
	tgt, _, ok = EvaluateAutoUpgrade(AutoUpgradeClusterState{
		AutoUpgradeEnabled: true, State: "ready", K3sVersion: "v1.31.4+k3s1", UpgradeChannel: "latest", AllNodesRunning: true,
	}, channels)
	if !ok || tgt != "v1.32.2+k3s1" {
		t.Fatalf("latest step = (%q, %t), want v1.32.2+k3s1", tgt, ok)
	}

	// Stable channel at current version -> no-op.
	if _, _, ok := EvaluateAutoUpgrade(AutoUpgradeClusterState{
		AutoUpgradeEnabled: true, State: "ready", K3sVersion: "v1.32.2+k3s1", UpgradeChannel: "stable", AllNodesRunning: true,
	}, channels); ok {
		t.Fatal("expected no-op when already on target stable version")
	}
}

func TestChannelFeedFetchAndReconcilerAutoUpgrade(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"id": "stable", "latest": "v1.32.2+k3s1"},
				{"id": "v1.32", "latest": "v1.32.2+k3s1"},
			},
		})
	}))
	defer srv.Close()

	feed := &ChannelFeed{URL: srv.URL, HTTPClient: srv.Client()}
	ch1, err := feed.FetchChannels(context.Background())
	if err != nil || ch1["stable"] != "v1.32.2+k3s1" {
		t.Fatalf("FetchChannels = %v, %v", ch1, err)
	}
	// Second call within TTL hits cache.
	_, err = feed.FetchChannels(context.Background())
	if err != nil || hits != 1 {
		t.Fatalf("expected cached fetch (hits=%d, err=%v)", hits, err)
	}

	store := &autoUpgradeFakeStore{
		clusters: []AutoUpgradeClusterState{{
			ID: "c1", ProjectID: "p1", Name: "prod", State: "ready",
			K3sVersion: "v1.31.4+k3s1", UpgradeChannel: "stable",
			AutoUpgradeEnabled: true, AllNodesRunning: true,
		}},
	}
	rec, err := NewReconciler(store)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetAutoUpgradeStore(store)
	rec.channelsFn = feed.FetchChannels
	if err := rec.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.appliedID != "c1" || store.appliedVersion != "v1.32.2+k3s1" {
		t.Fatalf("applied = (%q, %q), want (c1, v1.32.2+k3s1)", store.appliedID, store.appliedVersion)
	}
}

type autoUpgradeFakeStore struct {
	fakeK3sStore
	clusters       []AutoUpgradeClusterState
	appliedID      string
	appliedVersion string
}

func (s *autoUpgradeFakeStore) ListK3sClustersToReconcile(context.Context) ([]ClusterState, error) {
	return nil, nil
}
func (s *autoUpgradeFakeStore) ListK3sClustersForAutoUpgrade(context.Context) ([]AutoUpgradeClusterState, error) {
	return s.clusters, nil
}
func (s *autoUpgradeFakeStore) ApplyK3sAutoUpgrade(_ context.Context, clusterID, _, targetVersion, _ string) error {
	s.appliedID = clusterID
	s.appliedVersion = targetVersion
	return nil
}
