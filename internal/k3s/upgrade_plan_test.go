package k3s

import (
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestEvaluateUpgradePlanReadyAndChecks(t *testing.T) {
	cluster := catalog.K3sCluster{
		ID:                "cluster-1",
		Runtime:           "firecracker",
		K3sVersion:        "v1.31.4+k3s1",
		ControlPlaneCount: 3,
		WorkerCount:       2,
		KubeconfigReady:   true,
		State:             "ready",
	}
	templates := []catalog.Template{
		{
			ID:          "tpl-132",
			Name:        "almalinux10-k3s-v1.32.1-k3s1-amd64",
			Format:      "firecracker_ext4",
			State:       "ready",
			OfficialK3s: true,
			K3sVersion:  "v1.32.1+k3s1",
		},
		{
			ID:          "tpl-130",
			Name:        "almalinux10-k3s-v1.30.8-k3s1-amd64",
			Format:      "firecracker_ext4",
			State:       "ready",
			OfficialK3s: true,
			K3sVersion:  "v1.30.8+k3s1",
		},
		{
			ID:          "tpl-134",
			Name:        "almalinux10-k3s-v1.34.0-k3s1-amd64",
			Format:      "firecracker_ext4",
			State:       "ready",
			OfficialK3s: true,
			K3sVersion:  "v1.34.0+k3s1",
		},
		{
			ID:          "tpl-raw",
			Name:        "raw-132",
			Format:      "raw",
			State:       "ready",
			OfficialK3s: true,
			K3sVersion:  "v1.32.1+k3s1",
		},
	}
	liveNodes := []LiveNode{
		{Name: "cp-0", Roles: []string{"control-plane"}, Ready: true},
		{Name: "cp-1", Roles: []string{"control-plane"}, Ready: true},
		{Name: "cp-2", Roles: []string{"control-plane"}, Ready: true},
		{Name: "w-0", Roles: []string{"worker"}, Ready: true},
	}
	health := &ClusterLiveHealth{APIReachable: true}

	plan := EvaluateUpgradePlan(UpgradePlanInput{
		Cluster:       cluster,
		Templates:     templates,
		LiveHealth:    health,
		LiveNodes:     liveNodes,
		TargetVersion: "v1.32.1+k3s1",
	})
	if !plan.CanUpgrade {
		t.Fatalf("expected CanUpgrade=true, checks=%#v", plan.Checks)
	}
	if plan.TargetTemplateID != "tpl-132" {
		t.Fatalf("TargetTemplateID = %q, want tpl-132", plan.TargetTemplateID)
	}
	if len(plan.AvailableVersions) != 3 {
		t.Fatalf("AvailableVersions len = %d, want 3 (raw template excluded)", len(plan.AvailableVersions))
	}
	if !plan.AvailableVersions[1].UpgradeValid || plan.AvailableVersions[0].UpgradeValid || plan.AvailableVersions[2].UpgradeValid {
		t.Fatalf("unexpected UpgradeValid flags: %#v", plan.AvailableVersions)
	}

	// Missing template / invalid version jump should fail preflight.
	badPlan := EvaluateUpgradePlan(UpgradePlanInput{
		Cluster:       cluster,
		Templates:     templates,
		LiveHealth:    health,
		LiveNodes:     liveNodes,
		TargetVersion: "v1.34.0+k3s1",
	})
	if badPlan.CanUpgrade {
		t.Fatal("expected CanUpgrade=false for minor skip")
	}

	// Lost quorum should fail preflight.
	quorumLost := EvaluateUpgradePlan(UpgradePlanInput{
		Cluster:    cluster,
		Templates:  templates,
		LiveHealth: health,
		LiveNodes: []LiveNode{
			{Name: "cp-0", Roles: []string{"control-plane"}, Ready: true},
			{Name: "cp-1", Roles: []string{"control-plane"}, Ready: false},
			{Name: "cp-2", Roles: []string{"control-plane"}, Ready: false},
		},
		TargetVersion: "v1.32.1+k3s1",
	})
	if quorumLost.CanUpgrade {
		t.Fatal("expected CanUpgrade=false when control-plane quorum is lost")
	}
	var readinessCheck *UpgradePreflightCheck
	for i := range quorumLost.Checks {
		if quorumLost.Checks[i].Key == "node_readiness" {
			readinessCheck = &quorumLost.Checks[i]
			break
		}
	}
	if readinessCheck == nil || readinessCheck.Status != "fail" ||
		readinessCheck.Message != "2 live Kubernetes node(s) are NotReady: cp-1, cp-2." {
		t.Fatalf("unexpected node_readiness check: %#v", readinessCheck)
	}
}

func TestEvaluateUpgradePlanProgressPhases(t *testing.T) {
	cpPhase := EvaluateUpgradePlan(UpgradePlanInput{
		Cluster: catalog.K3sCluster{
			ID: "c1", State: "upgrading", K3sVersion: "v1.32.1+k3s1", ControlPlaneCount: 1, WorkerCount: 1,
		},
		Nodes: []catalog.K3sNode{
			{ID: "n1", Role: "server", Ordinal: 0, K3sVersion: "v1.31.4+k3s1", State: "ready"},
			{ID: "n2", Role: "agent", Ordinal: 0, K3sVersion: "v1.31.4+k3s1", State: "ready"},
		},
	})
	if cpPhase.Progress.Phase != "control_plane" {
		t.Fatalf("phase = %q, want control_plane", cpPhase.Progress.Phase)
	}

	workerPhase := EvaluateUpgradePlan(UpgradePlanInput{
		Cluster: catalog.K3sCluster{
			ID: "c1", State: "upgrading", K3sVersion: "v1.32.1+k3s1", ControlPlaneCount: 1, WorkerCount: 1,
		},
		Nodes: []catalog.K3sNode{
			{ID: "n1", Role: "server", Ordinal: 0, K3sVersion: "v1.32.1+k3s1", State: "ready"},
			{ID: "n2", Role: "agent", Ordinal: 0, K3sVersion: "v1.31.4+k3s1", State: "ready"},
		},
	})
	if workerPhase.Progress.Phase != "workers" || workerPhase.Progress.ControlPlaneReady != 1 {
		t.Fatalf("unexpected workerPhase progress: %#v", workerPhase.Progress)
	}
}

func TestEvaluateUpgradePlanFiltersByArchitecture(t *testing.T) {
	plan := EvaluateUpgradePlan(UpgradePlanInput{
		Cluster: catalog.K3sCluster{
			ID: "c1", State: "ready", Runtime: "firecracker", Architecture: "amd64",
			K3sVersion: "v1.31.4+k3s1", ControlPlaneCount: 1, KubeconfigReady: true,
		},
		Templates: []catalog.Template{
			{ID: "arm-tpl", Name: "k3s-arm64", State: "ready", Format: "firecracker_ext4", Architecture: "arm64", OfficialK3s: true, K3sVersion: "v1.32.1+k3s1"},
			{ID: "amd-tpl", Name: "k3s-amd64", State: "ready", Format: "firecracker_ext4", Architecture: "amd64", OfficialK3s: true, K3sVersion: "v1.32.1+k3s1"},
		},
		LiveHealth:    &ClusterLiveHealth{APIReachable: true},
		LiveNodes:     []LiveNode{{Name: "cp-0", Roles: []string{"control-plane"}, Ready: true}},
		TargetVersion: "v1.32.1+k3s1",
	})
	if !plan.CanUpgrade || plan.TargetTemplateID != "amd-tpl" {
		t.Fatalf("expected amd-tpl selected, got CanUpgrade=%v TargetTemplateID=%q", plan.CanUpgrade, plan.TargetTemplateID)
	}
	if len(plan.AvailableVersions) != 1 || plan.AvailableVersions[0].TemplateID != "amd-tpl" {
		t.Fatalf("AvailableVersions = %#v, want only amd-tpl", plan.AvailableVersions)
	}

	// Explicit wrong-arch template override must fail preflight.
	mismatch := EvaluateUpgradePlan(UpgradePlanInput{
		Cluster: catalog.K3sCluster{
			ID: "c1", State: "ready", Runtime: "firecracker", Architecture: "amd64",
			K3sVersion: "v1.31.4+k3s1", ControlPlaneCount: 1, KubeconfigReady: true,
		},
		Templates: []catalog.Template{
			{ID: "arm-tpl", Name: "k3s-arm64", State: "ready", Format: "firecracker_ext4", Architecture: "arm64", OfficialK3s: true, K3sVersion: "v1.32.1+k3s1"},
		},
		LiveHealth:    &ClusterLiveHealth{APIReachable: true},
		LiveNodes:     []LiveNode{{Name: "cp-0", Roles: []string{"control-plane"}, Ready: true}},
		TargetVersion: "v1.32.1+k3s1",
		TemplateID:    "arm-tpl",
	})
	if mismatch.CanUpgrade {
		t.Fatal("expected CanUpgrade=false for architecture mismatch")
	}
}
