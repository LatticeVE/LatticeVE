package k3s

import (
	"context"
	"time"
)

type HealthNodeState struct {
	ID               string
	Role             string
	Ordinal          int
	NodeName         string
	NodeIP           string
	State            string
	VMState          string
	ReplaceRequested bool
	CreatedAt        time.Time
}

type HealthClusterState struct {
	ID                string
	Name              string
	State             string
	AutoHealEnabled   bool
	ControlPlaneCount int
	LastHealedAt      *time.Time
	KubeconfigYAML    string
	Nodes             []HealthNodeState
	DeletedNodeNames  []string
}

type UnhealthyNode struct {
	NodeID   string
	NodeName string
	Role     string
	Reason   string
}

// AutoHealStore is optionally implemented by stores that trigger rolling
// replacement of unhealthy K3s nodes when auto_heal_enabled is true.
type AutoHealStore interface {
	TriggerK3sNodeAutoHeal(ctx context.Context, clusterID, nodeID, reason string) error
}

type NodeHealthStatus struct {
	Name       string
	InternalIP string
	Ready      bool
	Message    string
}

type NodeHealthUpdate struct {
	NodeID       string
	HealthState  string
	HealthReason string
}

// NodeHealthReporter is optionally implemented by HealthStore implementations
// that persist per-node health status and diagnostic reasons.
type NodeHealthReporter interface {
	ReportK3sNodeHealth(ctx context.Context, clusterID string, updates []NodeHealthUpdate) error
}

// NodeHealthLister is optionally implemented by UpgradeClient to inspect live
// Kubernetes node readiness in a single API call during cluster health checks.
type NodeHealthLister interface {
	ListNodeHealth(ctx context.Context, kubeconfigYAML string) ([]NodeHealthStatus, error)
}

// NodeDeleter is optionally implemented by UpgradeClient to prune orphaned
// NotReady Kubernetes Node objects whose backing VMs have already been deleted.
type NodeDeleter interface {
	DeleteK8sNode(ctx context.Context, kubeconfigYAML, nodeName string) error
}

type HealthStore interface {
	ListK3sClustersForHealthCheck(ctx context.Context) ([]HealthClusterState, error)
	ReportK3sClusterHealth(ctx context.Context, clusterID string, healthy bool, reason string) error
}
