package k3s

import (
	"context"
	"time"
)

type HealthNodeState struct {
	ID        string
	Role      string
	Ordinal   int
	NodeName  string
	NodeIP    string
	State     string
	VMState   string
	CreatedAt time.Time
}

type HealthClusterState struct {
	ID               string
	Name             string
	State            string
	KubeconfigYAML   string
	Nodes            []HealthNodeState
	DeletedNodeNames []string
}

type NodeHealthStatus struct {
	Name       string
	InternalIP string
	Ready      bool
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
