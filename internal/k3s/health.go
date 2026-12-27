package k3s

import "context"

type HealthClusterState struct {
	ID             string
	Name           string
	State          string
	KubeconfigYAML string
}

type HealthStore interface {
	ListK3sClustersForHealthCheck(ctx context.Context) ([]HealthClusterState, error)
	ReportK3sClusterHealth(ctx context.Context, clusterID string, healthy bool, reason string) error
}
