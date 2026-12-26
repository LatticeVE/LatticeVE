package k3s

import (
	"context"
	"errors"
	"time"
)

type NodeState struct {
	ID         string
	ClusterID  string
	Role       string
	Ordinal    int
	VMID       string
	VMState    string
	NodeIP     string
	K3sVersion string
	State      string
}

type ClusterState struct {
	ID                string
	ProjectID         string
	NetworkID         string
	Name              string
	K3sVersion        string
	ControlPlaneCount int
	WorkerCount       int
	State             string
	DesiredGeneration int64
	Nodes             []NodeState
}

type Store interface {
	ListK3sClustersToReconcile(ctx context.Context) ([]ClusterState, error)
	ProvisionK3sNode(ctx context.Context, clusterID, role string, ordinal int) (NodeState, error)
	StartK3sNodeVM(ctx context.Context, nodeID string) error
	DeleteK3sNode(ctx context.Context, nodeID string) error
	SyncK3sClusterState(ctx context.Context, clusterID string) error
}

type Reconciler struct {
	store Store
}

func NewReconciler(store Store) (*Reconciler, error) {
	if store == nil {
		return nil, errors.New("k3s reconciler requires a store")
	}
	return &Reconciler{store: store}, nil
}

func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	clusters, err := r.store.ListK3sClustersToReconcile(ctx)
	if err != nil {
		return err
	}
	for _, cluster := range clusters {
		if err := r.reconcileCluster(ctx, cluster); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) reconcileCluster(ctx context.Context, cluster ClusterState) error {
	if cluster.State == "deleting" {
		// Delete worker agents first, then control-plane servers.
		for _, role := range []string{"agent", "server"} {
			for _, node := range cluster.Nodes {
				if node.Role == role && node.State != "deleted" {
					if err := r.store.DeleteK3sNode(ctx, node.ID); err != nil {
						return err
					}
				}
			}
		}
		return r.store.SyncK3sClusterState(ctx, cluster.ID)
	}

	existingServers := make(map[int]NodeState)
	existingAgents := make(map[int]NodeState)
	for _, n := range cluster.Nodes {
		if n.State == "deleted" {
			continue
		}
		if n.Role == "server" {
			existingServers[n.Ordinal] = n
		} else {
			existingAgents[n.Ordinal] = n
		}
	}

	// Provision missing control-plane servers (0..ControlPlaneCount-1) and workers (0..WorkerCount-1).
	for ord := 0; ord < cluster.ControlPlaneCount; ord++ {
		if _, ok := existingServers[ord]; !ok {
			created, err := r.store.ProvisionK3sNode(ctx, cluster.ID, "server", ord)
			if err != nil {
				return err
			}
			existingServers[ord] = created
		}
	}
	for ord := 0; ord < cluster.WorkerCount; ord++ {
		if _, ok := existingAgents[ord]; !ok {
			created, err := r.store.ProvisionK3sNode(ctx, cluster.ID, "agent", ord)
			if err != nil {
				return err
			}
			existingAgents[ord] = created
		}
	}

	// Scale down excess workers first, then excess servers (never delete ordinal 0).
	for ord, node := range existingAgents {
		if ord >= cluster.WorkerCount {
			if err := r.store.DeleteK3sNode(ctx, node.ID); err != nil {
				return err
			}
		}
	}
	for ord, node := range existingServers {
		if ord > 0 && ord >= cluster.ControlPlaneCount {
			if err := r.store.DeleteK3sNode(ctx, node.ID); err != nil {
				return err
			}
		}
	}

	// Auto-start stopped node VMs.
	for _, m := range []map[int]NodeState{existingServers, existingAgents} {
		for _, node := range m {
			if node.State != "deleting" && node.VMState == "stopped" {
				if err := r.store.StartK3sNodeVM(ctx, node.ID); err != nil {
					return err
				}
			}
		}
	}

	return r.store.SyncK3sClusterState(ctx, cluster.ID)
}

func (r *Reconciler) Run(ctx context.Context, interval time.Duration, reportError func(error)) error {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		reconcileCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := r.ReconcileOnce(reconcileCtx)
		cancel()
		if err != nil && ctx.Err() == nil && reportError != nil {
			reportError(err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
