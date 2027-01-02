package k3s

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

const maxConcurrentClusterReconcile = 8

type NodeState struct {
	ID               string
	ClusterID        string
	NodePoolID       string
	Role             string
	Ordinal          int
	VMID             string
	VMState          string
	NodeName         string
	NodeIP           string
	K3sVersion       string
	State            string
	ReplaceRequested bool
}

type NodePoolState struct {
	ID           string
	ClusterID    string
	Name         string
	Architecture string
	DesiredCount int
	State        string
	Labels       map[string]string
	Taints       []catalog.K3sNodeTaint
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
	KubeconfigYAML    string
	Nodes             []NodeState
	NodePools         []NodePoolState
}

type NodePoolStore interface {
	ProvisionK3sPoolNode(ctx context.Context, clusterID, poolID string, ordinal int) (NodeState, error)
}

type Store interface {
	ListK3sClustersToReconcile(ctx context.Context) ([]ClusterState, error)
	ProvisionK3sNode(ctx context.Context, clusterID, role string, ordinal int) (NodeState, error)
	StartK3sNodeVM(ctx context.Context, nodeID string) error
	DeleteK3sNode(ctx context.Context, nodeID string) error
	SyncK3sClusterState(ctx context.Context, clusterID string) error
}

// ReplaceCancelStore clears a replacement request when a zero-downtime surge
// cannot be provisioned safely (for example quota exhaustion on a sole control
// plane).
type ReplaceCancelStore interface {
	CancelK3sNodeReplace(ctx context.Context, clusterID, nodeID, reason string) error
}

type ReconcileErrorStore interface {
	RecordK3sReconcileError(ctx context.Context, clusterID, message string) error
}

type Reconciler struct {
	store                  Store
	reconcileErrorStore    ReconcileErrorStore
	autoscaleStore         AutoscaleStore
	nodePoolAutoscaleStore NodePoolAutoscaleStore
	nodePoolStore          NodePoolStore
	autoUpgradeStore       AutoUpgradeStore
	healthStore            HealthStore
	autoHealStore          AutoHealStore
	autoHealCooldown       time.Duration
	loadBalancerStore      LoadBalancerStore
	loadBalancerClient     LoadBalancerClient
	healthFailureThreshold int
	nodeHealthGracePeriod  time.Duration
	healthMu               sync.Mutex
	healthFailures         map[string]int
	upgradeClient          UpgradeClient
	pendingPodsFn          func(ctx context.Context, kubeconfigYAML string) (int, error)
	pendingPoolsFn         func(ctx context.Context, kubeconfigYAML string, labels map[string]string, taints []catalog.K3sNodeTaint, architecture string) (int, error)
	channelsFn             func(ctx context.Context) (map[string]string, error)
	now                    func() time.Time
}

func NewReconciler(store Store) (*Reconciler, error) {
	if store == nil {
		return nil, errors.New("k3s reconciler requires a store")
	}
	feed := NewChannelFeed()
	r := &Reconciler{
		store:                  store,
		healthFailureThreshold: 3,
		nodeHealthGracePeriod:  5 * time.Minute,
		autoHealCooldown:       15 * time.Minute,
		healthFailures:         make(map[string]int),
		upgradeClient:          HTTPUpgradeClient{},
		loadBalancerClient:     HTTPLoadBalancerClient{},
		pendingPodsFn:          CountUnschedulablePendingPods,
		pendingPoolsFn:         CountUnschedulablePendingPodsForPool,
		channelsFn:             feed.FetchChannels,
		now:                    time.Now,
	}
	if es, ok := store.(ReconcileErrorStore); ok {
		r.reconcileErrorStore = es
	}
	if as, ok := store.(AutoscaleStore); ok {
		r.autoscaleStore = as
	}
	if npa, ok := store.(NodePoolAutoscaleStore); ok {
		r.nodePoolAutoscaleStore = npa
	}
	if nps, ok := store.(NodePoolStore); ok {
		r.nodePoolStore = nps
	}
	if au, ok := store.(AutoUpgradeStore); ok {
		r.autoUpgradeStore = au
	}
	if hs, ok := store.(HealthStore); ok {
		r.healthStore = hs
	}
	if ah, ok := store.(AutoHealStore); ok {
		r.autoHealStore = ah
	}
	if lbs, ok := store.(LoadBalancerStore); ok {
		r.loadBalancerStore = lbs
	}
	return r, nil
}

func (r *Reconciler) SetAutoscaleStore(as AutoscaleStore) {
	r.autoscaleStore = as
}

func (r *Reconciler) SetNodePoolStore(nps NodePoolStore) {
	r.nodePoolStore = nps
}

func (r *Reconciler) SetNodePoolAutoscaleStore(npa NodePoolAutoscaleStore) {
	r.nodePoolAutoscaleStore = npa
}

func (r *Reconciler) SetAutoUpgradeStore(au AutoUpgradeStore) {
	r.autoUpgradeStore = au
}

func (r *Reconciler) SetHealthStore(hs HealthStore) {
	r.healthStore = hs
}

func (r *Reconciler) SetAutoHealStore(ah AutoHealStore) {
	r.autoHealStore = ah
}

func (r *Reconciler) SetAutoHealCooldown(d time.Duration) {
	if d >= 0 {
		r.autoHealCooldown = d
	}
}

func (r *Reconciler) SetLoadBalancerStore(lbs LoadBalancerStore) {
	r.loadBalancerStore = lbs
}

func (r *Reconciler) SetLoadBalancerClient(client LoadBalancerClient) {
	r.loadBalancerClient = client
}

func (r *Reconciler) SetHealthFailureThreshold(n int) {
	if n > 0 {
		r.healthFailureThreshold = n
	}
}

func (r *Reconciler) SetUpgradeClient(client UpgradeClient) {
	r.upgradeClient = client
}

func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	clusters, err := r.store.ListK3sClustersToReconcile(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, cluster := range clusters {
		if err := r.reconcileCluster(ctx, cluster); err != nil {
			if r.reconcileErrorStore != nil {
				_ = r.reconcileErrorStore.RecordK3sReconcileError(ctx, cluster.ID, err.Error())
			}
			errs = append(errs, fmt.Errorf("cluster %s: %w", cluster.ID, err))
			continue
		}
		if r.reconcileErrorStore != nil && cluster.State != "degraded" {
			_ = r.reconcileErrorStore.RecordK3sReconcileError(ctx, cluster.ID, "")
		}
	}
	if r.autoscaleStore != nil || r.nodePoolAutoscaleStore != nil {
		if err := r.reconcileAutoscaling(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if r.autoUpgradeStore != nil {
		if err := r.reconcileAutoUpgrade(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if r.healthStore != nil {
		if err := r.reconcileHealth(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if r.loadBalancerStore != nil {
		if err := r.reconcileLoadBalancers(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *Reconciler) reconcileLoadBalancers(ctx context.Context) error {
	if r.loadBalancerStore == nil || r.loadBalancerClient == nil {
		return nil
	}
	clusters, err := r.loadBalancerStore.ListK3sClustersForLoadBalancerSync(ctx)
	if err != nil || len(clusters) == 0 {
		return err
	}
	if len(clusters) == 1 {
		if err := SyncClusterLoadBalancers(ctx, r.loadBalancerStore, r.loadBalancerClient, clusters[0]); err != nil {
			return fmt.Errorf("k3s lb sync %s: %w", clusters[0].ID, err)
		}
		return nil
	}
	errs := make([]error, len(clusters))
	sem := make(chan struct{}, maxConcurrentClusterReconcile)
	var wg sync.WaitGroup
	for i, c := range clusters {
		wg.Add(1)
		go func(idx int, cluster LoadBalancerCluster) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				errs[idx] = fmt.Errorf("k3s lb sync %s: %w", cluster.ID, ctx.Err())
				return
			}
			defer func() { <-sem }()
			if err := SyncClusterLoadBalancers(ctx, r.loadBalancerStore, r.loadBalancerClient, cluster); err != nil {
				errs[idx] = fmt.Errorf("k3s lb sync %s: %w", cluster.ID, err)
			}
		}(i, c)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (r *Reconciler) reconcileHealth(ctx context.Context) error {
	clusters, err := r.healthStore.ListK3sClustersForHealthCheck(ctx)
	if err != nil || len(clusters) == 0 || r.upgradeClient == nil {
		return err
	}
	threshold := r.healthFailureThreshold
	if threshold <= 0 {
		threshold = 3
	}
	grace := r.nodeHealthGracePeriod
	if grace <= 0 {
		grace = 5 * time.Minute
	}
	nowFn := r.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	r.healthMu.Lock()
	if r.healthFailures == nil {
		r.healthFailures = make(map[string]int)
	}
	r.healthMu.Unlock()
	nodeLister, hasNodeLister := r.upgradeClient.(NodeHealthLister)
	nodeDeleter, hasNodeDeleter := r.upgradeClient.(NodeDeleter)
	nodeReporter, hasNodeReporter := r.healthStore.(NodeHealthReporter)

	checkCluster := func(c HealthClusterState) error {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ready, probeErr := r.upgradeClient.IsServerAPIReady(probeCtx, c.KubeconfigYAML, "")
		var unhealthyReason string
		var unhealthyNodes []UnhealthyNode
		var nodeUpdates []NodeHealthUpdate
		switch {
		case probeErr != nil:
			unhealthyReason = probeErr.Error()
			nodeUpdates = evaluateUnreachableAPINodeHealth(ctx, c, r.upgradeClient)
		case !ready:
			unhealthyReason = "Kubernetes API server /readyz check failed"
			nodeUpdates = evaluateUnreachableAPINodeHealth(ctx, c, r.upgradeClient)
		case len(c.Nodes) > 0:
			unhealthyReason, unhealthyNodes, nodeUpdates = evaluateK3sNodeHealth(probeCtx, c, nodeLister, hasNodeLister, nodeDeleter, hasNodeDeleter, now, grace)
		}
		cancel()

		if unhealthyReason == "" {
			r.healthMu.Lock()
			r.healthFailures[c.ID] = 0
			r.healthMu.Unlock()
			if hasNodeReporter && len(nodeUpdates) > 0 {
				if err := nodeReporter.ReportK3sNodeHealth(ctx, c.ID, nodeUpdates); err != nil {
					return err
				}
			}
			if c.State == "degraded" {
				if err := r.healthStore.ReportK3sClusterHealth(ctx, c.ID, true, ""); err != nil {
					return err
				}
			}
			return nil
		}
		r.healthMu.Lock()
		r.healthFailures[c.ID]++
		failures := r.healthFailures[c.ID]
		r.healthMu.Unlock()
		if failures >= threshold || c.State == "degraded" {
			if hasNodeReporter && len(nodeUpdates) > 0 {
				if err := nodeReporter.ReportK3sNodeHealth(ctx, c.ID, nodeUpdates); err != nil {
					return err
				}
			}
		}
		if failures >= threshold {
			if err := r.healthStore.ReportK3sClusterHealth(ctx, c.ID, false, unhealthyReason); err != nil {
				return err
			}
			if c.AutoHealEnabled && r.autoHealStore != nil && probeErr == nil && ready && len(unhealthyNodes) > 0 {
				cooldown := r.autoHealCooldown
				if cooldown == 0 {
					cooldown = 15 * time.Minute
				}
				inCooldown := c.LastHealedAt != nil && now.Sub(*c.LastHealedAt) < cooldown
				replaceInFlight := false
				for _, n := range c.Nodes {
					if n.ReplaceRequested || n.State == "deleting" {
						replaceInFlight = true
						break
					}
				}
				if !inCooldown && !replaceInFlight {
					if target, ok := pickAutoHealTarget(unhealthyNodes, c.ControlPlaneCount); ok {
						if err := r.autoHealStore.TriggerK3sNodeAutoHeal(ctx, c.ID, target.NodeID, target.Reason); err != nil {
							return err
						}
						r.healthMu.Lock()
						r.healthFailures[c.ID] = 0
						r.healthMu.Unlock()
					}
				}
			}
		}
		return nil
	}

	if len(clusters) == 1 {
		return checkCluster(clusters[0])
	}
	errs := make([]error, len(clusters))
	sem := make(chan struct{}, maxConcurrentClusterReconcile)
	var wg sync.WaitGroup
	for i, c := range clusters {
		wg.Add(1)
		go func(idx int, cluster HealthClusterState) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				errs[idx] = ctx.Err()
				return
			}
			defer func() { <-sem }()
			errs[idx] = checkCluster(cluster)
		}(i, c)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func pickAutoHealTarget(unhealthy []UnhealthyNode, cpCount int) (UnhealthyNode, bool) {
	// Prefer replacing unhealthy workers first.
	for _, u := range unhealthy {
		if u.Role != "server" {
			return u, true
		}
	}
	// Never auto-replace a control-plane server in a 1-server cluster.
	if cpCount >= 3 {
		for _, u := range unhealthy {
			if u.Role == "server" {
				return u, true
			}
		}
	}
	return UnhealthyNode{}, false
}

func evaluateUnreachableAPINodeHealth(ctx context.Context, c HealthClusterState, client UpgradeClient) []NodeHealthUpdate {
	if len(c.Nodes) == 0 {
		return nil
	}
	updates := make([]NodeHealthUpdate, 0, len(c.Nodes))
	for _, n := range c.Nodes {
		u := NodeHealthUpdate{NodeID: n.ID}
		switch {
		case n.State == "error" || n.VMState == "error":
			u.HealthState = "unhealthy"
			u.HealthReason = "VM is in error state"
		case n.VMState == "stopped":
			u.HealthState = "unhealthy"
			u.HealthReason = "VM is stopped"
		case n.VMState == "queued" || n.VMState == "provisioning":
			u.HealthState = "unknown"
			u.HealthReason = "VM is provisioning"
		case n.Role == "server":
			if strings.TrimSpace(n.NodeIP) == "" {
				u.HealthState = "unreachable"
				u.HealthReason = "Control plane node has no IP assigned"
			} else {
				srvCtx, srvCancel := context.WithTimeout(ctx, 3*time.Second)
				srvReady, srvErr := client.IsServerAPIReady(srvCtx, c.KubeconfigYAML, n.NodeIP)
				srvCancel()
				if srvErr == nil && srvReady {
					u.HealthState = "ready"
					u.HealthReason = ""
				} else {
					u.HealthState = "unreachable"
					u.HealthReason = "Kubernetes API server /readyz check failed"
				}
			}
		default:
			u.HealthState = "unknown"
			u.HealthReason = "Control plane API unreachable"
		}
		updates = append(updates, u)
	}
	return updates
}

func evaluateK3sNodeHealth(ctx context.Context, c HealthClusterState, lister NodeHealthLister, hasLister bool, deleter NodeDeleter, hasDeleter bool, now time.Time, grace time.Duration) (string, []UnhealthyNode, []NodeHealthUpdate) {
	var problems []string
	var unhealthy []UnhealthyNode
	type k8sCheckEntry struct {
		node    HealthNodeState
		inGrace bool
		idx     int
	}
	var checkK8s []k8sCheckEntry
	updates := make([]NodeHealthUpdate, len(c.Nodes))
	activeNames := make(map[string]struct{}, len(c.Nodes))
	for i, n := range c.Nodes {
		updates[i] = NodeHealthUpdate{NodeID: n.ID, HealthState: "unknown"}
		for name := range nodeNameSet(n.NodeName, n.ID) {
			activeNames[name] = struct{}{}
		}
		label := n.NodeName
		if label == "" {
			label = fmt.Sprintf("%s-%d", n.Role, n.Ordinal)
		}
		inGrace := !n.CreatedAt.IsZero() && now.Sub(n.CreatedAt) < grace
		if n.State == "error" || n.VMState == "error" {
			updates[i].HealthState = "unhealthy"
			updates[i].HealthReason = "VM is in error state"
			problems = append(problems, fmt.Sprintf("%s (VM error)", label))
			unhealthy = append(unhealthy, UnhealthyNode{NodeID: n.ID, NodeName: label, Role: n.Role, Reason: "VM error"})
			continue
		}
		if n.VMState == "stopped" {
			if inGrace {
				updates[i].HealthState = "unknown"
				updates[i].HealthReason = "VM is starting"
				continue
			}
			updates[i].HealthState = "unhealthy"
			updates[i].HealthReason = "VM is stopped"
			problems = append(problems, fmt.Sprintf("%s (VM stopped)", label))
			unhealthy = append(unhealthy, UnhealthyNode{NodeID: n.ID, NodeName: label, Role: n.Role, Reason: "VM stopped"})
			continue
		}
		if n.VMState == "queued" || n.VMState == "provisioning" {
			updates[i].HealthState = "unknown"
			updates[i].HealthReason = "VM is provisioning"
			if inGrace {
				continue
			}
		}
		checkK8s = append(checkK8s, k8sCheckEntry{node: n, inGrace: inGrace, idx: i})
	}

	if len(checkK8s) > 0 && (!hasLister || lister == nil) {
		for _, entry := range checkK8s {
			if entry.node.VMState != "queued" && entry.node.VMState != "provisioning" {
				updates[entry.idx].HealthState = "ready"
				updates[entry.idx].HealthReason = ""
			}
		}
	}

	if (len(checkK8s) > 0 || len(c.DeletedNodeNames) > 0) && hasLister && lister != nil {
		liveNodes, err := lister.ListNodeHealth(ctx, c.KubeconfigYAML)
		if err != nil {
			hasNonGrace := false
			for _, entry := range checkK8s {
				updates[entry.idx].HealthState = "unknown"
				updates[entry.idx].HealthReason = "Failed to list Kubernetes nodes"
				if !entry.inGrace {
					hasNonGrace = true
				}
			}
			if hasNonGrace {
				return fmt.Sprintf("failed to list Kubernetes nodes: %v", err), nil, updates
			}
			liveNodes = nil
		} else {
			// Automatically prune orphaned NotReady Kubernetes Node objects whose
			// backing k3s_nodes row and VM have already been deleted (e.g. direct VM deletion).
			deletedNames := make(map[string]struct{}, len(c.DeletedNodeNames))
			for _, name := range c.DeletedNodeNames {
				for candidate := range nodeNameSet(name, "") {
					deletedNames[candidate] = struct{}{}
				}
			}
			if hasDeleter && deleter != nil && len(deletedNames) > 0 {
				kept := make([]NodeHealthStatus, 0, len(liveNodes))
				for _, ln := range liveNodes {
					lower := strings.ToLower(ln.Name)
					if !ln.Ready && lower != "" {
						if _, isDeleted := deletedNames[lower]; isDeleted {
							if _, isActive := activeNames[lower]; !isActive {
								if delErr := deleter.DeleteK8sNode(ctx, c.KubeconfigYAML, ln.Name); delErr == nil {
									continue
								}
							}
						}
					}
					kept = append(kept, ln)
				}
				liveNodes = kept
			}

			byIP := make(map[string]NodeHealthStatus, len(liveNodes))
			byName := make(map[string]NodeHealthStatus, len(liveNodes))
			for _, ln := range liveNodes {
				if ln.Name != "" {
					byName[strings.ToLower(ln.Name)] = ln
				}
				if ln.InternalIP != "" {
					if prev, exists := byIP[ln.InternalIP]; !exists || (!prev.Ready && ln.Ready) {
						byIP[ln.InternalIP] = ln
					}
				}
			}
			for _, entry := range checkK8s {
				n := entry.node
				label := n.NodeName
				if label == "" {
					label = fmt.Sprintf("%s-%d", n.Role, n.Ordinal)
				}
				var (
					ln    NodeHealthStatus
					found bool
				)
				candidates := nodeNameSet(n.NodeName, n.ID)
				for candidate := range candidates {
					if live, ok := byName[candidate]; ok {
						ln, found = live, true
						break
					}
				}
				if !found && n.NodeIP != "" {
					if cand, ok := byIP[n.NodeIP]; ok {
						// Avoid falsely matching a stale or different k3s-* node sharing a recycled IP.
						candidateName := strings.ToLower(cand.Name)
						_, expected := candidates[candidateName]
						if n.NodeName == "" || !strings.HasPrefix(candidateName, "k3s-") || expected {
							ln, found = cand, true
						}
					}
				}
				switch {
				case found && ln.Ready:
					updates[entry.idx].HealthState = "ready"
					updates[entry.idx].HealthReason = ""
				case !found:
					if entry.inGrace {
						updates[entry.idx].HealthState = "unknown"
						updates[entry.idx].HealthReason = "Waiting for node to join Kubernetes"
					} else {
						updates[entry.idx].HealthState = "not_joined"
						updates[entry.idx].HealthReason = "Node has not joined Kubernetes"
						problems = append(problems, fmt.Sprintf("%s (not joined)", label))
						unhealthy = append(unhealthy, UnhealthyNode{NodeID: n.ID, NodeName: label, Role: n.Role, Reason: "not joined"})
					}
				case !ln.Ready:
					reason := "Kubernetes node is NotReady"
					if msg := strings.TrimSpace(ln.Message); msg != "" {
						reason = "NotReady: " + msg
					}
					updates[entry.idx].HealthState = "not_ready"
					updates[entry.idx].HealthReason = reason
					if !entry.inGrace {
						problems = append(problems, fmt.Sprintf("%s (NotReady)", label))
						unhealthy = append(unhealthy, UnhealthyNode{NodeID: n.ID, NodeName: label, Role: n.Role, Reason: "NotReady"})
					}
				}
			}
		}
	}

	if len(problems) == 0 {
		return "", nil, updates
	}
	return fmt.Sprintf("%d of %d K3s node(s) unhealthy: %s", len(problems), len(c.Nodes), strings.Join(problems, ", ")), unhealthy, updates
}

func (r *Reconciler) reconcileAutoUpgrade(ctx context.Context) error {
	clusters, err := r.autoUpgradeStore.ListK3sClustersForAutoUpgrade(ctx)
	if err != nil || len(clusters) == 0 || r.channelsFn == nil {
		return err
	}
	channels, err := r.channelsFn(ctx)
	if err != nil || len(channels) == 0 {
		// Offline/air-gapped environments or transient channel fetch errors must not fail reconciliation.
		return nil
	}
	for _, c := range clusters {
		if target, reason, ok := EvaluateAutoUpgrade(c, channels); ok {
			if err := r.autoUpgradeStore.ApplyK3sAutoUpgrade(ctx, c.ID, c.K3sVersion, target, reason); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Reconciler) reconcileAutoscaling(ctx context.Context) error {
	nowFn := r.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	probe := r.pendingPodsFn
	if probe == nil {
		probe = CountUnschedulablePendingPods
	}
	var errs []error
	if r.autoscaleStore != nil {
		clusters, err := r.autoscaleStore.ListK3sClustersForAutoscaling(ctx)
		if err != nil {
			errs = append(errs, err)
		} else {
			for _, c := range clusters {
				if c.KubeconfigYAML == "" {
					continue
				}
				pending, err := probe(ctx, c.KubeconfigYAML)
				if err != nil {
					// Pending pod state is unknown; do not evaluate scaling decisions.
					continue
				}
				if nextWorkers, reason, shouldScale := EvaluateAutoscale(c, pending, now); shouldScale {
					if err := r.autoscaleStore.ApplyK3sAutoscaleDecision(ctx, c.ID, nextWorkers, reason); err != nil {
						errs = append(errs, fmt.Errorf("autoscale cluster %s: %w", c.ID, err))
					}
				}
			}
		}
	}
	if r.nodePoolAutoscaleStore != nil {
		pools, err := r.nodePoolAutoscaleStore.ListK3sNodePoolsForAutoscaling(ctx)
		if err != nil {
			errs = append(errs, err)
		} else {
			for _, p := range pools {
				if p.Cluster.KubeconfigYAML == "" {
					continue
				}
				poolProbe := r.pendingPoolsFn
				if poolProbe == nil {
					poolProbe = CountUnschedulablePendingPodsForPool
				}
				pending, err := poolProbe(ctx, p.Cluster.KubeconfigYAML, EffectivePoolLabels(p.PoolName, p.Labels), p.Taints, p.Architecture)
				if err != nil {
					continue
				}
				if nextCount, reason, shouldScale := EvaluateAutoscale(p.Cluster, pending, now); shouldScale {
					if err := r.nodePoolAutoscaleStore.ApplyK3sNodePoolAutoscaleDecision(ctx, p.PoolID, nextCount, reason); err != nil {
						errs = append(errs, fmt.Errorf("autoscale node pool %s (%s): %w", p.PoolName, p.PoolID, err))
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (r *Reconciler) isReplacementReady(ctx context.Context, cluster ClusterState, node NodeState) (bool, error) {
	if node.VMState != "running" {
		return false, nil
	}
	if cluster.KubeconfigYAML == "" || r.upgradeClient == nil {
		return false, errors.New("k3s kubeconfig and upgrade client are required to verify replacement readiness")
	}
	return r.upgradeClient.IsNodeReadyAtVersion(ctx, cluster.KubeconfigYAML, node.NodeIP, node.NodeName, cluster.K3sVersion)
}

func (r *Reconciler) requireUpgradeVerification(cluster ClusterState) error {
	if cluster.KubeconfigYAML == "" || r.upgradeClient == nil {
		return errors.New("k3s kubeconfig and upgrade client are required for rolling upgrades")
	}
	return nil
}

func (r *Reconciler) drainAndDelete(ctx context.Context, cluster ClusterState, node NodeState, survivingServerIP string) error {
	if node.Role == "server" && survivingServerIP == "" {
		return errors.New("k3s server deletion requires a surviving server IP")
	}
	if cluster.KubeconfigYAML != "" && r.upgradeClient != nil {
		drained, err := r.upgradeClient.CordonAndDrainNode(ctx, cluster.KubeconfigYAML, node.NodeIP, node.NodeName)
		if err != nil {
			return err
		}
		if !drained {
			return nil
		}
		if node.Role == "server" && survivingServerIP != "" {
			ready, err := r.upgradeClient.IsServerAPIReady(ctx, cluster.KubeconfigYAML, survivingServerIP)
			if err != nil {
				return err
			}
			if !ready {
				return nil
			}
		}
	}
	return r.store.DeleteK3sNode(ctx, node.ID)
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

	// Retry deletion for nodes whose VM was still provisioning or had an active
	// job when deletion was first requested.
	for _, node := range cluster.Nodes {
		if node.State == "deleting" && node.VMState != "deleted" {
			if err := r.store.DeleteK3sNode(ctx, node.ID); err != nil {
				return err
			}
		}
	}

	// Auto-start stopped node VMs so existing and surged replacement nodes boot.
	for _, node := range cluster.Nodes {
		if node.State != "deleted" && node.State != "deleting" && !node.ReplaceRequested && node.VMState == "stopped" {
			if err := r.store.StartK3sNodeVM(ctx, node.ID); err != nil {
				return err
			}
		}
	}

	var activeServers, deletingServers []NodeState
	var activeAgents, deletingAgents []NodeState
	poolActive := make(map[string][]NodeState)
	poolDeleting := make(map[string][]NodeState)
	for _, n := range cluster.Nodes {
		if n.State == "deleted" {
			continue
		}
		if n.Role == "server" {
			if n.State == "deleting" {
				deletingServers = append(deletingServers, n)
			} else {
				activeServers = append(activeServers, n)
			}
		} else if n.NodePoolID != "" {
			if n.State == "deleting" {
				poolDeleting[n.NodePoolID] = append(poolDeleting[n.NodePoolID], n)
			} else {
				poolActive[n.NodePoolID] = append(poolActive[n.NodePoolID], n)
			}
		} else {
			if n.State == "deleting" {
				deletingAgents = append(deletingAgents, n)
			} else {
				activeAgents = append(activeAgents, n)
			}
		}
	}
	sort.Slice(activeServers, func(i, j int) bool { return activeServers[i].Ordinal < activeServers[j].Ordinal })
	sort.Slice(activeAgents, func(i, j int) bool { return activeAgents[i].Ordinal < activeAgents[j].Ordinal })

	var outdatedServers, updatedServers []NodeState
	for _, n := range activeServers {
		if n.ReplaceRequested || (cluster.K3sVersion != "" && n.K3sVersion != "" && n.K3sVersion != cluster.K3sVersion) {
			outdatedServers = append(outdatedServers, n)
		} else {
			updatedServers = append(updatedServers, n)
		}
	}
	var outdatedAgents, updatedAgents []NodeState
	for _, n := range activeAgents {
		if n.ReplaceRequested || (cluster.K3sVersion != "" && n.K3sVersion != "" && n.K3sVersion != cluster.K3sVersion) {
			outdatedAgents = append(outdatedAgents, n)
		} else {
			updatedAgents = append(updatedAgents, n)
		}
	}

	// Phase 1: Zero-downtime control-plane rolling upgrade (maxSurge=1, maxUnavailable=0).
	if len(outdatedServers) > 0 {
		if err := r.requireUpgradeVerification(cluster); err != nil {
			return err
		}
		if len(deletingServers) > 0 {
			return r.store.SyncK3sClusterState(ctx, cluster.ID)
		}
		if len(activeServers) <= cluster.ControlPlaneCount {
			nextOrd := nextSurgeOrdinal(activeServers, deletingServers)
			if _, err := r.store.ProvisionK3sNode(ctx, cluster.ID, "server", nextOrd); err != nil {
				if !errors.Is(err, catalog.ErrQuotaExceeded) {
					return err
				}
				target := outdatedServers[len(outdatedServers)-1]
				if err := r.fallbackQuotaBlockedReplacement(ctx, cluster, target, activeServers); err != nil {
					return err
				}
				return r.store.SyncK3sClusterState(ctx, cluster.ID)
			}
			return r.store.SyncK3sClusterState(ctx, cluster.ID)
		}
		if len(updatedServers) == 0 {
			// Scale-down combined with a version change: remove excess outdated
			// servers first so the cluster can reach the desired count and then
			// surge an updated replacement.
			if len(activeServers) > 1 {
				target := outdatedServers[len(outdatedServers)-1]
				survivingIP := ""
				for _, srv := range activeServers {
					if srv.ID != target.ID && srv.VMState == "running" && srv.NodeIP != "" {
						survivingIP = srv.NodeIP
						break
					}
				}
				if survivingIP == "" {
					for _, srv := range activeServers {
						if srv.ID != target.ID && srv.NodeIP != "" {
							survivingIP = srv.NodeIP
							break
						}
					}
				}
				if err := r.drainAndDelete(ctx, cluster, target, survivingIP); err != nil {
					return err
				}
			}
			return r.store.SyncK3sClusterState(ctx, cluster.ID)
		}
		if len(updatedServers) > 0 {
			allUpdatedReady := true
			for _, srv := range updatedServers {
				ready, err := r.isReplacementReady(ctx, cluster, srv)
				if err != nil {
					return err
				}
				if !ready {
					allUpdatedReady = false
					break
				}
			}
			if allUpdatedReady {
				if err := r.drainAndDelete(ctx, cluster, outdatedServers[0], updatedServers[0].NodeIP); err != nil {
					return err
				}
			}
		}
		return r.store.SyncK3sClusterState(ctx, cluster.ID)
	}

	// Wait for any control-plane deletion before touching workers.
	if len(deletingServers) > 0 {
		return r.store.SyncK3sClusterState(ctx, cluster.ID)
	}

	// Phase 2: Zero-downtime worker rolling upgrade (maxSurge=1, maxUnavailable=0).
	if len(outdatedAgents) > 0 {
		if err := r.requireUpgradeVerification(cluster); err != nil {
			return err
		}
		for _, srv := range activeServers {
			if srv.VMState != "running" {
				return r.store.SyncK3sClusterState(ctx, cluster.ID)
			}
		}
		if len(deletingAgents) > 0 {
			return r.store.SyncK3sClusterState(ctx, cluster.ID)
		}
		if len(activeAgents) <= cluster.WorkerCount {
			nextOrd := nextSurgeOrdinal(activeAgents, deletingAgents)
			if _, err := r.store.ProvisionK3sNode(ctx, cluster.ID, "agent", nextOrd); err != nil {
				if !errors.Is(err, catalog.ErrQuotaExceeded) {
					return err
				}
				target := outdatedAgents[len(outdatedAgents)-1]
				if err := r.fallbackQuotaBlockedReplacement(ctx, cluster, target, activeServers); err != nil {
					return err
				}
				return r.store.SyncK3sClusterState(ctx, cluster.ID)
			}
			return r.store.SyncK3sClusterState(ctx, cluster.ID)
		}
		if len(updatedAgents) == 0 {
			if len(activeAgents) > 0 {
				if err := r.drainAndDelete(ctx, cluster, outdatedAgents[len(outdatedAgents)-1], ""); err != nil {
					return err
				}
			}
			return r.store.SyncK3sClusterState(ctx, cluster.ID)
		}
		if len(updatedAgents) > 0 {
			allUpdatedReady := true
			for _, ag := range updatedAgents {
				ready, err := r.isReplacementReady(ctx, cluster, ag)
				if err != nil {
					return err
				}
				if !ready {
					allUpdatedReady = false
					break
				}
			}
			if allUpdatedReady {
				if err := r.drainAndDelete(ctx, cluster, outdatedAgents[0], ""); err != nil {
					return err
				}
			}
		}
		return r.store.SyncK3sClusterState(ctx, cluster.ID)
	}

	// Normal scale-up / scale-down when no active nodes are outdated.
	for count := len(activeServers); count < cluster.ControlPlaneCount; count++ {
		ord := lowestFreeOrdinal(activeServers, deletingServers)
		created, err := r.store.ProvisionK3sNode(ctx, cluster.ID, "server", ord)
		if err != nil {
			return err
		}
		activeServers = append(activeServers, created)
	}
	for count := len(activeAgents); count < cluster.WorkerCount; count++ {
		ord := lowestFreeOrdinal(activeAgents, deletingAgents)
		created, err := r.store.ProvisionK3sNode(ctx, cluster.ID, "agent", ord)
		if err != nil {
			return err
		}
		activeAgents = append(activeAgents, created)
	}

	// Scale down excess workers first, then excess servers (never delete the last server).
	// Delete at most one node per reconcile tick and wait until it is drained and
	// deletion has actually started before selecting the next node.
	if len(deletingAgents) == 0 && len(activeAgents) > cluster.WorkerCount {
		target := activeAgents[len(activeAgents)-1]
		if err := r.drainAndDelete(ctx, cluster, target, ""); err != nil {
			return err
		}
		return r.store.SyncK3sClusterState(ctx, cluster.ID)
	}
	if len(deletingServers) == 0 && len(activeServers) > cluster.ControlPlaneCount && len(activeServers) > 1 {
		target := activeServers[len(activeServers)-1]
		if err := r.drainAndDelete(ctx, cluster, target, activeServers[0].NodeIP); err != nil {
			return err
		}
		return r.store.SyncK3sClusterState(ctx, cluster.ID)
	}

	// Phase 3: Reconcile custom worker node pools independently.
	if len(cluster.NodePools) > 0 && r.nodePoolStore != nil {
		serversReady := len(activeServers) > 0
		for _, srv := range activeServers {
			if srv.VMState != "running" {
				serversReady = false
				break
			}
		}
		var poolErrs []error
		if serversReady {
			for _, pool := range cluster.NodePools {
				if err := r.reconcileNodePool(ctx, cluster, pool, poolActive[pool.ID], poolDeleting[pool.ID]); err != nil {
					poolErrs = append(poolErrs, fmt.Errorf("node pool %s: %w", pool.Name, err))
				}
			}
		}
		syncErr := r.store.SyncK3sClusterState(ctx, cluster.ID)
		return errors.Join(append(poolErrs, syncErr)...)
	}

	return r.store.SyncK3sClusterState(ctx, cluster.ID)
}

func (r *Reconciler) reconcileNodePool(ctx context.Context, cluster ClusterState, pool NodePoolState, active, deleting []NodeState) error {
	sort.Slice(active, func(i, j int) bool { return active[i].Ordinal < active[j].Ordinal })
	if pool.State == "deleting" {
		if len(deleting) == 0 && len(active) > 0 {
			return r.drainAndDelete(ctx, cluster, active[len(active)-1], "")
		}
		return nil
	}

	// Reconcile labels and taints on running pool nodes without blocking scaling/replacement.
	var labelErrs []error
	if labeler, ok := r.upgradeClient.(NodeLabeler); ok && cluster.KubeconfigYAML != "" {
		effectiveLabels := EffectivePoolLabels(pool.Name, pool.Labels)
		for _, n := range active {
			if n.VMState == "running" && !n.ReplaceRequested {
				if err := labeler.EnsureNodeLabelsAndTaints(ctx, cluster.KubeconfigYAML, n.NodeIP, n.NodeName, effectiveLabels, pool.Taints); err != nil {
					labelErrs = append(labelErrs, fmt.Errorf("reconcile labels/taints for node pool %s node %s: %w", pool.Name, n.ID, err))
				}
			}
		}
	}

	workErr := r.reconcileNodePoolWork(ctx, cluster, pool, active, deleting)
	return errors.Join(append(labelErrs, workErr)...)
}

func (r *Reconciler) reconcileNodePoolWork(ctx context.Context, cluster ClusterState, pool NodePoolState, active, deleting []NodeState) error {
	var outdated, updated []NodeState
	for _, n := range active {
		if n.ReplaceRequested || (cluster.K3sVersion != "" && n.K3sVersion != "" && n.K3sVersion != cluster.K3sVersion) {
			outdated = append(outdated, n)
		} else {
			updated = append(updated, n)
		}
	}

	// Zero-downtime rolling replacement/upgrade within the pool (maxSurge=1, maxUnavailable=0).
	if len(outdated) > 0 {
		if err := r.requireUpgradeVerification(cluster); err != nil {
			return err
		}
		if len(deleting) > 0 {
			return nil
		}
		if len(active) <= pool.DesiredCount {
			nextOrd := nextSurgeOrdinal(active, deleting)
			if _, err := r.nodePoolStore.ProvisionK3sPoolNode(ctx, cluster.ID, pool.ID, nextOrd); err != nil {
				if !errors.Is(err, catalog.ErrQuotaExceeded) || len(outdated) == 0 {
					return err
				}
				return r.drainAndDelete(ctx, cluster, outdated[len(outdated)-1], "")
			}
			return nil
		}
		if len(updated) == 0 {
			if len(active) > 0 {
				return r.drainAndDelete(ctx, cluster, outdated[len(outdated)-1], "")
			}
			return nil
		}
		allUpdatedReady := true
		for _, ag := range updated {
			ready, err := r.isReplacementReady(ctx, cluster, ag)
			if err != nil {
				return err
			}
			if !ready {
				allUpdatedReady = false
				break
			}
		}
		if allUpdatedReady {
			return r.drainAndDelete(ctx, cluster, outdated[0], "")
		}
		return nil
	}

	// Scale up to desired_count.
	for count := len(active); count < pool.DesiredCount; count++ {
		ord := lowestFreeOrdinal(active, deleting)
		created, err := r.nodePoolStore.ProvisionK3sPoolNode(ctx, cluster.ID, pool.ID, ord)
		if err != nil {
			return err
		}
		active = append(active, created)
	}

	// Scale down one node per reconcile tick (highest ordinal first).
	if len(deleting) == 0 && len(active) > pool.DesiredCount {
		return r.drainAndDelete(ctx, cluster, active[len(active)-1], "")
	}
	return nil
}

func (r *Reconciler) fallbackQuotaBlockedReplacement(ctx context.Context, cluster ClusterState, target NodeState, activeServers []NodeState) error {
	if target.Role != "server" {
		return r.drainAndDelete(ctx, cluster, target, "")
	}
	// Never sacrifice control-plane membership when quota blocks a surge:
	// deleting a server without proving the remaining etcd members retain
	// quorum can take the whole cluster offline. Cancel the request and surface
	// the quota requirement instead.
	if canceler, ok := r.store.(ReplaceCancelStore); ok {
		if err := canceler.CancelK3sNodeReplace(ctx, cluster.ID, target.ID, "quota exceeded while surging replacement"); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: cannot surge replacement for control-plane node %s", catalog.ErrQuotaExceeded, target.ID)
}

func nextSurgeOrdinal(active, deleting []NodeState) int {
	maxOrd := -1
	for _, n := range active {
		if n.Ordinal > maxOrd {
			maxOrd = n.Ordinal
		}
	}
	for _, n := range deleting {
		if n.Ordinal > maxOrd {
			maxOrd = n.Ordinal
		}
	}
	return maxOrd + 1
}

func lowestFreeOrdinal(active, deleting []NodeState) int {
	used := make(map[int]struct{}, len(active)+len(deleting))
	for _, n := range active {
		used[n.Ordinal] = struct{}{}
	}
	for _, n := range deleting {
		used[n.Ordinal] = struct{}{}
	}
	for ord := 0; ; ord++ {
		if _, exists := used[ord]; !exists {
			return ord
		}
	}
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
		if ctx.Err() == nil && reportError != nil {
			reportError(err)
		}
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
