package controller

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

func getK3sUpgradePlan(clusters catalog.K3sClusters, projectCatalog catalog.ProjectCatalog, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		targetVersion := strings.TrimSpace(r.URL.Query().Get("target_version"))
		if targetVersion != "" && !k3s.ValidK3sVersion(targetVersion) {
			writeProblem(w, "target_version is invalid", http.StatusBadRequest)
			return
		}
		templateID := strings.TrimSpace(r.URL.Query().Get("template_id"))
		if templateID != "" && !catalog.ValidUUID(templateID) {
			writeProblem(w, "template_id must be a UUID", http.StatusBadRequest)
			return
		}

		cluster, err := clusters.GetK3sCluster(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		nodes, err := clusters.ListK3sNodes(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}

		var templates []catalog.Template
		if projectCatalog != nil {
			if list, err := projectCatalog.ListProjectTemplates(r.Context(), projectID); err == nil {
				templates = list
			}
		}

		var liveHealth *k3s.ClusterLiveHealth
		var liveNodes []k3s.LiveNode
		if cluster.KubeconfigReady && inspector != nil {
			kubeconfigYAML, err := clusters.GetK3sKubeconfig(r.Context(), projectID, clusterID)
			if err == nil && kubeconfigYAML != "" {
				forceRefresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
				h, hErr := inspector.GetClusterHealth(r.Context(), clusterID, kubeconfigYAML, forceRefresh)
				if hErr == nil {
					liveHealth = &h
				} else {
					liveHealth = &k3s.ClusterLiveHealth{
						APIReachable: false,
						APIError:     hErr.Error(),
					}
				}
				if ln, lnErr := inspector.ListLiveNodes(r.Context(), clusterID, kubeconfigYAML, forceRefresh); lnErr == nil {
					liveNodes = ln.Nodes
				}
			}
		}

		plan := k3s.EvaluateUpgradePlan(k3s.UpgradePlanInput{
			Cluster:       cluster,
			Nodes:         nodes,
			Templates:     templates,
			LiveHealth:    liveHealth,
			LiveNodes:     liveNodes,
			TargetVersion: targetVersion,
			TemplateID:    templateID,
		})
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, plan)
	}
}

func listK3sEtcdSnapshots(store catalog.K3sEtcdSnapshots) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "k3s etcd snapshots are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		items, err := store.ListK3sEtcdSnapshots(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Snapshots []catalog.K3sEtcdSnapshot `json:"snapshots"`
		}{items})
	}
}

func createK3sEtcdSnapshot(store catalog.K3sEtcdSnapshots) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if store == nil {
			writeProblem(w, "k3s etcd snapshots are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		desc := strings.TrimSpace(input.Description)
		if !ok || len([]rune(desc)) > 1024 || !utf8.ValidString(desc) || strings.ContainsRune(desc, '\x00') {
			writeProblem(w, "invalid snapshot name or description", http.StatusBadRequest)
			return
		}
		snap, err := store.CreateK3sEtcdSnapshot(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			projectID, clusterID, catalog.K3sEtcdSnapshotCreateSpec{
				Name:        name,
				Description: desc,
			})
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Snapshot catalog.K3sEtcdSnapshot `json:"snapshot"`
		}{snap})
	}
}

func restoreK3sEtcdSnapshot(store catalog.K3sEtcdSnapshots) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if store == nil {
			writeProblem(w, "k3s etcd snapshots are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		snapshotID := r.PathValue("snapshotID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(snapshotID) {
			writeProblem(w, "projectID, clusterID, and snapshotID must be UUIDs", http.StatusBadRequest)
			return
		}
		snap, err := store.RestoreK3sEtcdSnapshot(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			projectID, clusterID, snapshotID)
		if errors.Is(err, catalog.ErrUnsupportedFeature) {
			writeProblem(w, problemDetail(err, catalog.ErrUnsupportedFeature, "stop Firecracker control-plane VM(s) before restoring an etcd snapshot"), http.StatusConflict)
			return
		}
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			Snapshot catalog.K3sEtcdSnapshot `json:"snapshot"`
		}{snap})
	}
}

func deleteK3sEtcdSnapshot(store catalog.K3sEtcdSnapshots) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if store == nil {
			writeProblem(w, "k3s etcd snapshots are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		snapshotID := r.PathValue("snapshotID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(snapshotID) {
			writeProblem(w, "projectID, clusterID, and snapshotID must be UUIDs", http.StatusBadRequest)
			return
		}
		err := store.DeleteK3sEtcdSnapshot(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			projectID, clusterID, snapshotID)
		if mapK3sError(w, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listK3sLoadBalancers(store catalog.K3sLoadBalancers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "k3s load balancer sync is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		items, err := store.ListK3sLoadBalancers(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			LoadBalancers []catalog.LoadBalancer `json:"load_balancers"`
		}{items})
	}
}

func syncK3sLoadBalancers(clusters catalog.K3sClusters, store catalog.K3sLoadBalancers, lbClient k3s.LoadBalancerClient) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil || store == nil || lbClient == nil {
			writeProblem(w, "k3s load balancer sync is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		cluster, err := clusters.GetK3sCluster(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		if !cluster.KubeconfigReady {
			writeProblem(w, "cluster kubeconfig is not ready", http.StatusConflict)
			return
		}
		kubeconfigYAML, err := clusters.GetK3sKubeconfig(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		nodes, err := clusters.ListK3sNodes(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		lbNodes := make([]k3s.NodeState, 0, len(nodes))
		for _, n := range nodes {
			vmState := n.VMState
			if vmState == "" && n.State == "ready" {
				vmState = "running"
			}
			lbNodes = append(lbNodes, k3s.NodeState{
				ID:        n.ID,
				ClusterID: n.ClusterID,
				Role:      n.Role,
				Ordinal:   n.Ordinal,
				NodeIP:    n.NodeIP,
				State:     n.State,
				VMState:   vmState,
			})
		}
		adapter := k3sClusterLBAdapter{store: store}
		if err := k3s.SyncClusterLoadBalancers(r.Context(), adapter, lbClient, k3s.LoadBalancerCluster{
			ID:             cluster.ID,
			ProjectID:      cluster.ProjectID,
			NetworkID:      cluster.NetworkID,
			Name:           cluster.Name,
			KubeconfigYAML: kubeconfigYAML,
			Nodes:          lbNodes,
		}); err != nil {
			writeProblem(w, "failed to sync k3s load balancers", http.StatusBadGateway)
			return
		}
		items, err := store.ListK3sLoadBalancers(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			LoadBalancers []catalog.LoadBalancer `json:"load_balancers"`
		}{items})
	}
}

type k3sClusterLBAdapter struct {
	store catalog.K3sLoadBalancers
}

func (a k3sClusterLBAdapter) ListK3sClustersForLoadBalancerSync(context.Context) ([]k3s.LoadBalancerCluster, error) {
	return nil, nil
}

func (a k3sClusterLBAdapter) SyncK3sClusterLoadBalancerPort(ctx context.Context, clusterID, serviceNamespace, serviceName, portName, protocol string, vipPort int, backends []catalog.LoadBalancerBackend) (catalog.LoadBalancer, error) {
	return a.store.SyncK3sClusterLoadBalancerPort(ctx, clusterID, serviceNamespace, serviceName, portName, protocol, vipPort, backends)
}

func (a k3sClusterLBAdapter) PruneK3sClusterLoadBalancers(ctx context.Context, clusterID string, keepIDs []string) error {
	return a.store.PruneK3sClusterLoadBalancers(ctx, clusterID, keepIDs)
}

func replaceK3sNode(clusters catalog.K3sClusters) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		replacer, ok := clusters.(catalog.K3sNodeReplacer)
		if !ok {
			writeProblem(w, "k3s node replacement is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		nodeID := r.PathValue("nodeID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(nodeID) {
			writeProblem(w, "projectID, clusterID, and nodeID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			Reason string `json:"reason"`
		}
		if r.Body != nil && r.ContentLength != 0 {
			if !decodeOptionalJSON(w, r, &input) {
				return
			}
		}
		reason := strings.TrimSpace(input.Reason)
		if !utf8.ValidString(reason) || strings.ContainsRune(reason, '\x00') || len([]rune(reason)) > 256 {
			writeProblem(w, "reason must be valid UTF-8 and at most 256 characters", http.StatusBadRequest)
			return
		}
		node, err := replacer.ReplaceK3sNode(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			projectID, clusterID, nodeID, reason)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			Node catalog.K3sNode `json:"node"`
		}{node})
	}
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeProblem(w, "failed to read request body", http.StatusBadRequest)
		return false
	}
	if strings.TrimSpace(string(raw)) == "" {
		return true
	}
	r.Body = io.NopCloser(strings.NewReader(string(raw)))
	return decodeJSON(w, r, dst)
}

func getK3sCSIManifest(clusters catalog.K3sClusters, networks catalog.NetworkCatalog, publicURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		cluster, err := clusters.GetK3sCluster(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		zoneID := strings.TrimSpace(r.URL.Query().Get("zone_id"))
		if zoneID != "" && !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zone_id must be a valid UUID", http.StatusBadRequest)
			return
		}
		if zoneID == "" && networks != nil && cluster.NetworkID != "" {
			if list, err := networks.ListNetworks(r.Context(), projectID); err == nil {
				for _, n := range list {
					if n.ID == cluster.NetworkID && strings.TrimSpace(n.ZoneID) != "" {
						zoneID = strings.TrimSpace(n.ZoneID)
						break
					}
				}
			}
		}
		storagePoolID := strings.TrimSpace(r.URL.Query().Get("storage_pool_id"))
		if storagePoolID != "" && !catalog.ValidUUID(storagePoolID) {
			writeProblem(w, "storage_pool_id must be a valid UUID", http.StatusBadRequest)
			return
		}
		if storagePoolID == "" {
			storagePoolID = cluster.StoragePoolID
		}
		defaultClass := true
		if rawDefault := strings.TrimSpace(r.URL.Query().Get("default_class")); strings.EqualFold(rawDefault, "false") || rawDefault == "0" {
			defaultClass = false
		}
		manifest, err := k3s.RenderCSIManifest(k3s.CSIManifestOptions{
			ControllerURL: publicURL,
			ProjectID:     cluster.ProjectID,
			ZoneID:        zoneID,
			ClusterID:     cluster.ID,
			StoragePoolID: storagePoolID,
			Image:         r.URL.Query().Get("image"),
			DefaultClass:  defaultClass,
		})
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Disposition", `attachment; filename="latticeve-csi-`+cluster.ID+`.yaml"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, manifest)
	}
}
