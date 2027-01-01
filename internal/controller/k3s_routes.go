package controller

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

func listK3sClusters(clusters catalog.K3sClusters) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		ctx := r.Context()
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_deleted")), "true") {
			ctx = catalog.WithIncludeDeleted(ctx, true)
		}
		items, err := clusters.ListK3sClusters(ctx, r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "k3s cluster catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.K3sCluster) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Clusters   []catalog.K3sCluster `json:"clusters"`
			NextCursor string               `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func getK3sCluster(clusters catalog.K3sClusters) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		cluster, err := clusters.GetK3sCluster(r.Context(), projectID, clusterID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "k3s cluster not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "k3s cluster catalog unavailable", http.StatusInternalServerError)
			return
		}
		nodes, err := clusters.ListK3sNodes(r.Context(), projectID, clusterID)
		if err != nil {
			writeProblem(w, "k3s node catalog unavailable", http.StatusInternalServerError)
			return
		}
		var nodePools []catalog.K3sNodePool
		if poolStore, ok := clusters.(catalog.K3sNodePools); ok && poolStore != nil {
			if list, pErr := poolStore.ListK3sNodePools(r.Context(), projectID, clusterID); pErr == nil {
				nodePools = list
			}
		}
		writeJSON(w, http.StatusOK, struct {
			Cluster   catalog.K3sCluster    `json:"cluster"`
			Nodes     []catalog.K3sNode     `json:"nodes"`
			NodePools []catalog.K3sNodePool `json:"node_pools,omitempty"`
		}{cluster, nodes, nodePools})
	}
}

func createK3sCluster(clusters catalog.K3sClusters) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name                   string   `json:"name"`
			NetworkID              string   `json:"network_id"`
			StoragePoolID          string   `json:"storage_pool_id"`
			Runtime                string   `json:"runtime"`
			Architecture           string   `json:"architecture"`
			CNI                    string   `json:"cni"`
			K3sVersion             string   `json:"k3s_version"`
			TemplateID             string   `json:"template_id"`
			ControlPlaneOfferingID     string   `json:"control_plane_offering_id"`
			ControlPlaneInstanceTypeID string   `json:"control_plane_instance_type_id"`
			WorkerOfferingID           string   `json:"worker_offering_id"`
			WorkerInstanceTypeID       string   `json:"worker_instance_type_id"`
			ControlPlaneCount          int      `json:"control_plane_count"`
			WorkerCount            int      `json:"worker_count"`
			AutoscaleEnabled       bool     `json:"autoscale_enabled"`
			MinWorkers             *int     `json:"min_workers"`
			MaxWorkers             *int     `json:"max_workers"`
			ScaleUpCPUPercent      *int     `json:"scale_up_cpu_percent"`
			ScaleDownCPUPercent    *int     `json:"scale_down_cpu_percent"`
			CooldownSeconds        *int     `json:"cooldown_seconds"`
			AutoUpgradeEnabled     bool     `json:"auto_upgrade_enabled"`
			UpgradeChannel         string   `json:"upgrade_channel"`
			AutoHealEnabled        bool     `json:"auto_heal_enabled"`
			SSHAuthorizedKeys      []string `json:"ssh_authorized_keys"`
			SSHKeyIDs              []string `json:"ssh_key_ids"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		cpOffering, err := resolveOfferingIDAlias(input.ControlPlaneOfferingID, input.ControlPlaneInstanceTypeID, "control_plane_offering_id", "control_plane_instance_type_id")
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		workerOffering, err := resolveOfferingIDAlias(input.WorkerOfferingID, input.WorkerInstanceTypeID, "worker_offering_id", "worker_instance_type_id")
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		input.ControlPlaneOfferingID = cpOffering
		input.WorkerOfferingID = workerOffering
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "name must be 1-128 non-control characters", http.StatusBadRequest)
			return
		}
		if input.ControlPlaneCount == 0 {
			input.ControlPlaneCount = 1
		}
		input.Runtime = strings.TrimSpace(input.Runtime)
		input.Architecture = strings.TrimSpace(input.Architecture)
		input.CNI = strings.TrimSpace(input.CNI)
		input.UpgradeChannel = strings.TrimSpace(input.UpgradeChannel)
		input.K3sVersion = strings.TrimSpace(input.K3sVersion)
		switch {
		case !catalog.ValidUUID(input.NetworkID):
			writeProblem(w, "network_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.TemplateID != "" && !catalog.ValidUUID(input.TemplateID):
			writeProblem(w, "template_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.StoragePoolID != "" && !catalog.ValidUUID(input.StoragePoolID):
			writeProblem(w, "storage_pool_id must be a valid UUID", http.StatusBadRequest)
			return
		case !catalog.ValidUUID(input.ControlPlaneOfferingID):
			writeProblem(w, "control_plane_offering_id must be a valid UUID", http.StatusBadRequest)
			return
		case !catalog.ValidUUID(input.WorkerOfferingID):
			writeProblem(w, "worker_offering_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.Runtime != "" && input.Runtime != "libvirt" && input.Runtime != "firecracker":
			writeProblem(w, "runtime must be libvirt or firecracker", http.StatusBadRequest)
			return
		case input.Architecture != "" && input.Architecture != "amd64" && input.Architecture != "arm64":
			writeProblem(w, "architecture must be amd64 or arm64", http.StatusBadRequest)
			return
		case input.CNI != "" && input.CNI != "cilium" && input.CNI != "flannel":
			writeProblem(w, "cni must be cilium or flannel", http.StatusBadRequest)
			return
		case input.UpgradeChannel != "" && !k3s.ValidUpgradeChannel(input.UpgradeChannel):
			writeProblem(w, "upgrade_channel must be stable, latest, or patch", http.StatusBadRequest)
			return
		case !k3s.ValidK3sVersion(input.K3sVersion):
			writeProblem(w, "k3s_version is invalid (expected e.g. v1.32.1+k3s1)", http.StatusBadRequest)
			return
		case input.ControlPlaneCount != 1 && input.ControlPlaneCount != 3 && input.ControlPlaneCount != 5:
			writeProblem(w, "control_plane_count must be 1, 3, or 5", http.StatusBadRequest)
			return
		case input.WorkerCount < 0 || input.WorkerCount > 100:
			writeProblem(w, "worker_count must be between 0 and 100", http.StatusBadRequest)
			return
		case len(input.SSHAuthorizedKeys) > 16:
			writeProblem(w, "ssh_authorized_keys cannot exceed 16 entries", http.StatusBadRequest)
			return
		case len(input.SSHKeyIDs) > 16:
			writeProblem(w, "ssh_key_ids cannot exceed 16 entries", http.StatusBadRequest)
			return
		}
		for _, id := range input.SSHKeyIDs {
			if !catalog.ValidUUID(id) {
				writeProblem(w, "ssh_key_ids must contain valid UUIDs", http.StatusBadRequest)
				return
			}
		}
		for _, key := range input.SSHAuthorizedKeys {
			if strings.TrimSpace(key) == "" || len(key) > 2048 || !utf8.ValidString(key) || strings.ContainsAny(key, "\r\n\x00") {
				writeProblem(w, "invalid SSH authorized key", http.StatusBadRequest)
				return
			}
		}
		cluster, joinToken, err := clusters.CreateK3sCluster(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			catalog.K3sClusterCreateSpec{
				ProjectID:              r.PathValue("projectID"),
				NetworkID:              input.NetworkID,
				StoragePoolID:          input.StoragePoolID,
				Name:                   name,
				Runtime:                input.Runtime,
				Architecture:           input.Architecture,
				CNI:                    input.CNI,
				K3sVersion:             strings.TrimSpace(input.K3sVersion),
				TemplateID:             input.TemplateID,
				ControlPlaneOfferingID: input.ControlPlaneOfferingID,
				WorkerOfferingID:       input.WorkerOfferingID,
				ControlPlaneCount:      input.ControlPlaneCount,
				WorkerCount:            input.WorkerCount,
				AutoscaleEnabled:       input.AutoscaleEnabled,
				MinWorkers:             input.MinWorkers,
				MaxWorkers:             input.MaxWorkers,
				ScaleUpCPUPercent:      input.ScaleUpCPUPercent,
				ScaleDownCPUPercent:    input.ScaleDownCPUPercent,
				CooldownSeconds:        input.CooldownSeconds,
				AutoUpgradeEnabled:     input.AutoUpgradeEnabled,
				UpgradeChannel:         input.UpgradeChannel,
				AutoHealEnabled:        input.AutoHealEnabled,
				SSHAuthorizedKeys:      input.SSHAuthorizedKeys,
				SSHKeyIDs:              input.SSHKeyIDs,
			})
		if mapK3sError(w, err) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", "/api/v1/projects/"+cluster.ProjectID+"/k3s-clusters/"+cluster.ID)
		writeJSON(w, http.StatusCreated, struct {
			Cluster   catalog.K3sCluster `json:"cluster"`
			JoinToken string             `json:"join_token"`
		}{cluster, joinToken})
	}
}

func scaleK3sCluster(clusters catalog.K3sClusters) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			ControlPlaneCount   *int   `json:"control_plane_count"`
			WorkerCount         *int   `json:"worker_count"`
			K3sVersion          string `json:"k3s_version"`
			TemplateID          string `json:"template_id"`
			AutoscaleEnabled    *bool  `json:"autoscale_enabled"`
			MinWorkers          *int   `json:"min_workers"`
			MaxWorkers          *int   `json:"max_workers"`
			ScaleUpCPUPercent   *int   `json:"scale_up_cpu_percent"`
			ScaleDownCPUPercent *int   `json:"scale_down_cpu_percent"`
			CooldownSeconds     *int   `json:"cooldown_seconds"`
			AutoUpgradeEnabled  *bool  `json:"auto_upgrade_enabled"`
			UpgradeChannel      string `json:"upgrade_channel"`
			AutoHealEnabled     *bool  `json:"auto_heal_enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.K3sVersion = strings.TrimSpace(input.K3sVersion)
		input.TemplateID = strings.TrimSpace(input.TemplateID)
		input.UpgradeChannel = strings.TrimSpace(input.UpgradeChannel)
		if input.ControlPlaneCount == nil && input.WorkerCount == nil && input.K3sVersion == "" && input.TemplateID == "" &&
			input.AutoscaleEnabled == nil && input.MinWorkers == nil && input.MaxWorkers == nil &&
			input.ScaleUpCPUPercent == nil && input.ScaleDownCPUPercent == nil && input.CooldownSeconds == nil &&
			input.AutoUpgradeEnabled == nil && input.UpgradeChannel == "" && input.AutoHealEnabled == nil {
			writeProblem(w, "at least one cluster field is required", http.StatusBadRequest)
			return
		}
		if input.ControlPlaneCount != nil && *input.ControlPlaneCount != 1 && *input.ControlPlaneCount != 3 && *input.ControlPlaneCount != 5 {
			writeProblem(w, "control_plane_count must be 1, 3, or 5", http.StatusBadRequest)
			return
		}
		if input.WorkerCount != nil && (*input.WorkerCount < 0 || *input.WorkerCount > 100) {
			writeProblem(w, "worker_count must be between 0 and 100", http.StatusBadRequest)
			return
		}
		if input.K3sVersion != "" && !k3s.ValidK3sVersion(input.K3sVersion) {
			writeProblem(w, "k3s_version is invalid", http.StatusBadRequest)
			return
		}
		if input.TemplateID != "" && !catalog.ValidUUID(input.TemplateID) {
			writeProblem(w, "template_id must be a UUID", http.StatusBadRequest)
			return
		}
		if input.UpgradeChannel != "" && !k3s.ValidUpgradeChannel(input.UpgradeChannel) {
			writeProblem(w, "upgrade_channel must be stable, latest, or patch", http.StatusBadRequest)
			return
		}
		cluster, err := clusters.ScaleOrUpgradeK3sCluster(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			r.PathValue("projectID"), clusterID,
			catalog.K3sClusterScaleSpec{
				ControlPlaneCount:   input.ControlPlaneCount,
				WorkerCount:         input.WorkerCount,
				K3sVersion:          input.K3sVersion,
				TemplateID:          input.TemplateID,
				AutoscaleEnabled:    input.AutoscaleEnabled,
				MinWorkers:          input.MinWorkers,
				MaxWorkers:          input.MaxWorkers,
				ScaleUpCPUPercent:   input.ScaleUpCPUPercent,
				ScaleDownCPUPercent: input.ScaleDownCPUPercent,
				CooldownSeconds:     input.CooldownSeconds,
				AutoUpgradeEnabled:  input.AutoUpgradeEnabled,
				UpgradeChannel:      input.UpgradeChannel,
				AutoHealEnabled:     input.AutoHealEnabled,
			})
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Cluster catalog.K3sCluster `json:"cluster"`
		}{cluster})
	}
}

func deleteK3sCluster(clusters catalog.K3sClusters) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		cluster, err := clusters.DeleteK3sCluster(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			r.PathValue("projectID"), clusterID)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			Cluster catalog.K3sCluster `json:"cluster"`
		}{cluster})
	}
}

func mapK3sError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var verr *k3s.VersionError
	switch {
	case errors.As(err, &verr):
		writeProblem(w, verr.Message, http.StatusBadRequest)
	case errors.Is(err, catalog.ErrForbidden):
		writeProblem(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "k3s cluster, network, template, or instance type not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrTemplateVersionMismatch):
		writeProblem(w, problemDetail(err, catalog.ErrTemplateVersionMismatch, "template does not match the requested k3s version"), http.StatusConflict)
	case errors.Is(err, catalog.ErrK3sImageUnavailable):
		writeProblem(w, problemDetail(err, catalog.ErrK3sImageUnavailable, "no ready official image is available for the requested k3s version"), http.StatusConflict)
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid k3s cluster specification"), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrOfferingUnavailable):
		writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "instance type does not meet template requirements"), http.StatusUnprocessableEntity)
	case errors.Is(err, catalog.ErrQuotaExceeded):
		writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project quota would be exceeded"), http.StatusConflict)
	case errors.Is(err, catalog.ErrSecretKeyMissing):
		writeProblem(w, "controller secret key is not configured", http.StatusServiceUnavailable)
	case errors.Is(err, catalog.ErrInvalidState):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidState, "k3s cluster state does not permit this operation"), http.StatusConflict)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, "k3s cluster name or state conflicts with existing state"), http.StatusConflict)
	default:
		writeProblem(w, "k3s cluster operation failed", http.StatusInternalServerError)
	}
	return true
}

func getK3sKubeconfig(clusters catalog.K3sClusters) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		kubeconfig, err := clusters.GetK3sKubeconfig(r.Context(), r.PathValue("projectID"), clusterID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "k3s cluster not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidState) {
			writeProblem(w, "k3s kubeconfig is not ready yet", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "controller secret key is not configured", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "k3s kubeconfig unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, kubeconfig)
	}
}

func postK3sKubeconfigCallback(clusters catalog.K3sClusters) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil {
			writeProblem(w, "k3s lifecycle is not configured", http.StatusServiceUnavailable)
			return
		}
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		token := strings.TrimSpace(r.Header.Get("X-Cluster-Token"))
		if token == "" {
			writeProblem(w, "X-Cluster-Token header is required", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, (256<<10)+1))
		if err != nil || len(body) == 0 || len(body) > 256<<10 || !utf8.Valid(body) {
			writeProblem(w, "invalid kubeconfig payload", http.StatusBadRequest)
			return
		}
		err = clusters.RecordK3sKubeconfig(r.Context(), clusterID, token, string(body))
		if errors.Is(err, catalog.ErrForbidden) || errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "invalid cluster callback credentials", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid kubeconfig callback request", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "controller secret key is not configured", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "failed to store kubeconfig", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

func listK3sClusterPods(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil || inspector == nil {
			writeProblem(w, "k3s inspection is not configured", http.StatusServiceUnavailable)
			return
		}
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		namespace := strings.TrimSpace(r.URL.Query().Get("namespace"))
		if !k3s.ValidNamespace(namespace) {
			writeProblem(w, "namespace must be a valid DNS label", http.StatusBadRequest)
			return
		}
		nodeName := strings.TrimSpace(r.URL.Query().Get("node"))
		if !k3s.ValidNodeName(nodeName) {
			writeProblem(w, "node must be a valid DNS subdomain", http.StatusBadRequest)
			return
		}
		forceRefresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
		kubeconfig, err := clusters.GetK3sKubeconfig(r.Context(), r.PathValue("projectID"), clusterID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "k3s cluster not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidState) {
			writeProblem(w, "k3s kubeconfig is not ready yet", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "controller secret key is not configured", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "k3s kubeconfig unavailable", http.StatusInternalServerError)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		snap, err := inspector.ListPods(ctx, clusterID, kubeconfig, namespace, nodeName, forceRefresh)
		if errors.Is(err, k3s.ErrInvalidNamespace) {
			writeProblem(w, "namespace must be a valid DNS label", http.StatusBadRequest)
			return
		}
		if errors.Is(err, k3s.ErrInvalidNodeName) {
			writeProblem(w, "node must be a valid DNS subdomain", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "cluster kubernetes API is unreachable", http.StatusBadGateway)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, snap)
	}
}


func listK3sClusterLiveNodes(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil || inspector == nil {
			writeProblem(w, "k3s inspection is not configured", http.StatusServiceUnavailable)
			return
		}
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		forceRefresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
		kubeconfig, err := clusters.GetK3sKubeconfig(r.Context(), r.PathValue("projectID"), clusterID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "k3s cluster not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidState) {
			writeProblem(w, "k3s kubeconfig is not ready yet", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "controller secret key is not configured", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "k3s kubeconfig unavailable", http.StatusInternalServerError)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		snap, err := inspector.ListLiveNodes(ctx, clusterID, kubeconfig, forceRefresh)
		if err != nil {
			writeProblem(w, "cluster kubernetes API is unreachable", http.StatusBadGateway)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, snap)
	}
}

func loadK3sInspectContext(w http.ResponseWriter, r *http.Request, clusters catalog.K3sClusters, inspector k3s.ClusterInspector) (clusterID, kubeconfig string, ok bool) {
	if clusters == nil || inspector == nil {
		writeProblem(w, "k3s inspection is not configured", http.StatusServiceUnavailable)
		return "", "", false
	}
	clusterID = r.PathValue("clusterID")
	if !catalog.ValidUUID(clusterID) {
		writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
		return "", "", false
	}
	kubeconfig, err := clusters.GetK3sKubeconfig(r.Context(), r.PathValue("projectID"), clusterID)
	if errors.Is(err, catalog.ErrNotFound) {
		writeProblem(w, "k3s cluster not found", http.StatusNotFound)
		return "", "", false
	}
	if errors.Is(err, catalog.ErrInvalidState) {
		writeProblem(w, "k3s kubeconfig is not ready yet", http.StatusConflict)
		return "", "", false
	}
	if err != nil {
		writeProblem(w, "k3s kubeconfig unavailable", http.StatusInternalServerError)
		return "", "", false
	}
	return clusterID, kubeconfig, true
}

func writeK3sInspectError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, k3s.ErrInvalidNamespace):
		writeProblem(w, "namespace must be a valid DNS label", http.StatusBadRequest)
	case errors.Is(err, k3s.ErrInvalidNodeName):
		writeProblem(w, "node must be a valid DNS subdomain", http.StatusBadRequest)
	case errors.Is(err, k3s.ErrInvalidResourceName):
		writeProblem(w, "resource name must be a valid DNS subdomain", http.StatusBadRequest)
	case errors.Is(err, k3s.ErrInvalidWorkloadKind):
		writeProblem(w, "invalid workload kind", http.StatusBadRequest)
	case errors.Is(err, k3s.ErrInvalidAction):
		writeProblem(w, "invalid kubernetes action or parameter", http.StatusBadRequest)
	case errors.Is(err, k3s.ErrInvalidLogOptions):
		writeProblem(w, "invalid pod log options", http.StatusBadRequest)
	case errors.Is(err, k3s.ErrResourceNotFound):
		writeProblem(w, "kubernetes resource not found", http.StatusNotFound)
	default:
		writeProblem(w, "cluster kubernetes API is unreachable", http.StatusBadGateway)
	}
}

func listK3sClusterWorkloads(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		namespace := strings.TrimSpace(r.URL.Query().Get("namespace"))
		if !k3s.ValidNamespace(namespace) {
			writeProblem(w, "namespace must be a valid DNS label", http.StatusBadRequest)
			return
		}
		forceRefresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		snap, err := inspector.ListWorkloads(ctx, clusterID, kubeconfig, namespace, forceRefresh)
		if err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, snap)
	}
}

func listK3sClusterEvents(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		namespace := strings.TrimSpace(r.URL.Query().Get("namespace"))
		if !k3s.ValidNamespace(namespace) {
			writeProblem(w, "namespace must be a valid DNS label", http.StatusBadRequest)
			return
		}
		eventType := strings.TrimSpace(r.URL.Query().Get("type"))
		if eventType != "" && eventType != "Normal" && eventType != "Warning" {
			writeProblem(w, "type must be Normal or Warning", http.StatusBadRequest)
			return
		}
		forceRefresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		snap, err := inspector.ListEvents(ctx, clusterID, kubeconfig, namespace, eventType, forceRefresh)
		if err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, snap)
	}
}

func getK3sClusterPodLogs(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		namespace := strings.TrimSpace(r.PathValue("namespace"))
		podName := strings.TrimSpace(r.PathValue("podName"))
		if namespace == "" || !k3s.ValidNamespace(namespace) || podName == "" || !k3s.ValidNodeName(podName) {
			writeProblem(w, "invalid namespace or pod name", http.StatusBadRequest)
			return
		}
		opts := k3s.PodLogsOptions{
			Container: strings.TrimSpace(r.URL.Query().Get("container")),
			Previous:  strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("previous")), "true"),
		}
		if rawTail := strings.TrimSpace(r.URL.Query().Get("tail_lines")); rawTail != "" {
			v, err := strconv.Atoi(rawTail)
			if err != nil || v < 1 || v > 1000 {
				writeProblem(w, "tail_lines must be between 1 and 1000", http.StatusBadRequest)
				return
			}
			opts.TailLines = v
		}
		if rawSince := strings.TrimSpace(r.URL.Query().Get("since_seconds")); rawSince != "" {
			v, err := strconv.Atoi(rawSince)
			if err != nil || v < 1 || v > 86400 {
				writeProblem(w, "since_seconds must be between 1 and 86400", http.StatusBadRequest)
				return
			}
			opts.SinceSeconds = v
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		logs, err := inspector.GetPodLogs(ctx, clusterID, kubeconfig, namespace, podName, opts)
		if err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, logs)
	}
}

func deleteK3sClusterPod(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		namespace := strings.TrimSpace(r.PathValue("namespace"))
		podName := strings.TrimSpace(r.PathValue("podName"))
		if namespace == "" || !k3s.ValidNamespace(namespace) || podName == "" || !k3s.ValidNodeName(podName) {
			writeProblem(w, "invalid namespace or pod name", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		if err := inspector.DeletePod(ctx, clusterID, kubeconfig, namespace, podName); err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

func restartK3sClusterWorkload(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		kind := strings.TrimSpace(r.PathValue("kind"))
		namespace := strings.TrimSpace(r.PathValue("namespace"))
		name := strings.TrimSpace(r.PathValue("name"))
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		res, err := inspector.RestartWorkload(ctx, clusterID, kubeconfig, kind, namespace, name)
		if err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, res)
	}
}

func scaleK3sClusterWorkload(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		var input struct {
			Replicas *int32 `json:"replicas"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.Replicas == nil {
			writeProblem(w, "replicas is required", http.StatusBadRequest)
			return
		}
		if *input.Replicas < 0 || *input.Replicas > 100 {
			writeProblem(w, "replicas must be between 0 and 100", http.StatusBadRequest)
			return
		}
		kind := strings.TrimSpace(r.PathValue("kind"))
		namespace := strings.TrimSpace(r.PathValue("namespace"))
		name := strings.TrimSpace(r.PathValue("name"))
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		res, err := inspector.ScaleWorkload(ctx, clusterID, kubeconfig, kind, namespace, name, *input.Replicas)
		if err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, res)
	}
}

func actionK3sClusterLiveNode(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		var input struct {
			Action string `json:"action"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		action := strings.ToLower(strings.TrimSpace(input.Action))
		if action != "cordon" && action != "uncordon" && action != "drain" {
			writeProblem(w, "action must be cordon, uncordon, or drain", http.StatusBadRequest)
			return
		}
		nodeName := strings.TrimSpace(r.PathValue("nodeName"))
		timeout := 6 * time.Second
		if action == "drain" {
			timeout = 10 * time.Second
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		res, err := inspector.NodeAction(ctx, clusterID, kubeconfig, nodeName, action)
		if err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, res)
	}
}

type k3sAutoscalerStatus struct {
	Enabled                  bool       `json:"enabled"`
	Status                   string     `json:"status"`
	DesiredWorkers           int        `json:"desired_workers"`
	ObservedWorkers          int        `json:"observed_workers"`
	ProvisioningWorkers      int        `json:"provisioning_workers"`
	MinWorkers               int        `json:"min_workers"`
	MaxWorkers               int        `json:"max_workers"`
	ScaleUpCPUPercent        int        `json:"scale_up_cpu_percent"`
	ScaleDownCPUPercent      int        `json:"scale_down_cpu_percent"`
	CooldownSeconds          int        `json:"cooldown_seconds"`
	CooldownRemainingSeconds int        `json:"cooldown_remaining_seconds"`
	LastScaledAt             *time.Time `json:"last_scaled_at,omitempty"`
	LastScaleReason          string     `json:"last_scale_reason,omitempty"`
	UnschedulablePendingPods int        `json:"unschedulable_pending_pods"`
}

type k3sClusterHealthResponse struct {
	ClusterState       string                `json:"cluster_state"`
	KubeconfigReady    bool                  `json:"kubeconfig_ready"`
	LastError          string                `json:"last_error,omitempty"`
	DesiredGeneration  int64                 `json:"desired_generation"`
	ObservedGeneration int64                 `json:"observed_generation"`
	Live               k3s.ClusterLiveHealth `json:"live"`
	Autoscaler         k3sAutoscalerStatus  `json:"autoscaler"`
}

func listK3sClusterServices(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clusterID, kubeconfig, ok := loadK3sInspectContext(w, r, clusters, inspector)
		if !ok {
			return
		}
		namespace := strings.TrimSpace(r.URL.Query().Get("namespace"))
		if !k3s.ValidNamespace(namespace) {
			writeProblem(w, "namespace must be a valid DNS label", http.StatusBadRequest)
			return
		}
		forceRefresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		snap, err := inspector.ListServices(ctx, clusterID, kubeconfig, namespace, forceRefresh)
		if err != nil {
			writeK3sInspectError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, snap)
	}
}

func getK3sClusterHealth(clusters catalog.K3sClusters, inspector k3s.ClusterInspector) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if clusters == nil {
			writeProblem(w, "k3s clusters are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(clusterID) {
			writeProblem(w, "clusterID must be a UUID", http.StatusBadRequest)
			return
		}
		cluster, err := clusters.GetK3sCluster(r.Context(), projectID, clusterID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "k3s cluster not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "failed to load k3s cluster", http.StatusInternalServerError)
			return
		}
		nodes, err := clusters.ListK3sNodes(r.Context(), projectID, clusterID)
		if err != nil {
			writeProblem(w, "failed to load k3s cluster nodes", http.StatusInternalServerError)
			return
		}

		observedWorkers := 0
		provisioningWorkers := 0
		for _, n := range nodes {
			if n.Role != "agent" {
				continue
			}
			if n.State == "ready" {
				observedWorkers++
			} else if n.State != "deleted" {
				provisioningWorkers++
			}
		}

		now := time.Now().UTC()
		cooldownRemaining := 0
		if cluster.LastScaledAt != nil && cluster.CooldownSeconds > 0 {
			until := cluster.LastScaledAt.UTC().Add(time.Duration(cluster.CooldownSeconds) * time.Second)
			if until.After(now) {
				cooldownRemaining = int(until.Sub(now).Seconds())
				if cooldownRemaining == 0 {
					cooldownRemaining = 1
				}
			}
		}

		live := k3s.ClusterLiveHealth{
			APIReachable: false,
			ObservedAt:   now,
		}
		if !cluster.KubeconfigReady {
			live.APIError = "kubeconfig is not ready yet"
		} else if inspector == nil {
			live.APIError = "k3s inspection is not configured"
		} else {
			kubeconfig, err := clusters.GetK3sKubeconfig(r.Context(), projectID, clusterID)
			if err != nil {
				live.APIError = "k3s kubeconfig unavailable"
			} else {
				forceRefresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
				ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
				defer cancel()
				if got, err := inspector.GetClusterHealth(ctx, clusterID, kubeconfig, forceRefresh); err == nil {
					live = got
				} else {
					live.APIError = "cluster kubernetes API is unreachable"
				}
			}
		}

		autoStatus := "idle"
		switch {
		case !cluster.AutoscaleEnabled:
			autoStatus = "disabled"
		case cluster.DesiredGeneration != cluster.ObservedGeneration || cluster.State == "reconciling" || provisioningWorkers > 0:
			autoStatus = "scaling"
		case cooldownRemaining > 0:
			autoStatus = "cooldown"
		case cluster.WorkerCount >= cluster.MaxWorkers:
			autoStatus = "at_max"
		case live.UnschedulablePendingPods > 0:
			autoStatus = "pressure"
		}

		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, k3sClusterHealthResponse{
			ClusterState:       cluster.State,
			KubeconfigReady:    cluster.KubeconfigReady,
			LastError:          cluster.LastError,
			DesiredGeneration:  cluster.DesiredGeneration,
			ObservedGeneration: cluster.ObservedGeneration,
			Live:               live,
			Autoscaler: k3sAutoscalerStatus{
				Enabled:                  cluster.AutoscaleEnabled,
				Status:                   autoStatus,
				DesiredWorkers:           cluster.WorkerCount,
				ObservedWorkers:          observedWorkers,
				ProvisioningWorkers:      provisioningWorkers,
				MinWorkers:               cluster.MinWorkers,
				MaxWorkers:               cluster.MaxWorkers,
				ScaleUpCPUPercent:        cluster.ScaleUpCPUPercent,
				ScaleDownCPUPercent:      cluster.ScaleDownCPUPercent,
				CooldownSeconds:          cluster.CooldownSeconds,
				CooldownRemainingSeconds: cooldownRemaining,
				LastScaledAt:             cluster.LastScaledAt,
				LastScaleReason:          cluster.LastScaleReason,
				UnschedulablePendingPods: live.UnschedulablePendingPods,
			},
		})
	}
}
