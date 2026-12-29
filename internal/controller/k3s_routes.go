package controller

import (
	"context"
	"errors"
	"io"
	"net/http"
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
		ctx := r.Context()
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_deleted")), "true") {
			ctx = catalog.WithIncludeDeleted(ctx, true)
		}
		items, err := clusters.ListK3sClusters(ctx, r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "k3s cluster catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Clusters []catalog.K3sCluster `json:"clusters"`
		}{items})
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
		writeJSON(w, http.StatusOK, struct {
			Cluster catalog.K3sCluster `json:"cluster"`
			Nodes   []catalog.K3sNode  `json:"nodes"`
		}{cluster, nodes})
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
			CNI                    string   `json:"cni"`
			K3sVersion             string   `json:"k3s_version"`
			TemplateID             string   `json:"template_id"`
			ControlPlaneOfferingID string   `json:"control_plane_offering_id"`
			WorkerOfferingID       string   `json:"worker_offering_id"`
			ControlPlaneCount      int      `json:"control_plane_count"`
			WorkerCount            int      `json:"worker_count"`
			AutoscaleEnabled       bool     `json:"autoscale_enabled"`
			MinWorkers             *int     `json:"min_workers"`
			MaxWorkers             *int     `json:"max_workers"`
			ScaleUpCPUPercent      *int     `json:"scale_up_cpu_percent"`
			ScaleDownCPUPercent    *int     `json:"scale_down_cpu_percent"`
			CooldownSeconds        *int     `json:"cooldown_seconds"`
			AutoUpgradeEnabled     bool     `json:"auto_upgrade_enabled"`
			UpgradeChannel         string   `json:"upgrade_channel"`
			SSHAuthorizedKeys      []string `json:"ssh_authorized_keys"`
			SSHKeyIDs              []string `json:"ssh_key_ids"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if input.ControlPlaneCount == 0 {
			input.ControlPlaneCount = 1
		}
		input.Runtime = strings.TrimSpace(input.Runtime)
		input.CNI = strings.TrimSpace(input.CNI)
		input.UpgradeChannel = strings.TrimSpace(input.UpgradeChannel)
		if !ok || !catalog.ValidUUID(input.NetworkID) || (input.TemplateID != "" && !catalog.ValidUUID(input.TemplateID)) ||
			(input.StoragePoolID != "" && !catalog.ValidUUID(input.StoragePoolID)) ||
			!catalog.ValidUUID(input.ControlPlaneOfferingID) || !catalog.ValidUUID(input.WorkerOfferingID) ||
			(input.Runtime != "" && input.Runtime != "libvirt" && input.Runtime != "firecracker") ||
			(input.CNI != "" && input.CNI != "cilium" && input.CNI != "flannel") ||
			(input.UpgradeChannel != "" && !k3s.ValidUpgradeChannel(input.UpgradeChannel)) ||
			!k3s.ValidK3sVersion(strings.TrimSpace(input.K3sVersion)) ||
			(input.ControlPlaneCount != 1 && input.ControlPlaneCount != 3 && input.ControlPlaneCount != 5) ||
			input.WorkerCount < 0 || input.WorkerCount > 100 || len(input.SSHAuthorizedKeys) > 16 || len(input.SSHKeyIDs) > 16 {
			writeProblem(w, "invalid k3s cluster specification", http.StatusBadRequest)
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
			input.AutoUpgradeEnabled == nil && input.UpgradeChannel == "" {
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
		writeProblem(w, "k3s cluster, network, template, or offering not found", http.StatusNotFound)
	case errors.Is(err, catalog.ErrTemplateVersionMismatch):
		writeProblem(w, "template does not match the requested k3s version", http.StatusConflict)
	case errors.Is(err, catalog.ErrK3sImageUnavailable):
		writeProblem(w, "no ready official image is available for the requested k3s version", http.StatusConflict)
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, "invalid k3s cluster specification", http.StatusBadRequest)
	case errors.Is(err, catalog.ErrOfferingUnavailable):
		writeProblem(w, "VM offering does not meet template requirements", http.StatusUnprocessableEntity)
	case errors.Is(err, catalog.ErrInvalidState), errors.Is(err, catalog.ErrConflict):
		writeProblem(w, "k3s cluster name or state conflicts with existing state", http.StatusConflict)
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
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "invalid cluster callback token", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "k3s cluster not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid kubeconfig callback request", http.StatusBadRequest)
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
