package controller

import (
	"net/http"
	"strings"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

func listK3sNodePools(clusters catalog.K3sClusters) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pools, ok := clusters.(catalog.K3sNodePools)
		if !ok || pools == nil {
			writeProblem(w, "k3s node pools are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		items, err := pools.ListK3sNodePools(r.Context(), projectID, clusterID)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			NodePools []catalog.K3sNodePool `json:"node_pools"`
		}{items})
	}
}

func getK3sNodePool(clusters catalog.K3sClusters) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pools, ok := clusters.(catalog.K3sNodePools)
		if !ok || pools == nil {
			writeProblem(w, "k3s node pools are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		poolID := r.PathValue("poolID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(poolID) {
			writeProblem(w, "projectID, clusterID, and poolID must be UUIDs", http.StatusBadRequest)
			return
		}
		item, err := pools.GetK3sNodePool(r.Context(), projectID, clusterID, poolID)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			NodePool catalog.K3sNodePool `json:"node_pool"`
		}{item})
	}
}

func createK3sNodePool(clusters catalog.K3sClusters) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		pools, ok := clusters.(catalog.K3sNodePools)
		if !ok || pools == nil {
			writeProblem(w, "k3s node pools are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) {
			writeProblem(w, "projectID and clusterID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			Name             string                 `json:"name"`
			OfferingID       string                 `json:"offering_id"`
			InstanceTypeID   string                 `json:"instance_type_id"`
			Architecture     string                 `json:"architecture"`
			TemplateID       string                 `json:"template_id"`
			StoragePoolID    string                 `json:"storage_pool_id"`
			DesiredCount     int                    `json:"desired_count"`
			AutoscaleEnabled bool                   `json:"autoscale_enabled"`
			MinNodes         *int                   `json:"min_nodes"`
			MaxNodes         *int                   `json:"max_nodes"`
			Labels           map[string]string      `json:"labels"`
			Taints           []catalog.K3sNodeTaint `json:"taints"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name := strings.TrimSpace(input.Name)
		resolvedOffering, err := resolveOfferingIDAlias(input.OfferingID, input.InstanceTypeID, "offering_id", "instance_type_id")
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		input.OfferingID = resolvedOffering
		input.Architecture = strings.TrimSpace(input.Architecture)
		input.TemplateID = strings.TrimSpace(input.TemplateID)
		input.StoragePoolID = strings.TrimSpace(input.StoragePoolID)
		switch {
		case !k3s.ValidNodePoolName(name):
			writeProblem(w, "name must be a lowercase DNS label (1-63 chars)", http.StatusBadRequest)
			return
		case !catalog.ValidUUID(input.OfferingID):
			writeProblem(w, "offering_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.Architecture != "" && input.Architecture != "amd64" && input.Architecture != "arm64":
			writeProblem(w, "architecture must be amd64 or arm64", http.StatusBadRequest)
			return
		case input.TemplateID != "" && !catalog.ValidUUID(input.TemplateID):
			writeProblem(w, "template_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.StoragePoolID != "" && !catalog.ValidUUID(input.StoragePoolID):
			writeProblem(w, "storage_pool_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.DesiredCount < 0 || input.DesiredCount > 100:
			writeProblem(w, "desired_count must be between 0 and 100", http.StatusBadRequest)
			return
		}
		if err := k3s.ValidateNodePoolLabels(input.Labels); err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := k3s.ValidateNodeTaints(input.Taints); err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		pool, err := pools.CreateK3sNodePool(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			projectID, clusterID,
			catalog.K3sNodePoolCreateSpec{
				Name:             name,
				OfferingID:       input.OfferingID,
				Architecture:     input.Architecture,
				TemplateID:       input.TemplateID,
				StoragePoolID:    input.StoragePoolID,
				DesiredCount:     input.DesiredCount,
				AutoscaleEnabled: input.AutoscaleEnabled,
				MinNodes:         input.MinNodes,
				MaxNodes:         input.MaxNodes,
				Labels:           input.Labels,
				Taints:           input.Taints,
			})
		if mapK3sError(w, err) {
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/node-pools/"+pool.ID)
		writeJSON(w, http.StatusCreated, struct {
			NodePool catalog.K3sNodePool `json:"node_pool"`
		}{pool})
	}
}

func updateK3sNodePool(clusters catalog.K3sClusters) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		pools, ok := clusters.(catalog.K3sNodePools)
		if !ok || pools == nil {
			writeProblem(w, "k3s node pools are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		poolID := r.PathValue("poolID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(poolID) {
			writeProblem(w, "projectID, clusterID, and poolID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			DesiredCount     *int                    `json:"desired_count"`
			AutoscaleEnabled *bool                   `json:"autoscale_enabled"`
			MinNodes         *int                    `json:"min_nodes"`
			MaxNodes         *int                    `json:"max_nodes"`
			Labels           *map[string]string      `json:"labels"`
			Taints           *[]catalog.K3sNodeTaint `json:"taints"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.DesiredCount == nil && input.AutoscaleEnabled == nil && input.MinNodes == nil && input.MaxNodes == nil && input.Labels == nil && input.Taints == nil {
			writeProblem(w, "at least one node pool field is required", http.StatusBadRequest)
			return
		}
		if input.DesiredCount != nil && (*input.DesiredCount < 0 || *input.DesiredCount > 100) {
			writeProblem(w, "desired_count must be between 0 and 100", http.StatusBadRequest)
			return
		}
		spec := catalog.K3sNodePoolUpdateSpec{
			DesiredCount:     input.DesiredCount,
			AutoscaleEnabled: input.AutoscaleEnabled,
			MinNodes:         input.MinNodes,
			MaxNodes:         input.MaxNodes,
		}
		if input.Labels != nil {
			if err := k3s.ValidateNodePoolLabels(*input.Labels); err != nil {
				writeProblem(w, err.Error(), http.StatusBadRequest)
				return
			}
			spec.Labels = *input.Labels
			spec.LabelsSet = true
		}
		if input.Taints != nil {
			if err := k3s.ValidateNodeTaints(*input.Taints); err != nil {
				writeProblem(w, err.Error(), http.StatusBadRequest)
				return
			}
			spec.Taints = *input.Taints
			spec.TaintsSet = true
		}
		pool, err := pools.UpdateK3sNodePool(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			projectID, clusterID, poolID, spec)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			NodePool catalog.K3sNodePool `json:"node_pool"`
		}{pool})
	}
}

func deleteK3sNodePool(clusters catalog.K3sClusters) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		pools, ok := clusters.(catalog.K3sNodePools)
		if !ok || pools == nil {
			writeProblem(w, "k3s node pools are not configured", http.StatusServiceUnavailable)
			return
		}
		projectID := r.PathValue("projectID")
		clusterID := r.PathValue("clusterID")
		poolID := r.PathValue("poolID")
		if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(clusterID) || !catalog.ValidUUID(poolID) {
			writeProblem(w, "projectID, clusterID, and poolID must be UUIDs", http.StatusBadRequest)
			return
		}
		pool, err := pools.DeleteK3sNodePool(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			projectID, clusterID, poolID)
		if mapK3sError(w, err) {
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			NodePool catalog.K3sNodePool `json:"node_pool"`
		}{pool})
	}
}
