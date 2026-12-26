package controller

import (
	"errors"
	"net/http"
	"strings"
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
		items, err := clusters.ListK3sClusters(r.Context(), r.PathValue("projectID"))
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
			K3sVersion             string   `json:"k3s_version"`
			TemplateID             string   `json:"template_id"`
			ControlPlaneOfferingID string   `json:"control_plane_offering_id"`
			WorkerOfferingID       string   `json:"worker_offering_id"`
			ControlPlaneCount      int      `json:"control_plane_count"`
			WorkerCount            int      `json:"worker_count"`
			SSHAuthorizedKeys      []string `json:"ssh_authorized_keys"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if input.ControlPlaneCount == 0 {
			input.ControlPlaneCount = 1
		}
		if !ok || !catalog.ValidUUID(input.NetworkID) || !catalog.ValidUUID(input.TemplateID) ||
			!catalog.ValidUUID(input.ControlPlaneOfferingID) || !catalog.ValidUUID(input.WorkerOfferingID) ||
			!k3s.ValidK3sVersion(strings.TrimSpace(input.K3sVersion)) ||
			(input.ControlPlaneCount != 1 && input.ControlPlaneCount != 3 && input.ControlPlaneCount != 5) ||
			input.WorkerCount < 0 || input.WorkerCount > 100 || len(input.SSHAuthorizedKeys) > 16 {
			writeProblem(w, "invalid k3s cluster specification", http.StatusBadRequest)
			return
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
				Name:                   name,
				K3sVersion:             strings.TrimSpace(input.K3sVersion),
				TemplateID:             input.TemplateID,
				ControlPlaneOfferingID: input.ControlPlaneOfferingID,
				WorkerOfferingID:       input.WorkerOfferingID,
				ControlPlaneCount:      input.ControlPlaneCount,
				WorkerCount:            input.WorkerCount,
				SSHAuthorizedKeys:      input.SSHAuthorizedKeys,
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
			ControlPlaneCount *int   `json:"control_plane_count"`
			WorkerCount       *int   `json:"worker_count"`
			K3sVersion        string `json:"k3s_version"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.K3sVersion = strings.TrimSpace(input.K3sVersion)
		if input.ControlPlaneCount == nil && input.WorkerCount == nil && input.K3sVersion == "" {
			writeProblem(w, "at least one of control_plane_count, worker_count, or k3s_version is required", http.StatusBadRequest)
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
		cluster, err := clusters.ScaleOrUpgradeK3sCluster(r.Context(),
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			r.PathValue("projectID"), clusterID,
			catalog.K3sClusterScaleSpec{
				ControlPlaneCount: input.ControlPlaneCount,
				WorkerCount:       input.WorkerCount,
				K3sVersion:        input.K3sVersion,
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
	switch {
	case errors.Is(err, catalog.ErrForbidden):
		writeProblem(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, "k3s cluster, network, template, or offering not found", http.StatusNotFound)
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
