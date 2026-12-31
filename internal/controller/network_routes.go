package controller

import (
	"errors"
	"net/http"
	"strings"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func setProviderNetworkState(store catalog.ProviderNetworks) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		providerID := r.PathValue("providerNetworkID")
		if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(providerID) {
			writeProblem(w, "zoneID and providerNetworkID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			State string `json:"state"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.State != "enabled" && input.State != "disabled" {
			writeProblem(w, "state must be enabled or disabled", http.StatusBadRequest)
			return
		}
		item, err := store.SetProviderNetworkState(r.Context(), zoneID, providerID, input.State)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid provider network state request", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "provider network or enabled zone not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "provider network state could not be updated", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			ProviderNetwork catalog.ProviderNetwork `json:"provider_network"`
		}{item})
	}
}

func updateProviderNetwork(store catalog.ProviderNetworks) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		providerID := r.PathValue("providerNetworkID")
		if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(providerID) {
			writeProblem(w, "zoneID and providerNetworkID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			IPv4AllocationStart string `json:"ipv4_allocation_start"`
			IPv4AllocationEnd   string `json:"ipv4_allocation_end"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		start := strings.TrimSpace(input.IPv4AllocationStart)
		end := strings.TrimSpace(input.IPv4AllocationEnd)
		if start == "" || end == "" {
			writeProblem(w, "ipv4_allocation_start and ipv4_allocation_end are required", http.StatusBadRequest)
			return
		}
		item, err := store.UpdateProviderNetworkAllocationRange(r.Context(), zoneID, providerID, start, end)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "IPv4 allocation range must be valid IPv4 bounds inside the provider CIDR, with start <= end and excluding the gateway", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "provider network or enabled zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "new allocation range excludes currently allocated IP addresses"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "provider network allocation range could not be updated", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			ProviderNetwork catalog.ProviderNetwork `json:"provider_network"`
		}{item})
	}
}

func listNetworkPorts(ports catalog.NetworkPorts) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ports == nil {
			writeProblem(w, "network ports are not configured", http.StatusServiceUnavailable)
			return
		}
		networkID := r.PathValue("networkID")
		if !catalog.ValidUUID(networkID) {
			writeProblem(w, "networkID must be a UUID", http.StatusBadRequest)
			return
		}
		items, err := ports.ListPorts(r.Context(), r.PathValue("projectID"), networkID)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid port query", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "port catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Ports []catalog.Port `json:"ports"`
		}{items})
	}
}

func createNetworkPort(ports catalog.NetworkPorts) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if ports == nil {
			writeProblem(w, "network ports are not configured", http.StatusServiceUnavailable)
			return
		}
		networkID := r.PathValue("networkID")
		if !catalog.ValidUUID(networkID) {
			writeProblem(w, "networkID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			OwnerType string `json:"owner_type"`
			OwnerID   string `json:"owner_id"`
			MAC       string `json:"mac_address"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if (input.OwnerType != "vm" && input.OwnerType != "k3s_node" && input.OwnerType != "load_balancer") ||
			!catalog.ValidUUID(input.OwnerID) || strings.TrimSpace(input.MAC) == "" {
			writeProblem(w, "owner_type, owner_id, and mac_address are required", http.StatusBadRequest)
			return
		}
		port, err := ports.CreatePort(r.Context(), catalog.PortSpec{
			ProjectID: r.PathValue("projectID"),
			NetworkID: networkID,
			OwnerType: input.OwnerType,
			OwnerID:   input.OwnerID,
			MAC:       input.MAC,
		})
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "network or port owner not found"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "port specification is invalid"), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "port MAC or state conflicts with existing state"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "port could not be created", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+port.ProjectID+"/networks/"+port.NetworkID+"/ports/"+port.ID)
		writeJSON(w, http.StatusCreated, struct {
			Port catalog.Port `json:"port"`
		}{port})
	}
}

func allocatePortIP(ports catalog.NetworkPorts) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if ports == nil {
			writeProblem(w, "network ports are not configured", http.StatusServiceUnavailable)
			return
		}
		portID := r.PathValue("portID")
		if !catalog.ValidUUID(portID) {
			writeProblem(w, "portID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			Address        string `json:"address"`
			AllocationType string `json:"allocation_type"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.AllocationType != "private" && input.AllocationType != "public" {
			writeProblem(w, "allocation_type must be private or public", http.StatusBadRequest)
			return
		}
		if input.AllocationType == "private" && strings.TrimSpace(input.Address) == "" {
			writeProblem(w, "address is required for private allocation", http.StatusBadRequest)
			return
		}
		alloc, err := ports.AllocateIP(r.Context(), r.PathValue("projectID"), portID, strings.TrimSpace(input.Address), input.AllocationType)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "port not found"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "IP allocation address is invalid or outside allowed range"), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrOfferingUnavailable) {
			writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "network or provider network does not allow this allocation type"), http.StatusUnprocessableEntity)
			return
		}
		if errors.Is(err, catalog.ErrQuotaExceeded) {
			writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project public_ipv4 quota would be exceeded"), http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "address is already allocated or pool is exhausted"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "IP allocation failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Allocation catalog.IPAllocation `json:"allocation"`
		}{alloc})
	}
}
