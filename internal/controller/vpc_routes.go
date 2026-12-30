package controller

import (
	"errors"
	"net/http"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func listVPCs(vpcs catalog.VPCs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := vpcs.ListVPCs(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "VPC catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			VPCs []catalog.VPC `json:"vpcs"`
		}{items})
	}
}

func getVPC(vpcs catalog.VPCs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID := r.PathValue("vpcID")
		if !catalog.ValidUUID(vpcID) {
			writeProblem(w, "vpcID must be a UUID", http.StatusBadRequest)
			return
		}
		detail, err := vpcs.GetVPC(r.Context(), r.PathValue("projectID"), vpcID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "VPC catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, detail)
	}
}

func createVPC(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			ZoneID                    string `json:"zone_id"`
			Name                      string `json:"name"`
			CIDR                      string `json:"cidr"`
			ExternalProviderNetworkID string `json:"external_provider_network_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok || !catalog.ValidUUID(input.ZoneID) ||
			(input.ExternalProviderNetworkID != "" && !catalog.ValidUUID(input.ExternalProviderNetworkID)) {
			writeProblem(w, "valid name, zone_id, and optional external_provider_network_id are required", http.StatusBadRequest)
			return
		}
		item, err := vpcs.CreateVPC(r.Context(), catalog.VPCSpec{
			ProjectID:                 r.PathValue("projectID"),
			ZoneID:                    input.ZoneID,
			Name:                      name,
			CIDR:                      input.CIDR,
			ExternalProviderNetworkID: input.ExternalProviderNetworkID,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "VPC specification or CIDR is invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "zone, project, or provider network not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrOfferingUnavailable) {
			writeProblem(w, "external provider network is unavailable", http.StatusUnprocessableEntity)
			return
		}
		if errors.Is(err, catalog.ErrQuotaExceeded) || errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "VPC name conflicts or public IPv4 pool/quota exhausted", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VPC could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/vpcs/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			VPC catalog.VPC `json:"vpc"`
		}{item})
	}
}

func updateVPC(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID := r.PathValue("vpcID")
		if !catalog.ValidUUID(vpcID) {
			writeProblem(w, "vpcID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			Name string `json:"name"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid name is required", http.StatusBadRequest)
			return
		}
		item, err := vpcs.UpdateVPC(r.Context(), r.PathValue("projectID"), vpcID, name)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "valid name is required", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "VPC name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VPC could not be updated", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			VPC catalog.VPC `json:"vpc"`
		}{item})
	}
}

func deleteVPC(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID := r.PathValue("vpcID")
		if !catalog.ValidUUID(vpcID) {
			writeProblem(w, "vpcID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := vpcs.DeleteVPC(r.Context(), r.PathValue("projectID"), vpcID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "VPC still has active subnets, peerings, or load balancers", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VPC could not be deleted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			VPC catalog.VPC `json:"vpc"`
		}{item})
	}
}

func deleteNetwork(projects catalog.NetworkCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if projects == nil {
			writeProblem(w, "networks are not configured", http.StatusServiceUnavailable)
			return
		}
		networkID := r.PathValue("networkID")
		if !catalog.ValidUUID(networkID) {
			writeProblem(w, "networkID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := projects.DeleteNetwork(r.Context(), r.PathValue("projectID"), networkID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "network not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "network still has active ports", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "network could not be deleted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			Network catalog.Network `json:"network"`
		}{item})
	}
}

func addVPCRoute(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID := r.PathValue("vpcID")
		if !catalog.ValidUUID(vpcID) {
			writeProblem(w, "vpcID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			DestinationCIDR string `json:"destination_cidr"`
			NextHop         string `json:"next_hop"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := vpcs.AddVPCRoute(r.Context(), catalog.VPCRouteSpec{
			ProjectID:       r.PathValue("projectID"),
			VPCID:           vpcID,
			DestinationCIDR: input.DestinationCIDR,
			NextHop:         input.NextHop,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "valid destination_cidr and next_hop IPv4 address are required", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "route for destination_cidr already exists or VPC is deleting", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VPC route could not be persisted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Route catalog.VPCRoute `json:"route"`
		}{item})
	}
}

func deleteVPCRoute(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		vpcID, routeID := r.PathValue("vpcID"), r.PathValue("routeID")
		if !catalog.ValidUUID(vpcID) || !catalog.ValidUUID(routeID) {
			writeProblem(w, "vpcID and routeID must be UUIDs", http.StatusBadRequest)
			return
		}
		err := vpcs.DeleteVPCRoute(r.Context(), r.PathValue("projectID"), vpcID, routeID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC route not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "VPC route could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listVPCPeerings(vpcs catalog.VPCs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := vpcs.ListVPCPeerings(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "VPC peering catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			VPCPeerings []catalog.VPCPeering `json:"vpc_peerings"`
		}{items})
	}
}

func createVPCPeering(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			ZoneID string `json:"zone_id"`
			Name   string `json:"name"`
			VPCAID string `json:"vpc_a_id"`
			VPCBID string `json:"vpc_b_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok || !catalog.ValidUUID(input.ZoneID) || !catalog.ValidUUID(input.VPCAID) || !catalog.ValidUUID(input.VPCBID) {
			writeProblem(w, "valid name, zone_id, vpc_a_id, and vpc_b_id are required", http.StatusBadRequest)
			return
		}
		item, err := vpcs.CreateVPCPeering(r.Context(), catalog.VPCPeeringSpec{
			ProjectID: r.PathValue("projectID"),
			ZoneID:    input.ZoneID,
			Name:      name,
			VPCAID:    input.VPCAID,
			VPCBID:    input.VPCBID,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "VPC peering specification is invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC not found in project and zone", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "VPC peering name conflicts or VPC CIDRs overlap", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VPC peering could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/vpc-peerings/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			VPCPeering catalog.VPCPeering `json:"vpc_peering"`
		}{item})
	}
}

func deleteVPCPeering(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		peeringID := r.PathValue("peeringID")
		if !catalog.ValidUUID(peeringID) {
			writeProblem(w, "peeringID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := vpcs.DeleteVPCPeering(r.Context(), r.PathValue("projectID"), peeringID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC peering not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "VPC peering could not be deleted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			VPCPeering catalog.VPCPeering `json:"vpc_peering"`
		}{item})
	}
}

func listLoadBalancers(vpcs catalog.VPCs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := vpcs.ListLoadBalancers(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "load balancer catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			LoadBalancers []catalog.LoadBalancer `json:"load_balancers"`
		}{items})
	}
}

func createLoadBalancer(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			VPCID    string                        `json:"vpc_id"`
			Name     string                        `json:"name"`
			VIP      string                        `json:"vip"`
			Protocol string                        `json:"protocol"`
			VIPPort  int                           `json:"vip_port"`
			Backends []catalog.LoadBalancerBackend `json:"backends"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok || !catalog.ValidUUID(input.VPCID) {
			writeProblem(w, "valid name, vpc_id, vip, protocol, and vip_port are required", http.StatusBadRequest)
			return
		}
		item, err := vpcs.CreateLoadBalancer(r.Context(), catalog.LoadBalancerSpec{
			ProjectID: r.PathValue("projectID"),
			VPCID:     input.VPCID,
			Name:      name,
			VIP:       input.VIP,
			Protocol:  input.Protocol,
			VIPPort:   input.VIPPort,
			Backends:  input.Backends,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "load balancer specification is invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "VPC not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "load balancer name or VIP conflicts or VPC is deleting", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "load balancer could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/load-balancers/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			LoadBalancer catalog.LoadBalancer `json:"load_balancer"`
		}{item})
	}
}

func updateLoadBalancerBackends(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		lbID := r.PathValue("loadBalancerID")
		if !catalog.ValidUUID(lbID) {
			writeProblem(w, "loadBalancerID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			Backends []catalog.LoadBalancerBackend `json:"backends"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := vpcs.UpdateLoadBalancerBackends(r.Context(), r.PathValue("projectID"), lbID, input.Backends)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "load balancer backends are invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "load balancer not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "load balancer could not be updated", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			LoadBalancer catalog.LoadBalancer `json:"load_balancer"`
		}{item})
	}
}

func deleteLoadBalancer(vpcs catalog.VPCs) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if vpcs == nil {
			writeProblem(w, "VPCs are not configured", http.StatusServiceUnavailable)
			return
		}
		lbID := r.PathValue("loadBalancerID")
		if !catalog.ValidUUID(lbID) {
			writeProblem(w, "loadBalancerID must be a UUID", http.StatusBadRequest)
			return
		}
		item, err := vpcs.DeleteLoadBalancer(r.Context(), r.PathValue("projectID"), lbID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "load balancer not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "load balancer could not be deleted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			LoadBalancer catalog.LoadBalancer `json:"load_balancer"`
		}{item})
	}
}
