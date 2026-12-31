package controller

import (
	"errors"
	"net/http"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func writeAdvancedNetErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid advanced network specification"), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "referenced network resource not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, "resource conflicts with existing configuration"), http.StatusConflict)
	default:
		writeProblem(w, fallback, http.StatusInternalServerError)
	}
}

func listPortForwardingRules(store catalog.AdvancedNetworkStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListPortForwardingRules(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeAdvancedNetErr(w, err, "port forwarding rules unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Rules []catalog.PortForwardingRule `json:"rules"`
		}{items})
	}
}

func createPortForwardingRule(store catalog.AdvancedNetworkStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			FloatingIPID string `json:"floating_ip_id"`
			Name         string `json:"name"`
			Protocol     string `json:"protocol"`
			PublicPort   int    `json:"public_port"`
			TargetIP     string `json:"target_ip"`
			PrivatePort  int    `json:"private_port"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid rule name is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreatePortForwardingRule(r.Context(), catalog.PortForwardingRuleSpec{
			ProjectID:    r.PathValue("projectID"),
			FloatingIPID: input.FloatingIPID,
			Name:         name,
			Protocol:     input.Protocol,
			PublicPort:   input.PublicPort,
			TargetIP:     input.TargetIP,
			PrivatePort:  input.PrivatePort,
		})
		if err != nil {
			writeAdvancedNetErr(w, err, "port forwarding rule could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/port-forwarding/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Rule catalog.PortForwardingRule `json:"rule"`
		}{item})
	}
}

func deletePortForwardingRule(store catalog.AdvancedNetworkStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeletePortForwardingRule(r.Context(), r.PathValue("projectID"), r.PathValue("ruleID")); err != nil {
			writeAdvancedNetErr(w, err, "port forwarding rule could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listVPNTunnels(store catalog.AdvancedNetworkStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListVPNTunnels(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeAdvancedNetErr(w, err, "VPN tunnels unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Tunnels []catalog.VPNTunnel `json:"tunnels"`
		}{items})
	}
}

func createVPNTunnel(store catalog.AdvancedNetworkStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			VPCID         string `json:"vpc_id"`
			Name          string `json:"name"`
			Protocol      string `json:"protocol"`
			PeerGatewayIP string `json:"peer_gateway_ip"`
			PeerCIDR      string `json:"peer_cidr"`
			IKEPolicy     string `json:"ike_policy"`
			ESPPolicy     string `json:"esp_policy"`
			PreSharedKey  string `json:"pre_shared_key"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid VPN tunnel name is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateVPNTunnel(r.Context(), catalog.VPNTunnelSpec{
			ProjectID:     r.PathValue("projectID"),
			VPCID:         input.VPCID,
			Name:          name,
			Protocol:      input.Protocol,
			PeerGatewayIP: input.PeerGatewayIP,
			PeerCIDR:      input.PeerCIDR,
			IKEPolicy:     input.IKEPolicy,
			ESPPolicy:     input.ESPPolicy,
			PreSharedKey:  input.PreSharedKey,
		})
		if err != nil {
			writeAdvancedNetErr(w, err, "VPN tunnel could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/vpn-tunnels/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Tunnel catalog.VPNTunnel `json:"tunnel"`
		}{item})
	}
}

func deleteVPNTunnel(store catalog.AdvancedNetworkStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeleteVPNTunnel(r.Context(), r.PathValue("projectID"), r.PathValue("tunnelID")); err != nil {
			writeAdvancedNetErr(w, err, "VPN tunnel could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listBGPPeers(store catalog.AdvancedNetworkStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListBGPPeers(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeAdvancedNetErr(w, err, "BGP peers unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Peers []catalog.BGPPeer `json:"peers"`
		}{items})
	}
}

func createBGPPeer(store catalog.AdvancedNetworkStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input struct {
			VPCID            string `json:"vpc_id"`
			Name             string `json:"name"`
			LocalASN         int64  `json:"local_asn"`
			PeerASN          int64  `json:"peer_asn"`
			PeerIP           string `json:"peer_ip"`
			HoldTimeSeconds  int    `json:"hold_time_seconds"`
			AdvertiseSubnets *bool  `json:"advertise_subnets"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid BGP peer name is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateBGPPeer(r.Context(), catalog.BGPPeerSpec{
			ProjectID:        r.PathValue("projectID"),
			VPCID:            input.VPCID,
			Name:             name,
			LocalASN:         input.LocalASN,
			PeerASN:          input.PeerASN,
			PeerIP:           input.PeerIP,
			HoldTimeSeconds:  input.HoldTimeSeconds,
			AdvertiseSubnets: input.AdvertiseSubnets,
		})
		if err != nil {
			writeAdvancedNetErr(w, err, "BGP peer could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/bgp-peers/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Peer catalog.BGPPeer `json:"peer"`
		}{item})
	}
}

func deleteBGPPeer(store catalog.AdvancedNetworkStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if err := store.DeleteBGPPeer(r.Context(), r.PathValue("projectID"), r.PathValue("peerID")); err != nil {
			writeAdvancedNetErr(w, err, "BGP peer could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listUsageRecords(store catalog.AdvancedNetworkStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListUsageRecords(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeAdvancedNetErr(w, err, "usage records unavailable")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Records []catalog.UsageRecord `json:"records"`
		}{items})
	}
}

func captureUsageSnapshot(store catalog.AdvancedNetworkStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		items, err := store.CaptureUsageSnapshot(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeAdvancedNetErr(w, err, "usage snapshot failed")
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Records []catalog.UsageRecord `json:"records"`
		}{items})
	}
}
