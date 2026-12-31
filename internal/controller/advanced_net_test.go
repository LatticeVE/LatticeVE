package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeAdvancedNetStore struct {
	pfRules []catalog.PortForwardingRule
	vpns    []catalog.VPNTunnel
	bgps    []catalog.BGPPeer
	usage   []catalog.UsageRecord
}

func (f *fakeAdvancedNetStore) ListPortForwardingRules(_ context.Context, _ string) ([]catalog.PortForwardingRule, error) {
	return f.pfRules, nil
}

func (f *fakeAdvancedNetStore) CreatePortForwardingRule(_ context.Context, spec catalog.PortForwardingRuleSpec) (catalog.PortForwardingRule, error) {
	r := catalog.PortForwardingRule{
		ID: "00000000-0000-4000-8000-000000000901", ProjectID: spec.ProjectID, FloatingIPID: spec.FloatingIPID,
		Name: spec.Name, Protocol: spec.Protocol, PublicPort: spec.PublicPort, TargetIP: spec.TargetIP, PrivatePort: spec.PrivatePort,
		State: "ready", CreatedAt: time.Now().UTC(),
	}
	f.pfRules = append(f.pfRules, r)
	return r, nil
}

func (f *fakeAdvancedNetStore) DeletePortForwardingRule(_ context.Context, _, _ string) error {
	f.pfRules = nil
	return nil
}

func (f *fakeAdvancedNetStore) ListVPNTunnels(_ context.Context, _ string) ([]catalog.VPNTunnel, error) {
	return f.vpns, nil
}

func (f *fakeAdvancedNetStore) CreateVPNTunnel(_ context.Context, spec catalog.VPNTunnelSpec) (catalog.VPNTunnel, error) {
	v := catalog.VPNTunnel{
		ID: "00000000-0000-4000-8000-000000000902", ProjectID: spec.ProjectID, VPCID: spec.VPCID, Name: spec.Name,
		Protocol: "ipsec", PeerGatewayIP: spec.PeerGatewayIP, PeerCIDR: spec.PeerCIDR, HasPSK: spec.PreSharedKey != "",
		State: "ready", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	f.vpns = append(f.vpns, v)
	return v, nil
}

func (f *fakeAdvancedNetStore) DeleteVPNTunnel(_ context.Context, _, _ string) error {
	f.vpns = nil
	return nil
}

func (f *fakeAdvancedNetStore) ListBGPPeers(_ context.Context, _ string) ([]catalog.BGPPeer, error) {
	return f.bgps, nil
}

func (f *fakeAdvancedNetStore) CreateBGPPeer(_ context.Context, spec catalog.BGPPeerSpec) (catalog.BGPPeer, error) {
	p := catalog.BGPPeer{
		ID: "00000000-0000-4000-8000-000000000903", ProjectID: spec.ProjectID, VPCID: spec.VPCID, Name: spec.Name,
		LocalASN: spec.LocalASN, PeerASN: spec.PeerASN, PeerIP: spec.PeerIP, HoldTimeSeconds: 90, AdvertiseSubnets: true,
		State: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	f.bgps = append(f.bgps, p)
	return p, nil
}

func (f *fakeAdvancedNetStore) DeleteBGPPeer(_ context.Context, _, _ string) error {
	f.bgps = nil
	return nil
}

func (f *fakeAdvancedNetStore) ListUsageRecords(_ context.Context, _ string) ([]catalog.UsageRecord, error) {
	return f.usage, nil
}

func (f *fakeAdvancedNetStore) CaptureUsageSnapshot(_ context.Context, projectID string) ([]catalog.UsageRecord, error) {
	rec := catalog.UsageRecord{
		ID: "00000000-0000-4000-8000-000000000904", ProjectID: projectID, ResourceType: "compute.instance",
		Metric: "active_instances", Quantity: 2, Unit: "instances",
		PeriodStart: time.Now().UTC().Add(-time.Hour), PeriodEnd: time.Now().UTC(), CreatedAt: time.Now().UTC(),
	}
	f.usage = []catalog.UsageRecord{rec}
	return f.usage, nil
}

func TestAdvancedNetRoutes(t *testing.T) {
	store := &fakeAdvancedNetStore{}
	auth := allowAllProjectsAuth{}
	hDefault := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		AdvancedNet:       store,
	})
	h := HandlerWithOptions(HandlerOptions{
		Authenticator:            auth,
		Authorizer:               auth,
		AccountAuthorizer:        auth,
		AdvancedNet:              store,
		EnableExperimentalVPNBGP: true,
	})
	projID := "00000000-0000-4000-8000-000000000101"
	fipID := "00000000-0000-4000-8000-000000000102"
	vpcID := "00000000-0000-4000-8000-000000000103"

	doWith := func(handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer tok")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		return doWith(h, method, path, body)
	}

	if w := doWith(hDefault, http.MethodPost, "/api/v1/projects/"+projID+"/vpn-tunnels", map[string]any{
		"vpc_id": vpcID, "name": "hq-vpn", "protocol": "ipsec", "peer_gateway_ip": "203.0.113.5", "peer_cidr": "192.168.50.0/24", "pre_shared_key": "secret123",
	}); w.Code != http.StatusNotImplemented {
		t.Fatalf("create vpn default = %d %s, want 501", w.Code, w.Body.String())
	}
	if w := doWith(hDefault, http.MethodPost, "/api/v1/projects/"+projID+"/bgp-peers", map[string]any{
		"vpc_id": vpcID, "name": "tor-1", "local_asn": 65001, "peer_asn": 65002, "peer_ip": "10.255.0.1",
	}); w.Code != http.StatusNotImplemented {
		t.Fatalf("create bgp default = %d %s, want 501", w.Code, w.Body.String())
	}

	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/port-forwarding", map[string]any{
		"floating_ip_id": fipID, "name": "https-in", "protocol": "tcp", "public_port": 443, "target_ip": "10.10.1.10", "private_port": 8443,
	}); w.Code != http.StatusCreated {
		t.Fatalf("create pf = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, "/api/v1/projects/"+projID+"/port-forwarding/00000000-0000-4000-8000-000000000901", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete pf = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/vpn-tunnels", map[string]any{
		"vpc_id": vpcID, "name": "hq-vpn", "protocol": "ipsec", "peer_gateway_ip": "203.0.113.5", "peer_cidr": "192.168.50.0/24", "pre_shared_key": "secret123",
	}); w.Code != http.StatusCreated {
		t.Fatalf("create vpn = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, "/api/v1/projects/"+projID+"/vpn-tunnels/00000000-0000-4000-8000-000000000902", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete vpn = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/bgp-peers", map[string]any{
		"vpc_id": vpcID, "name": "tor-1", "local_asn": 65001, "peer_asn": 65002, "peer_ip": "10.255.0.1",
	}); w.Code != http.StatusCreated {
		t.Fatalf("create bgp = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, "/api/v1/projects/"+projID+"/bgp-peers/00000000-0000-4000-8000-000000000903", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete bgp = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/usage/snapshot", nil); w.Code != http.StatusCreated {
		t.Fatalf("capture usage = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodGet, "/api/v1/projects/"+projID+"/usage", nil); w.Code != http.StatusOK {
		t.Fatalf("list usage = %d %s", w.Code, w.Body.String())
	}
}
