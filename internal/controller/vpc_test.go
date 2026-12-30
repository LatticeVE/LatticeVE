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

type fakeVPCStore struct {
	vpcs     map[string]catalog.VPC
	routes   map[string]catalog.VPCRoute
	peerings map[string]catalog.VPCPeering
	lbs      map[string]catalog.LoadBalancer
}

func (f *fakeVPCStore) ListVPCs(_ context.Context, projectID string) ([]catalog.VPC, error) {
	var out []catalog.VPC
	for _, v := range f.vpcs {
		if v.ProjectID == projectID {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f *fakeVPCStore) GetVPC(_ context.Context, projectID, vpcID string) (catalog.VPCDetail, error) {
	v, ok := f.vpcs[vpcID]
	if !ok || v.ProjectID != projectID {
		return catalog.VPCDetail{}, catalog.ErrNotFound
	}
	var routes []catalog.VPCRoute
	for _, r := range f.routes {
		if r.VPCID == vpcID {
			routes = append(routes, r)
		}
	}
	return catalog.VPCDetail{VPC: v, Routes: routes}, nil
}

func (f *fakeVPCStore) CreateVPC(_ context.Context, spec catalog.VPCSpec) (catalog.VPC, error) {
	v := catalog.VPC{
		ID: "00000000-0000-4000-8000-000000000401", ProjectID: spec.ProjectID, ZoneID: spec.ZoneID,
		Name: spec.Name, CIDR: spec.CIDR, ExternalProviderNetworkID: spec.ExternalProviderNetworkID,
		State: "pending", DesiredGeneration: 1, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	f.vpcs[v.ID] = v
	return v, nil
}

func (f *fakeVPCStore) UpdateVPC(_ context.Context, projectID, vpcID, name string) (catalog.VPC, error) {
	v, ok := f.vpcs[vpcID]
	if !ok || v.ProjectID != projectID {
		return catalog.VPC{}, catalog.ErrNotFound
	}
	for id, other := range f.vpcs {
		if id != vpcID && other.ProjectID == projectID && other.Name == name {
			return catalog.VPC{}, catalog.ErrConflict
		}
	}
	v.Name = name
	v.UpdatedAt = time.Now()
	f.vpcs[vpcID] = v
	return v, nil
}

func (f *fakeVPCStore) DeleteVPC(_ context.Context, projectID, vpcID string) (catalog.VPC, error) {
	v, ok := f.vpcs[vpcID]
	if !ok || v.ProjectID != projectID {
		return catalog.VPC{}, catalog.ErrNotFound
	}
	v.State = "deleting"
	f.vpcs[vpcID] = v
	return v, nil
}

func (f *fakeVPCStore) AddVPCRoute(_ context.Context, spec catalog.VPCRouteSpec) (catalog.VPCRoute, error) {
	r := catalog.VPCRoute{
		ID: "00000000-0000-4000-8000-000000000402", VPCID: spec.VPCID, ProjectID: spec.ProjectID,
		DestinationCIDR: spec.DestinationCIDR, NextHop: spec.NextHop, CreatedAt: time.Now(),
	}
	f.routes[r.ID] = r
	return r, nil
}

func (f *fakeVPCStore) DeleteVPCRoute(_ context.Context, _, _, routeID string) error {
	if _, ok := f.routes[routeID]; !ok {
		return catalog.ErrNotFound
	}
	delete(f.routes, routeID)
	return nil
}

func (f *fakeVPCStore) ListVPCPeerings(_ context.Context, projectID string) ([]catalog.VPCPeering, error) {
	var out []catalog.VPCPeering
	for _, p := range f.peerings {
		if p.ProjectID == projectID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeVPCStore) CreateVPCPeering(_ context.Context, spec catalog.VPCPeeringSpec) (catalog.VPCPeering, error) {
	p := catalog.VPCPeering{
		ID: "00000000-0000-4000-8000-000000000403", ProjectID: spec.ProjectID, ZoneID: spec.ZoneID,
		Name: spec.Name, VPCAID: spec.VPCAID, VPCBID: spec.VPCBID, TransitCIDR: "169.254.1.0/30",
		State: "pending", DesiredGeneration: 1, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	f.peerings[p.ID] = p
	return p, nil
}

func (f *fakeVPCStore) DeleteVPCPeering(_ context.Context, projectID, peeringID string) (catalog.VPCPeering, error) {
	p, ok := f.peerings[peeringID]
	if !ok || p.ProjectID != projectID {
		return catalog.VPCPeering{}, catalog.ErrNotFound
	}
	p.State = "deleting"
	f.peerings[peeringID] = p
	return p, nil
}

func (f *fakeVPCStore) ListLoadBalancers(_ context.Context, projectID string) ([]catalog.LoadBalancer, error) {
	var out []catalog.LoadBalancer
	for _, lb := range f.lbs {
		if lb.ProjectID == projectID {
			out = append(out, lb)
		}
	}
	return out, nil
}

func (f *fakeVPCStore) CreateLoadBalancer(_ context.Context, spec catalog.LoadBalancerSpec) (catalog.LoadBalancer, error) {
	lb := catalog.LoadBalancer{
		ID: "00000000-0000-4000-8000-000000000404", ProjectID: spec.ProjectID, ZoneID: "00000000-0000-4000-8000-000000000010",
		VPCID: spec.VPCID, Name: spec.Name, VIP: spec.VIP, Protocol: spec.Protocol, VIPPort: spec.VIPPort,
		Backends: spec.Backends, State: "pending", DesiredGeneration: 1, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	f.lbs[lb.ID] = lb
	return lb, nil
}

func (f *fakeVPCStore) UpdateLoadBalancerBackends(_ context.Context, projectID, lbID string, backends []catalog.LoadBalancerBackend) (catalog.LoadBalancer, error) {
	lb, ok := f.lbs[lbID]
	if !ok || lb.ProjectID != projectID {
		return catalog.LoadBalancer{}, catalog.ErrNotFound
	}
	lb.Backends = backends
	lb.DesiredGeneration++
	f.lbs[lbID] = lb
	return lb, nil
}

func (f *fakeVPCStore) DeleteLoadBalancer(_ context.Context, projectID, lbID string) (catalog.LoadBalancer, error) {
	lb, ok := f.lbs[lbID]
	if !ok || lb.ProjectID != projectID {
		return catalog.LoadBalancer{}, catalog.ErrNotFound
	}
	lb.State = "deleting"
	f.lbs[lbID] = lb
	return lb, nil
}

func TestVPCRoutesPeeringAndLoadBalancers(t *testing.T) {
	projID := "00000000-0000-4000-8000-000000000001"
	zoneID := "00000000-0000-4000-8000-000000000010"
	vpcB := "00000000-0000-4000-8000-000000000499"
	auth := allowAllProjectsAuth{}
	vpcStore := &fakeVPCStore{
		vpcs:     map[string]catalog.VPC{},
		routes:   map[string]catalog.VPCRoute{},
		peerings: map[string]catalog.VPCPeering{},
		lbs:      map[string]catalog.LoadBalancer{},
	}

	h := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		VPCs:              vpcStore,
	})

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer tok")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	w := req(http.MethodPost, "/api/v1/projects/"+projID+"/vpcs", map[string]any{
		"zone_id": zoneID, "name": "app-vpc", "cidr": "10.110.0.0/16",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create VPC status = %d: %s", w.Code, w.Body.String())
	}
	vpcID := "00000000-0000-4000-8000-000000000401"

	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/routes", map[string]any{
		"destination_cidr": "172.16.0.0/16", "next_hop": "10.110.1.254",
	}); w.Code != http.StatusCreated {
		t.Fatalf("add VPC route status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/projects/"+projID+"/vpcs/"+vpcID, nil); w.Code != http.StatusOK {
		t.Fatalf("get VPC status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/routes/00000000-0000-4000-8000-000000000402", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete VPC route status = %d: %s", w.Code, w.Body.String())
	}

	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/vpc-peerings", map[string]any{
		"zone_id": zoneID, "name": "app-db", "vpc_a_id": vpcID, "vpc_b_id": vpcB,
	}); w.Code != http.StatusCreated {
		t.Fatalf("create peering status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/vpc-peerings/00000000-0000-4000-8000-000000000403", nil); w.Code != http.StatusAccepted {
		t.Fatalf("delete peering status = %d: %s", w.Code, w.Body.String())
	}

	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/load-balancers", map[string]any{
		"vpc_id": vpcID, "name": "web-lb", "vip": "10.110.1.100", "protocol": "tcp", "vip_port": 80,
		"backends": []map[string]any{{"ip": "10.110.2.10", "port": 8080}},
	}); w.Code != http.StatusCreated {
		t.Fatalf("create LB status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPut, "/api/v1/projects/"+projID+"/load-balancers/00000000-0000-4000-8000-000000000404", map[string]any{
		"backends": []map[string]any{{"ip": "10.110.2.10", "port": 8080}, {"ip": "10.110.2.11", "port": 8080}},
	}); w.Code != http.StatusOK {
		t.Fatalf("update LB status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/load-balancers/00000000-0000-4000-8000-000000000404", nil); w.Code != http.StatusAccepted {
		t.Fatalf("delete LB status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPatch, "/api/v1/projects/"+projID+"/vpcs/"+vpcID, map[string]any{
		"name": "renamed-vpc",
	}); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"name":"renamed-vpc"`)) {
		t.Fatalf("rename VPC status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPatch, "/api/v1/projects/"+projID+"/vpcs/"+vpcID, map[string]any{
		"name": "   ",
	}); w.Code != http.StatusBadRequest {
		t.Fatalf("blank rename VPC status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPatch, "/api/v1/projects/"+projID+"/vpcs/00000000-0000-4000-8000-000000000999", map[string]any{
		"name": "missing",
	}); w.Code != http.StatusNotFound {
		t.Fatalf("missing rename VPC status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/vpcs/"+vpcID, nil); w.Code != http.StatusAccepted {
		t.Fatalf("delete VPC status = %d: %s", w.Code, w.Body.String())
	}

	for _, tc := range []struct {
		name string
		cidr string
		want string
	}{
		{"host bits set", "10.20.1.0/16", "10.20.0.0/16"},
		{"prefix too large", "10.0.0.0/8", "/16 and /28"},
		{"prefix too small", "10.20.0.0/29", "/16 and /28"},
		{"ipv6", "fd00::/56", "IPv4 CIDR"},
		{"malformed", "not-a-cidr", "not a valid IPv4 CIDR"},
	} {
		w := req(http.MethodPost, "/api/v1/projects/"+projID+"/vpcs", map[string]any{
			"zone_id": zoneID, "name": "bad-" + tc.name, "cidr": tc.cidr,
		})
		if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(tc.want)) {
			t.Fatalf("create VPC %s (%s): status=%d body=%s want substring %q", tc.name, tc.cidr, w.Code, w.Body.String(), tc.want)
		}
	}
}
