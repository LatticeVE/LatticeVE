package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeSGStore struct {
	sgs  map[string]catalog.SecurityGroup
	Next int
}

func (f *fakeSGStore) ListSecurityGroups(_ context.Context, projectID string) ([]catalog.SecurityGroup, error) {
	var out []catalog.SecurityGroup
	for _, sg := range f.sgs {
		if sg.ProjectID == projectID {
			out = append(out, sg)
		}
	}
	return out, nil
}

func (f *fakeSGStore) GetSecurityGroup(_ context.Context, projectID, sgID string) (catalog.SecurityGroup, error) {
	sg, ok := f.sgs[sgID]
	if !ok || sg.ProjectID != projectID {
		return catalog.SecurityGroup{}, catalog.ErrNotFound
	}
	return sg, nil
}

func (f *fakeSGStore) CreateSecurityGroup(_ context.Context, spec catalog.SecurityGroupSpec) (catalog.SecurityGroup, error) {
	sg := catalog.SecurityGroup{
		ID:                "00000000-0000-4000-8000-000000000101",
		ProjectID:         spec.ProjectID,
		Name:              spec.Name,
		Description:       spec.Description,
		State:             "enabled",
		DesiredGeneration: 1,
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
	}
	f.sgs[sg.ID] = sg
	return sg, nil
}

func (f *fakeSGStore) DeleteSecurityGroup(_ context.Context, projectID, sgID string) (catalog.SecurityGroup, error) {
	sg, ok := f.sgs[sgID]
	if !ok || sg.ProjectID != projectID {
		return catalog.SecurityGroup{}, catalog.ErrNotFound
	}
	sg.State = "deleting"
	sg.DesiredGeneration++
	f.sgs[sgID] = sg
	return sg, nil
}

func (f *fakeSGStore) AddSecurityGroupRule(_ context.Context, spec catalog.SecurityGroupRuleSpec) (catalog.SecurityGroupRule, error) {
	sg, ok := f.sgs[spec.SecurityGroupID]
	if !ok || sg.ProjectID != spec.ProjectID {
		return catalog.SecurityGroupRule{}, catalog.ErrNotFound
	}
	rule := catalog.SecurityGroupRule{
		ID:              "00000000-0000-4000-8000-000000000102",
		ProjectID:       spec.ProjectID,
		SecurityGroupID: spec.SecurityGroupID,
		Direction:       spec.Direction,
		Priority:        spec.Priority,
		Action:          spec.Action,
		Protocol:        spec.Protocol,
		RemoteCIDR:      spec.RemoteCIDR,
		PortStart:       spec.PortStart,
		PortEnd:         spec.PortEnd,
		CreatedAt:       time.Now(),
	}
	sg.Rules = append(sg.Rules, rule)
	f.sgs[sg.ID] = sg
	return rule, nil
}

func (f *fakeSGStore) DeleteSecurityGroupRule(_ context.Context, projectID, sgID, ruleID string) error {
	sg, ok := f.sgs[sgID]
	if !ok || sg.ProjectID != projectID {
		return catalog.ErrNotFound
	}
	for i, r := range sg.Rules {
		if r.ID == ruleID {
			sg.Rules = append(sg.Rules[:i], sg.Rules[i+1:]...)
			f.sgs[sgID] = sg
			return nil
		}
	}
	return catalog.ErrNotFound
}

func (f *fakeSGStore) AttachPortSecurityGroup(_ context.Context, projectID, portID, sgID string) error {
	sg, ok := f.sgs[sgID]
	if !ok || sg.ProjectID != projectID {
		return catalog.ErrNotFound
	}
	sg.PortIDs = append(sg.PortIDs, portID)
	f.sgs[sgID] = sg
	return nil
}

func (f *fakeSGStore) DetachPortSecurityGroup(_ context.Context, projectID, portID, sgID string) error {
	sg, ok := f.sgs[sgID]
	if !ok || sg.ProjectID != projectID {
		return catalog.ErrNotFound
	}
	for i, id := range sg.PortIDs {
		if id == portID {
			sg.PortIDs = append(sg.PortIDs[:i], sg.PortIDs[i+1:]...)
			f.sgs[sgID] = sg
			return nil
		}
	}
	return catalog.ErrNotFound
}

type fakeFIPStore struct {
	fips map[string]catalog.FloatingIP
}

func (f *fakeFIPStore) ListFloatingIPs(_ context.Context, projectID string) ([]catalog.FloatingIP, error) {
	var out []catalog.FloatingIP
	for _, fip := range f.fips {
		if fip.ProjectID == projectID {
			out = append(out, fip)
		}
	}
	return out, nil
}

func (f *fakeFIPStore) CreateFloatingIP(_ context.Context, spec catalog.FloatingIPCreateSpec) (catalog.FloatingIP, error) {
	fip := catalog.FloatingIP{
		ID:                "00000000-0000-4000-8000-000000000201",
		ProjectID:         spec.ProjectID,
		ZoneID:            "00000000-0000-4000-8000-000000000010",
		ProviderNetworkID: spec.ProviderNetworkID,
		Address:           "192.168.1.220",
		State:             "ready",
		DesiredGeneration: 1,
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
	}
	f.fips[fip.ID] = fip
	return fip, nil
}

func (f *fakeFIPStore) AssociateFloatingIP(_ context.Context, projectID, fipID, portID string) (catalog.FloatingIP, error) {
	fip, ok := f.fips[fipID]
	if !ok || fip.ProjectID != projectID {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	fip.PortID = portID
	fip.NetworkID = "00000000-0000-4000-8000-000000000030"
	fip.FixedIP = "10.200.0.10"
	fip.DesiredGeneration++
	f.fips[fipID] = fip
	return fip, nil
}

func (f *fakeFIPStore) DisassociateFloatingIP(_ context.Context, projectID, fipID string) (catalog.FloatingIP, error) {
	fip, ok := f.fips[fipID]
	if !ok || fip.ProjectID != projectID {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	fip.PortID = ""
	fip.NetworkID = ""
	fip.FixedIP = ""
	fip.DesiredGeneration++
	f.fips[fipID] = fip
	return fip, nil
}

func (f *fakeFIPStore) DeleteFloatingIP(_ context.Context, projectID, fipID string) (catalog.FloatingIP, error) {
	fip, ok := f.fips[fipID]
	if !ok || fip.ProjectID != projectID {
		return catalog.FloatingIP{}, catalog.ErrNotFound
	}
	fip.State = "deleting"
	fip.DesiredGeneration++
	f.fips[fipID] = fip
	return fip, nil
}

type fakeProjCatalog struct {
	templates    []catalog.Template
	vmOfferings  []catalog.VMOffering
	netOfferings []catalog.NetworkOffering
}

func (f *fakeProjCatalog) ListProjectTemplates(context.Context, string) ([]catalog.Template, error) {
	return f.templates, nil
}

func (f *fakeProjCatalog) CreateProjectTemplate(_ context.Context, spec catalog.TemplateSpec) (catalog.Template, error) {
	t := catalog.Template{
		ID:                 "00000000-0000-4000-8000-000000000301",
		ProjectID:          spec.ProjectID,
		Name:               spec.Name,
		ImageRef:           spec.ImageRef,
		OSType:             spec.OSType,
		Format:             spec.Format,
		MinimumCPUs:        spec.MinimumCPUs,
		MinimumMemoryBytes: spec.MinimumMemoryBytes,
		State:              "preparing",
	}
	f.templates = append(f.templates, t)
	return t, nil
}

func (f *fakeProjCatalog) TemplateOwnedByProject(_ context.Context, projectID, templateID string) (bool, error) {
	for _, t := range f.templates {
		if t.ID == templateID && t.ProjectID == projectID {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeProjCatalog) ListProjectVMOfferings(context.Context, string) ([]catalog.VMOffering, error) {
	return f.vmOfferings, nil
}

func (f *fakeProjCatalog) CreateProjectVMOffering(_ context.Context, spec catalog.VMOfferingSpec) (catalog.VMOffering, error) {
	o := catalog.VMOffering{
		ID:            "00000000-0000-4000-8000-000000000302",
		ProjectID:     spec.ProjectID,
		Name:          spec.Name,
		CPUs:          spec.CPUs,
		MemoryBytes:   spec.MemoryBytes,
		RootDiskBytes: spec.RootDiskBytes,
		State:         "enabled",
	}
	f.vmOfferings = append(f.vmOfferings, o)
	return o, nil
}

func (f *fakeProjCatalog) DeleteProjectVMOffering(_ context.Context, projectID, offeringID string) error {
	for i, o := range f.vmOfferings {
		if o.ID == offeringID && o.ProjectID == projectID {
			f.vmOfferings = append(f.vmOfferings[:i], f.vmOfferings[i+1:]...)
			return nil
		}
	}
	return catalog.ErrNotFound
}

func (f *fakeProjCatalog) DeleteProjectNetworkOffering(_ context.Context, projectID, offeringID string) error {
	for i, o := range f.netOfferings {
		if o.ID == offeringID && o.ProjectID == projectID {
			f.netOfferings = append(f.netOfferings[:i], f.netOfferings[i+1:]...)
			return nil
		}
	}
	return catalog.ErrNotFound
}

func (f *fakeProjCatalog) ListProjectNetworkOfferings(context.Context, string) ([]catalog.NetworkOffering, error) {
	return f.netOfferings, nil
}

func (f *fakeProjCatalog) CreateProjectNetworkOffering(_ context.Context, spec catalog.NetworkOfferingSpec) (catalog.NetworkOffering, error) {
	o := catalog.NetworkOffering{
		ID:           "00000000-0000-4000-8000-000000000303",
		ProjectID:    spec.ProjectID,
		Name:         spec.Name,
		Topology:     spec.Topology,
		IPv4Enabled:  spec.IPv4Enabled,
		DHCP4Enabled: spec.DHCP4Enabled,
		State:        "enabled",
	}
	f.netOfferings = append(f.netOfferings, o)
	return o, nil
}

type allowAllProjectsAuth struct{}

func (allowAllProjectsAuth) Authenticate(context.Context, string) (authn.Principal, error) {
	return authn.Principal{Issuer: "https://idp.test", Subject: "admin", Type: "user"}, nil
}

func (allowAllProjectsAuth) SystemAccess(context.Context, string, string, authz.Permission) (bool, error) {
	return true, nil
}

func (allowAllProjectsAuth) AccountAccess(context.Context, string, string, string, authz.Permission) (bool, error) {
	return true, nil
}

func (allowAllProjectsAuth) ProjectAccess(context.Context, string, string, string, authz.Permission) (bool, error) {
	return true, nil
}

func TestHardMultiTenancyRoutes(t *testing.T) {
	projID := "00000000-0000-4000-8000-000000000001"
	portID := "00000000-0000-4000-8000-000000000002"
	provID := "00000000-0000-4000-8000-000000000003"

	sgStore := &fakeSGStore{sgs: map[string]catalog.SecurityGroup{}}
	fipStore := &fakeFIPStore{fips: map[string]catalog.FloatingIP{}}
	projCat := &fakeProjCatalog{}
	auth := allowAllProjectsAuth{}

	h := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		SecurityGroups:    sgStore,
		FloatingIPs:       fipStore,
		ProjectCatalog:    projCat,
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

	// 1. Security Groups CRUD + Rules + Port attach/detach
	w := req(http.MethodPost, "/api/v1/projects/"+projID+"/security-groups", map[string]any{"name": "web-sg", "description": "web"})
	if w.Code != http.StatusCreated {
		t.Fatalf("create SG status = %d: %s", w.Code, w.Body.String())
	}
	var sgResp struct {
		SecurityGroup catalog.SecurityGroup `json:"security_group"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &sgResp)
	sgID := sgResp.SecurityGroup.ID

	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/security-groups/"+sgID+"/rules", map[string]any{
		"direction": "ingress", "protocol": "tcp", "remote_cidr": "0.0.0.0/0", "port_start": 443, "port_end": 443, "action": "allow", "priority": 1000,
	}); w.Code != http.StatusCreated {
		t.Fatalf("add SG rule status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/ports/"+portID+"/security-groups", map[string]any{"security_group_id": sgID}); w.Code != http.StatusNoContent {
		t.Fatalf("attach port SG status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/ports/"+portID+"/security-groups/"+sgID, nil); w.Code != http.StatusNoContent {
		t.Fatalf("detach port SG status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/security-groups/"+sgID+"/rules/00000000-0000-4000-8000-000000000102", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete SG rule status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/security-groups/"+sgID, nil); w.Code != http.StatusAccepted {
		t.Fatalf("delete SG status = %d: %s", w.Code, w.Body.String())
	}

	// 2. Floating IPs
	w = req(http.MethodPost, "/api/v1/projects/"+projID+"/floating-ips", map[string]any{
		"zone_id": "00000000-0000-4000-8000-000000000010", "provider_network_id": provID,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create FIP status = %d: %s", w.Code, w.Body.String())
	}
	var fipResp struct {
		FloatingIP catalog.FloatingIP `json:"floating_ip"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &fipResp)
	fipID := fipResp.FloatingIP.ID

	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/floating-ips/"+fipID+"/associate", map[string]any{"port_id": portID}); w.Code != http.StatusOK {
		t.Fatalf("associate FIP status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/floating-ips/"+fipID+"/disassociate", map[string]any{}); w.Code != http.StatusOK {
		t.Fatalf("disassociate FIP status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/floating-ips/"+fipID, nil); w.Code != http.StatusAccepted {
		t.Fatalf("delete FIP status = %d: %s", w.Code, w.Body.String())
	}

	// 3. Project-scoped templates & offerings
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/templates", map[string]any{
		"name": "priv-tpl", "image_ref": "custom", "os_type": "linux", "format": "raw", "minimum_cpus": 1, "minimum_memory_bytes": 512 << 20,
	}); w.Code != http.StatusCreated {
		t.Fatalf("create project template status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/projects/"+projID+"/templates", nil); w.Code != http.StatusOK || len(projCat.templates) != 1 {
		t.Fatalf("list project templates status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/instance-types", map[string]any{
		"name": "priv-it", "cpus": 2, "memory_bytes": 1 << 30, "root_disk_bytes": 10 << 30,
	}); w.Code != http.StatusCreated || !bytes.Contains(w.Body.Bytes(), []byte(`"instance_type":`)) || w.Header().Get("Deprecation") != "" {
		t.Fatalf("create project instance-type status = %d dep=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/projects/"+projID+"/instance-types", nil); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"instance_types":`)) {
		t.Fatalf("list project instance-types status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/instance-types/00000000-0000-4000-8000-000000000302", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete project instance-type status = %d: %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/vm-offerings", map[string]any{
		"name": "priv-vm", "cpus": 2, "memory_bytes": 1 << 30, "root_disk_bytes": 10 << 30,
	}); w.Code != http.StatusCreated || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("create project vm-offering status = %d dep=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/vm-offerings/00000000-0000-4000-8000-000000000302", nil); w.Code != http.StatusNoContent || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("delete project vm-offering status = %d dep=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/network-profiles", map[string]any{
		"name": "priv-net-profile", "topology": "routed", "ipv4_enabled": true, "dhcp4_enabled": true,
	}); w.Code != http.StatusCreated || !bytes.Contains(w.Body.Bytes(), []byte(`"network_profile":`)) || w.Header().Get("Deprecation") != "true" || w.Header().Get("Sunset") == "" {
		t.Fatalf("create project network-profile status = %d dep=%q sunset=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Header().Get("Sunset"), w.Body.String())
	}
	if w := req(http.MethodGet, "/api/v1/projects/"+projID+"/network-profiles", nil); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"network_profiles":`)) || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("list project network-profiles status = %d dep=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/network-profiles/00000000-0000-4000-8000-000000000303", nil); w.Code != http.StatusNoContent || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("delete project network-profile status = %d dep=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}
	if w := req(http.MethodPost, "/api/v1/projects/"+projID+"/network-offerings", map[string]any{
		"name": "priv-net", "topology": "routed", "ipv4_enabled": true, "dhcp4_enabled": true,
	}); w.Code != http.StatusCreated || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("create project net-offering status = %d dep=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projID+"/network-offerings/00000000-0000-4000-8000-000000000303", nil); w.Code != http.StatusNoContent || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("delete project net-offering status = %d dep=%q: %s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}
}
