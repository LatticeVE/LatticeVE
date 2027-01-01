package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/hostagent"
	"github.com/latticeve/latticeve/internal/jobs"
	"github.com/latticeve/latticeve/internal/templates"
)

func TestHealthAndReadiness(t *testing.T) {
	for _, tc := range []struct {
		path   string
		check  Check
		status int
	}{
		{"/healthz", nil, http.StatusNoContent},
		{"/readyz", nil, http.StatusServiceUnavailable},
		{"/readyz", func(context.Context) error { return errors.New("database") }, http.StatusServiceUnavailable},
		{"/readyz", func(context.Context) error { return nil }, http.StatusNoContent},
		{"/vm", nil, http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		Handler(tc.check, nil, nil, nil, nil, nil, nil, nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != tc.status {
			t.Fatalf("%s: got %d, want %d", tc.path, w.Code, tc.status)
		}
	}
}

type zoneStore struct {
	created          catalog.Zone
	host             catalog.Host
	hostSpec         catalog.HostSpec
	pool             catalog.StoragePool
	poolSpec         catalog.StoragePoolSpec
	template         catalog.Template
	templateSpec     catalog.TemplateSpec
	offering         catalog.VMOffering
	offeringSpec     catalog.VMOfferingSpec
	networkOfferings []catalog.NetworkOffering
	networkOffering  catalog.NetworkOffering
	providerNetwork  catalog.ProviderNetwork
	err              error
}

type projectStore struct {
	projects    []catalog.Project
	issuer      string
	subject     string
	scope       string
	role        string
	vmSpec      catalog.VMCreateSpec
	vmActor     catalog.Principal
	err         error
	networks    []catalog.Network
	networkSpec catalog.NetworkSpec
	vmAction    string
	job         catalog.Job
}

func (s *projectStore) ListForPrincipal(_ context.Context, issuer, subject string) ([]catalog.Project, error) {
	s.issuer, s.subject = issuer, subject
	return s.projects, s.err
}

func (s *projectStore) CreateProject(context.Context, string, string, map[string]int64) (catalog.Project, error) {
	return catalog.Project{}, s.err
}
func (s *projectStore) UpdateProject(_ context.Context, projectID, name string) (catalog.Project, error) {
	if s.err != nil {
		return catalog.Project{}, s.err
	}
	return catalog.Project{ID: projectID, Name: name, State: "enabled"}, nil
}
func (s *projectStore) DeleteProject(context.Context, string) error {
	return s.err
}

func (s *projectStore) CreateVM(_ context.Context, actor catalog.Principal, projectID string, spec catalog.VMCreateSpec) (catalog.VM, string, error) {
	s.vmActor, s.vmSpec = actor, spec
	return catalog.VM{ID: "vm-id", ProjectID: projectID, Name: spec.Name, State: "queued"}, "job-id", s.err
}
func (s *projectStore) ListVMs(context.Context, string) ([]catalog.VM, error) {
	return []catalog.VM{}, s.err
}
func (s *projectStore) ListJobs(_ context.Context, projectID string) ([]catalog.Job, error) {
	if projectID == s.job.ProjectID {
		return []catalog.Job{s.job}, s.err
	}
	return []catalog.Job{}, s.err
}
func (s *projectStore) GetJob(_ context.Context, projectID, jobID string) (catalog.Job, error) {
	if projectID != s.job.ProjectID || jobID != s.job.ID {
		return catalog.Job{}, catalog.ErrNotFound
	}
	return s.job, s.err
}
func (s *projectStore) QueueVMAction(_ context.Context, _ catalog.Principal, projectID, vmID, action, _ string) (catalog.VM, string, error) {
	s.vmAction = action
	return catalog.VM{ID: vmID, ProjectID: projectID, State: "provisioning"}, "action-job", s.err
}
func (s *projectStore) ListNetworks(context.Context, string) ([]catalog.Network, error) {
	return s.networks, s.err
}
func (s *projectStore) CreateNetwork(_ context.Context, spec catalog.NetworkSpec) (catalog.Network, error) {
	s.networkSpec = spec
	return catalog.Network{ID: "network-id", ProjectID: spec.ProjectID, ZoneID: spec.ZoneID, OfferingID: spec.OfferingID, Name: spec.Name, IPv4CIDR: spec.IPv4CIDR, State: "pending"}, s.err
}
func (s *projectStore) DeleteNetwork(context.Context, string, string) (catalog.Network, error) {
	return catalog.Network{}, s.err
}

func TestProjectNetworkRoutesAreScopedAndValidateInput(t *testing.T) {
	store := &projectStore{}
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "operator", Type: "user"}}
	authority := accountRoleAuthorizer{true}
	projectID := "00000000-0000-4000-8000-000000000003"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/networks", strings.NewReader(`{"zone_id":"00000000-0000-4000-8000-000000000001","offering_id":"00000000-0000-4000-8000-000000000002","name":"private","ipv4_cidr":"10.8.0.0/16","ipv4_gateway":"10.8.0.1"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	Handler(nil, nil, store, nil, nil, auth, nil, authority).ServeHTTP(w, request)
	if w.Code != http.StatusCreated || store.networkSpec.ProjectID != projectID || !strings.Contains(w.Body.String(), `"state":"pending"`) {
		t.Fatalf("create: status=%d body=%s spec=%#v", w.Code, w.Body.String(), store.networkSpec)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/networks", strings.NewReader(`{"zone_id":"00000000-0000-4000-8000-000000000001","offering_id":"00000000-0000-4000-8000-000000000002","name":"bad","ipv4_cidr":"10.8.1.0/16"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	Handler(nil, nil, store, nil, nil, auth, nil, authority).ServeHTTP(w, request)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("noncanonical prefix: status=%d body=%s", w.Code, w.Body.String())
	}

	// Direct network creation without offering_id (topology + dhcp4_enabled directly on network).
	request = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/networks", strings.NewReader(`{"zone_id":"00000000-0000-4000-8000-000000000001","vpc_id":"00000000-0000-4000-8000-000000000004","name":"direct-static","topology":"routed","dhcp4_enabled":false,"ipv4_cidr":"10.9.0.0/24","ipv4_gateway":"10.9.0.1"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	Handler(nil, nil, store, nil, nil, auth, nil, authority).ServeHTTP(w, request)
	if w.Code != http.StatusCreated || store.networkSpec.OfferingID != "" || store.networkSpec.Topology != "routed" || store.networkSpec.DHCP4Enabled == nil || *store.networkSpec.DHCP4Enabled {
		t.Fatalf("direct create: status=%d body=%s spec=%#v", w.Code, w.Body.String(), store.networkSpec)
	}

	// Reject invalid topology and dhcp4_enabled without ipv4_cidr.
	for _, body := range []string{
		`{"zone_id":"00000000-0000-4000-8000-000000000001","name":"bad-topo","topology":"mesh","ipv4_cidr":"10.9.0.0/24"}`,
		`{"zone_id":"00000000-0000-4000-8000-000000000001","name":"bad-dhcp4","topology":"l2","dhcp4_enabled":true,"ipv6_prefix":"fd00:1::/64"}`,
		`{"zone_id":"00000000-0000-4000-8000-000000000001","name":"bad-ra","topology":"l2","ra_enabled":true,"ipv4_cidr":"10.9.0.0/24"}`,
	} {
		request = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/networks", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer good")
		w = httptest.NewRecorder()
		Handler(nil, nil, store, nil, nil, auth, nil, authority).ServeHTTP(w, request)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid direct network %s: status=%d body=%s", body, w.Code, w.Body.String())
		}
	}
}

func TestQueueVMActionRequiresValidActionAndIdempotencyKey(t *testing.T) {
	store := &projectStore{}
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "operator", Type: "user"}}
	projectID, vmID := "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004"
	for _, tc := range []struct {
		action, key string
		want        int
	}{{"start", "start-1", http.StatusAccepted}, {"reboot", "start-2", http.StatusBadRequest}, {"stop", "", http.StatusBadRequest}} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/vms/"+vmID+"/actions", strings.NewReader(`{"action":"`+tc.action+`"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer good")
		request.Header.Set("Idempotency-Key", tc.key)
		w := httptest.NewRecorder()
		Handler(nil, nil, store, nil, nil, auth, nil, accountRoleAuthorizer{true}).ServeHTTP(w, request)
		if w.Code != tc.want {
			t.Fatalf("action=%s status=%d want=%d body=%s", tc.action, w.Code, tc.want, w.Body.String())
		}
	}
	if store.vmAction != "start" {
		t.Fatalf("queued action=%q", store.vmAction)
	}
}

func (s *projectStore) SetMembership(_ context.Context, scope, _ string, _, member catalog.Principal, role string) (catalog.Member, error) {
	s.scope, s.role = scope, role
	return catalog.Member{ID: "member-id", Issuer: member.Issuer, Subject: member.Subject, PrincipalType: member.Type, Role: role}, s.err
}
func (s *projectStore) ListMemberships(context.Context, string, string) ([]catalog.Member, error) {
	return []catalog.Member{}, s.err
}
func (s *projectStore) RevokeMembership(context.Context, string, string, catalog.Principal, string) error {
	return s.err
}

type accountStore struct{ err error }

func (s accountStore) ListAccounts(context.Context) ([]catalog.Account, error) {
	return []catalog.Account{{ID: "account-id", Name: "team", State: "enabled"}}, s.err
}

func (s accountStore) CreateAccount(context.Context, string) (catalog.Account, error) {
	return catalog.Account{ID: "account-id", Name: "team", State: "enabled"}, s.err
}

func (s *zoneStore) ListZones(context.Context) ([]catalog.Zone, error) {
	return []catalog.Zone{s.created}, s.err
}

func (s *zoneStore) CreateZone(_ context.Context, name, description string) (catalog.Zone, error) {
	if s.err != nil {
		return catalog.Zone{}, s.err
	}
	s.created = catalog.Zone{ID: "zone-id", Name: name, Description: description, State: "enabled", CreatedAt: time.Unix(1, 0).UTC()}
	return s.created, nil
}
func (s *zoneStore) UpdateZone(_ context.Context, zoneID, name, description string) (catalog.Zone, error) {
	if s.err != nil {
		return catalog.Zone{}, s.err
	}
	s.created = catalog.Zone{ID: zoneID, Name: name, Description: description, State: "enabled", CreatedAt: time.Unix(1, 0).UTC()}
	return s.created, nil
}
func (s *zoneStore) DeleteZone(context.Context, string) error {
	return s.err
}

func (s *zoneStore) ListHosts(context.Context, string) ([]catalog.Host, error) {
	return []catalog.Host{s.host}, s.err
}

func (s *zoneStore) IssueHostEnrollment(context.Context, string, string) (string, error) {
	return "enrollment-secret", s.err
}
func (s *zoneStore) EnrollmentHost(context.Context, string) (string, error) {
	return "00000000-0000-4000-8000-000000000001", s.err
}
func (s *zoneStore) ConsumeHostEnrollment(context.Context, string, string, []byte, string, time.Time) error {
	return s.err
}
func (s *zoneStore) RecordHostHeartbeat(_ context.Context, hostID string, _ []byte, heartbeat catalog.HostHeartbeat) (catalog.Host, error) {
	state := "discovered"
	if heartbeat.KVMAvailable && heartbeat.LibvirtVersion != "" {
		state = "enabled"
	}
	return catalog.Host{ID: hostID, State: state, AgentVersion: heartbeat.AgentVersion, Architecture: heartbeat.Architecture, CPUs: heartbeat.CPUs, MemoryBytes: heartbeat.MemoryBytes, KVMAvailable: heartbeat.KVMAvailable, LibvirtVersion: heartbeat.LibvirtVersion}, s.err
}

func (s *zoneStore) CreateHost(_ context.Context, spec catalog.HostSpec) (catalog.Host, error) {
	s.hostSpec = spec
	if s.err != nil {
		return catalog.Host{}, s.err
	}
	s.host = catalog.Host{ID: "host-id", ZoneID: spec.ZoneID, Name: spec.Name, ManagementAddress: spec.ManagementAddress, State: "discovered"}
	return s.host, nil
}

func (s *zoneStore) ListStoragePools(context.Context, string) ([]catalog.StoragePool, error) {
	return []catalog.StoragePool{s.pool}, s.err
}

func (s *zoneStore) CreateStoragePool(_ context.Context, spec catalog.StoragePoolSpec) (catalog.StoragePool, error) {
	s.poolSpec = spec
	if s.err != nil {
		return catalog.StoragePool{}, s.err
	}
	s.pool = catalog.StoragePool{ID: "pool-id", ZoneID: spec.ZoneID, Name: spec.Name, Backend: spec.Backend, CapacityBytes: spec.CapacityBytes, State: "unreachable"}
	return s.pool, nil
}

func (s *zoneStore) ListTemplates(context.Context) ([]catalog.Template, error) {
	return []catalog.Template{s.template}, s.err
}
func (s *zoneStore) CreateTemplate(_ context.Context, spec catalog.TemplateSpec) (catalog.Template, error) {
	s.templateSpec = spec
	if s.err != nil {
		return catalog.Template{}, s.err
	}
	s.template = catalog.Template{ID: "template-id", Name: spec.Name, ImageRef: spec.ImageRef, OSType: spec.OSType, MinimumCPUs: spec.MinimumCPUs, MinimumMemoryBytes: spec.MinimumMemoryBytes, State: "preparing"}
	return s.template, nil
}
func (s *zoneStore) ListVMOfferings(context.Context) ([]catalog.VMOffering, error) {
	return []catalog.VMOffering{s.offering}, s.err
}
func (s *zoneStore) CreateVMOffering(_ context.Context, spec catalog.VMOfferingSpec) (catalog.VMOffering, error) {
	s.offeringSpec = spec
	if s.err != nil {
		return catalog.VMOffering{}, s.err
	}
	s.offering = catalog.VMOffering{ID: "offering-id", Name: spec.Name, CPUs: spec.CPUs, MemoryBytes: spec.MemoryBytes, RootDiskBytes: spec.RootDiskBytes, State: "enabled"}
	return s.offering, nil
}
func (s *zoneStore) ListNetworkOfferings(context.Context) ([]catalog.NetworkOffering, error) {
	return s.networkOfferings, s.err
}
func (s *zoneStore) CreateNetworkOffering(_ context.Context, spec catalog.NetworkOfferingSpec) (catalog.NetworkOffering, error) {
	if s.err != nil {
		return catalog.NetworkOffering{}, s.err
	}
	s.networkOffering = catalog.NetworkOffering{ID: "net-offer-id", Name: spec.Name, Topology: spec.Topology, IPv4Enabled: spec.IPv4Enabled, IPv6Enabled: spec.IPv6Enabled, DHCP4Enabled: spec.DHCP4Enabled, DHCP6Enabled: spec.DHCP6Enabled, RAEnabled: spec.RAEnabled, State: "enabled"}
	return s.networkOffering, nil
}

func (s *zoneStore) ListProviderNetworks(context.Context, string) ([]catalog.ProviderNetwork, error) {
	return []catalog.ProviderNetwork{s.providerNetwork}, s.err
}
func (s *zoneStore) CreateProviderNetwork(_ context.Context, spec catalog.ProviderNetworkSpec) (catalog.ProviderNetwork, error) {
	if s.err != nil {
		return catalog.ProviderNetwork{}, s.err
	}
	if spec.IPv4Gateway != "" && spec.IPv4Gateway == spec.IPv4AllocationStart {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	s.providerNetwork = catalog.ProviderNetwork{ID: "provider-id", ZoneID: spec.ZoneID, Name: spec.Name, PhysicalNetwork: spec.PhysicalNetwork, VLANID: spec.VLANID, MTU: spec.MTU, IPv4CIDR: spec.IPv4CIDR, State: "disabled"}
	return s.providerNetwork, nil
}
func (s *zoneStore) SetProviderNetworkState(_ context.Context, zoneID, providerID, state string) (catalog.ProviderNetwork, error) {
	if s.err != nil {
		return catalog.ProviderNetwork{}, s.err
	}
	return catalog.ProviderNetwork{ID: providerID, ZoneID: zoneID, Name: "uplink", State: state}, nil
}
func (s *zoneStore) UpdateProviderNetworkAllocationRange(_ context.Context, zoneID, providerID, start, end string) (catalog.ProviderNetwork, error) {
	if s.err != nil {
		return catalog.ProviderNetwork{}, s.err
	}
	if start == "198.51.100.1" {
		return catalog.ProviderNetwork{}, catalog.ErrInvalidSpecification
	}
	if start == "198.51.100.220" {
		return catalog.ProviderNetwork{}, fmt.Errorf("%w: allocated IP 198.51.100.210 falls outside %s-%s", catalog.ErrConflict, start, end)
	}
	s.providerNetwork.ID = providerID
	s.providerNetwork.ZoneID = zoneID
	s.providerNetwork.IPv4AllocationStart = start
	s.providerNetwork.IPv4AllocationEnd = end
	return s.providerNetwork, nil
}

func TestUpdateProviderNetworkAllocationRange(t *testing.T) {
	zoneID := "00000000-0000-4000-8000-000000000001"
	providerID := "00000000-0000-4000-8000-000000000002"
	path := "/api/v1/zones/" + zoneID + "/provider-networks/" + providerID
	store := &zoneStore{providerNetwork: catalog.ProviderNetwork{ID: providerID, ZoneID: zoneID, Name: "uplink", IPv4CIDR: "198.51.100.0/24", State: "enabled"}}

	req := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"ipv4_allocation_start":"198.51.100.180","ipv4_allocation_end":"198.51.100.250"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ipv4_allocation_start":"198.51.100.180"`) {
		t.Fatalf("update ok: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"ipv4_allocation_start":"198.51.100.1","ipv4_allocation_end":"198.51.100.200"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid range: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"ipv4_allocation_start":"198.51.100.220","ipv4_allocation_end":"198.51.100.250"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "198.51.100.210") {
		t.Fatalf("conflict: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"ipv4_allocation_start":"198.51.100.180","ipv4_allocation_end":"198.51.100.250"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(&zoneStore{err: catalog.ErrNotFound}, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("not found: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"ipv4_allocation_start":"198.51.100.180","ipv4_allocation_end":"198.51.100.250"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, false).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestProviderNetworkRegistrationDefaultsDisabled(t *testing.T) {
	store := &zoneStore{}
	zoneID := "00000000-0000-4000-8000-000000000001"
	body := `{"name":"uplink","physical_network":"uplink0","vlan_id":120,"mtu":1450,"ipv4_cidr":"198.51.100.0/24","ipv4_gateway":"198.51.100.1","ipv4_allocation_start":"198.51.100.10","ipv4_allocation_end":"198.51.100.200"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/provider-networks", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, request)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"state":"disabled"`) {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/provider-networks", strings.NewReader(`{"name":"bad","physical_network":"uplink0","vlan_id":120,"mtu":1450,"ipv4_cidr":"198.51.100.0/24","ipv4_gateway":"198.51.100.1","ipv4_allocation_start":"198.51.100.1","ipv4_allocation_end":"198.51.100.10"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, request)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid range: status=%d body=%s", w.Code, w.Body.String())
	}
}

type fakeHostEnrollment struct {
	issued                int
	registered            int
	redeemed              int
	renewed               int
	err                   error
	registeredSpec        catalog.HostSpec
	renewedHost           string
	renewedFingerprint    []byte
	renewedCSR            []byte
	heartbeatHost         string
	heartbeatVersion      string
	heartbeatFingerprint  []byte
	heartbeatCapabilities catalog.HostHeartbeat
	fencibleVMIDs         []string
	failoverDelay         time.Duration
}

func (s *fakeHostEnrollment) Register(_ context.Context, spec catalog.HostSpec) (catalog.Host, string, string, error) {
	s.registered++
	s.registeredSpec = spec
	if s.err != nil {
		return catalog.Host{}, "", "", s.err
	}
	return catalog.Host{ID: "host-joined", ZoneID: spec.ZoneID, Name: spec.Name, ManagementAddress: spec.ManagementAddress, State: "discovered"}, "cluster-id", "one-time-enrollment-token", nil
}

func (s *fakeHostEnrollment) Issue(context.Context, string, string) (string, error) {
	s.issued++
	return "secret-token", s.err
}
func (s *fakeHostEnrollment) Redeem(_ context.Context, token string, csr []byte) ([]byte, error) {
	s.redeemed++
	if s.err != nil {
		return nil, s.err
	}
	return []byte("signed-certificate"), nil
}
func (s *fakeHostEnrollment) Renew(_ context.Context, hostID string, fingerprint, csr []byte) ([]byte, error) {
	s.renewed++
	s.renewedHost = hostID
	s.renewedFingerprint = append([]byte(nil), fingerprint...)
	s.renewedCSR = append([]byte(nil), csr...)
	if s.err != nil {
		return nil, s.err
	}
	return []byte("renewed-certificate"), nil
}
func (s *fakeHostEnrollment) Heartbeat(_ context.Context, hostID string, fingerprint []byte, capabilities catalog.HostHeartbeat) (catalog.Host, error) {
	s.heartbeatHost, s.heartbeatVersion = hostID, capabilities.AgentVersion
	s.heartbeatCapabilities = capabilities
	s.heartbeatFingerprint = append([]byte(nil), fingerprint...)
	if s.err != nil {
		return catalog.Host{}, s.err
	}
	return catalog.Host{ID: hostID, State: "enabled", AgentVersion: capabilities.AgentVersion}, nil
}
func (s *fakeHostEnrollment) ListHostFencibleVMIDs(context.Context, string) ([]string, error) {
	return s.fencibleVMIDs, nil
}
func (s *fakeHostEnrollment) FailoverDelay() time.Duration {
	return s.failoverDelay
}
func TestHostEnrollmentRequiresAdminAndHTTPSForRedemption(t *testing.T) {
	store, service := &zoneStore{}, &fakeHostEnrollment{}
	zoneID, hostID := "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts/"+hostID+"/enrollment", nil)
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	Handler(nil, store, nil, nil, nil, fakeTokenAuthenticator{}, &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: true}}, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"token":"secret-token"`) || service.issued != 1 {
		t.Fatalf("issue: status=%d body=%s", w.Code, w.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/enroll", strings.NewReader(`{"token":"secret-token","csr_pem":"csr"}`))
	request.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	Handler(nil, store, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusUpgradeRequired || service.redeemed != 0 {
		t.Fatalf("plain HTTP redemption: status=%d body=%s", w.Code, w.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/enroll", strings.NewReader(`{"token":"secret-token","csr_pem":"csr"}`))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{}
	w = httptest.NewRecorder()
	Handler(nil, store, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"certificate_pem":"signed-certificate"`) || service.redeemed != 1 {
		t.Fatalf("HTTPS redemption: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestHostJoinRegistersAndReturnsOneTimeEnrollment(t *testing.T) {
	zoneID := "00000000-0000-4000-8000-000000000001"
	service := &fakeHostEnrollment{}
	handler := Handler(nil, &zoneStore{}, nil, nil, nil, fakeTokenAuthenticator{}, &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: true}}, nil, service)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts/join", strings.NewReader(`{"name":"worker-2","management_address":"192.0.2.12"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusCreated || service.registered != 1 || service.registeredSpec.Name != "worker-2" || service.registeredSpec.ZoneID != zoneID || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"cluster_id":"cluster-id"`) || !strings.Contains(w.Body.String(), `"enrollment_token":"one-time-enrollment-token"`) || !strings.Contains(w.Body.String(), `"state":"discovered"`) {
		t.Fatalf("join status=%d headers=%v body=%s spec=%#v", w.Code, w.Header(), w.Body.String(), service.registeredSpec)
	}
	denied := Handler(nil, &zoneStore{}, nil, nil, nil, fakeTokenAuthenticator{}, &fakeSystemAuthorizer{}, nil, service)
	request = httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts/join", strings.NewReader(`{"name":"worker-3","management_address":"192.0.2.13"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	denied.ServeHTTP(w, request)
	if w.Code != http.StatusForbidden || service.registered != 1 || strings.Contains(w.Body.String(), "one-time-enrollment-token") {
		t.Fatalf("unauthorized join status=%d body=%s registrations=%d", w.Code, w.Body.String(), service.registered)
	}
}

func TestHostHeartbeatRequiresVerifiedHostBoundCertificate(t *testing.T) {
	service := &fakeHostEnrollment{}
	body := `{"agent_version":"0.1.0","architecture":"amd64","cpus":4,"memory_bytes":8589934592,"kvm_available":true,"libvirt_version":"libvirt 10.0"}`
	request := httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing mTLS identity status=%d body=%s", w.Code, w.Body.String())
	}

	hostID := "00000000-0000-4000-8000-000000000001"
	identity, _ := url.Parse("spiffe://latticeve/host/" + hostID)
	leaf := &x509.Certificate{Raw: []byte("verified-certificate"), URIs: []*url.URL{identity}}
	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w = httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	wantFingerprint := sha256.Sum256(leaf.Raw)
	if w.Code != http.StatusOK || service.heartbeatHost != hostID || service.heartbeatVersion != "0.1.0" || service.heartbeatCapabilities.Architecture != "amd64" || !service.heartbeatCapabilities.KVMAvailable || string(service.heartbeatFingerprint) != string(wantFingerprint[:]) {
		t.Fatalf("heartbeat: status=%d body=%s host=%q version=%q", w.Code, w.Body.String(), service.heartbeatHost, service.heartbeatVersion)
	}
	for _, invalid := range []string{
		`{"agent_version":"0.1.0","architecture":"mips","cpus":4,"memory_bytes":1024,"kvm_available":false,"libvirt_version":""}`,
		`{"agent_version":"0.1.0","architecture":"amd64","cpus":0,"memory_bytes":1024,"kvm_available":false,"libvirt_version":""}`,
	} {
		request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", strings.NewReader(invalid))
		request.Header.Set("Content-Type", "application/json")
		request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		w = httptest.NewRecorder()
		Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
		if w.Code != http.StatusBadRequest {
			t.Errorf("invalid heartbeat %s: status=%d body=%s", invalid, w.Code, w.Body.String())
		}
	}
	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", strings.NewReader(`{"agent_version":"0.1.0","architecture":"amd64","cpus":4,"memory_bytes":1024,"kvm_available":true,"libvirt_version":""}`))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w = httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusOK {
		t.Fatalf("KVM without libvirt should be accepted as discovered: status=%d body=%s", w.Code, w.Body.String())
	}
	if service.heartbeatCapabilities.RunningVMIDsReported {
		t.Fatal("omitted running_vm_ids should leave RunningVMIDsReported=false")
	}

	vmID := "11111111-1111-4111-8111-111111111111"
	service.fencibleVMIDs = []string{vmID}
	service.failoverDelay = 5 * time.Minute
	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", strings.NewReader(`{"agent_version":"0.4.0","architecture":"amd64","cpus":4,"memory_bytes":1024,"kvm_available":true,"libvirt_version":"libvirt 12","running_vm_ids":[]}`))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w = httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusOK || !service.heartbeatCapabilities.RunningVMIDsReported || len(service.heartbeatCapabilities.RunningVMIDs) != 0 {
		t.Fatalf("empty running_vm_ids status=%d caps=%#v body=%s", w.Code, service.heartbeatCapabilities, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"fencible_vm_ids":["`+vmID+`"]`) || !strings.Contains(w.Body.String(), `"failover_delay_seconds":300`) {
		t.Fatalf("heartbeat response missing fencible/failover fields: %s", w.Body.String())
	}

	service.fencibleVMIDs = nil
	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", strings.NewReader(`{"agent_version":"0.4.0","architecture":"amd64","cpus":4,"memory_bytes":1024,"kvm_available":true,"libvirt_version":"libvirt 12","running_vm_ids":["`+vmID+`"]}`))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w = httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusOK || !service.heartbeatCapabilities.RunningVMIDsReported || len(service.heartbeatCapabilities.RunningVMIDs) != 1 || service.heartbeatCapabilities.RunningVMIDs[0] != vmID {
		t.Fatalf("valid running_vm_ids status=%d caps=%#v body=%s", w.Code, service.heartbeatCapabilities, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"fencible_vm_ids":[]`) {
		t.Fatalf("nil fencible slice must serialize as empty array []: %s", w.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/heartbeat", strings.NewReader(`{"agent_version":"0.4.0","architecture":"amd64","cpus":4,"memory_bytes":1024,"kvm_available":true,"libvirt_version":"libvirt 12","running_vm_ids":["not-a-uuid"]}`))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w = httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid running_vm_ids status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestHostCertificateRenewalRequiresVerifiedHostCertificate(t *testing.T) {
	service := &fakeHostEnrollment{}
	hostID := "00000000-0000-4000-8000-000000000001"
	identity, _ := url.Parse("spiffe://latticeve/host/" + hostID)
	leaf := &x509.Certificate{Raw: []byte("verified-certificate"), URIs: []*url.URL{identity}}
	body := `{"csr_pem":"valid-csr"}`
	request := httptest.NewRequest(http.MethodPost, "/api/agent/v1/renew", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w := httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	fingerprint := sha256.Sum256(leaf.Raw)
	if w.Code != http.StatusOK || service.renewed != 1 || service.renewedHost != hostID || string(service.renewedFingerprint) != string(fingerprint[:]) || string(service.renewedCSR) != "valid-csr" || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"certificate_pem":"renewed-certificate"`) {
		t.Fatalf("renew: status=%d body=%s", w.Code, w.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/agent/v1/renew", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	Handler(nil, nil, nil, nil, nil, nil, nil, nil, service).ServeHTTP(w, request)
	if w.Code != http.StatusUnauthorized || service.renewed != 1 {
		t.Fatalf("renew without mTLS: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCreateNetworkOfferingChecksIPFamilyDependencies(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"name":"routed-v4","topology":"routed","ipv4_enabled":true,"dhcp4_enabled":true}`, http.StatusCreated},
		{`{"name":"invalid","topology":"l2","ipv4_enabled":false,"ipv6_enabled":false}`, http.StatusBadRequest},
		{`{"name":"invalid","topology":"routed","ipv4_enabled":true,"dhcp4_enabled":true,"dhcp6_enabled":true}`, http.StatusBadRequest},
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/network-offerings", strings.NewReader(tc.body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		authorizedHandler(&zoneStore{}, nil, true).ServeHTTP(w, request)
		if w.Code != tc.want {
			t.Fatalf("body=%s: got %d want %d: %s", tc.body, w.Code, tc.want, w.Body.String())
		}
	}
}

func TestTemplateAndVMOfferingCatalogRoutes(t *testing.T) {
	store := &zoneStore{}
	for _, tc := range []struct {
		path, body, want, locationPrefix string
		deprecated                       bool
	}{
		{"/api/v1/templates", `{"name":"ubuntu","image_ref":"sha256:abc","os_type":"linux","minimum_cpus":1,"minimum_memory_bytes":1073741824}`, `"state":"preparing"`, "/api/v1/templates/", false},
		{"/api/v1/instance-types", `{"name":"small","cpus":2,"memory_bytes":2147483648,"root_disk_bytes":10737418240}`, `"instance_type":{"id":`, "/api/v1/instance-types/", false},
		{"/api/v1/vm-offerings", `{"name":"small","cpus":2,"memory_bytes":2147483648,"root_disk_bytes":10737418240}`, `"offering":{"id":`, "/api/v1/vm-offerings/", true},
		{"/api/v1/network-profiles", `{"name":"routed","topology":"routed","ipv4_enabled":true,"ipv6_enabled":false,"dhcp4_enabled":true,"dhcp6_enabled":false,"ra_enabled":false}`, `"network_profile":{"id":`, "/api/v1/network-profiles/", true},
		{"/api/v1/network-offerings", `{"name":"routed","topology":"routed","ipv4_enabled":true,"ipv6_enabled":false,"dhcp4_enabled":true,"dhcp6_enabled":false,"ra_enabled":false}`, `"offering":{"id":`, "/api/v1/network-offerings/", true},
	} {
		request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		authorizedHandler(store, nil, true).ServeHTTP(w, request)
		if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s: status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
		if !strings.HasPrefix(w.Header().Get("Location"), tc.locationPrefix) {
			t.Fatalf("%s: Location=%q want prefix %q", tc.path, w.Header().Get("Location"), tc.locationPrefix)
		}
		if tc.deprecated && (w.Header().Get("Deprecation") != "true" || w.Header().Get("Sunset") == "") {
			t.Fatalf("%s: expected Deprecation=true and Sunset header, got dep=%q sunset=%q", tc.path, w.Header().Get("Deprecation"), w.Header().Get("Sunset"))
		}
		if !tc.deprecated && w.Header().Get("Deprecation") != "" {
			t.Fatalf("%s: unexpected Deprecation header %q", tc.path, w.Header().Get("Deprecation"))
		}
	}

	// Verify GET /api/v1/instance-types returns instance_types and deprecated GET /api/v1/vm-offerings returns offerings + Deprecation header.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/instance-types", nil)
	req.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"instance_types":`) || w.Header().Get("Deprecation") != "" {
		t.Fatalf("GET /api/v1/instance-types: status=%d dep=%q body=%s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/vm-offerings", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"offerings":`) || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("GET /api/v1/vm-offerings: status=%d dep=%q body=%s", w.Code, w.Header().Get("Deprecation"), w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/network-profiles", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"network_profiles":`) || w.Header().Get("Deprecation") != "true" || w.Header().Get("Sunset") == "" {
		t.Fatalf("GET /api/v1/network-profiles: status=%d dep=%q sunset=%q body=%s", w.Code, w.Header().Get("Deprecation"), w.Header().Get("Sunset"), w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/network-offerings", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"offerings":`) || w.Header().Get("Deprecation") != "true" || w.Header().Get("Sunset") == "" {
		t.Fatalf("GET /api/v1/network-offerings: status=%d dep=%q sunset=%q body=%s", w.Code, w.Header().Get("Deprecation"), w.Header().Get("Sunset"), w.Body.String())
	}
}

func TestStoragePoolRegistrationRemainsUnreachable(t *testing.T) {
	store := &zoneStore{}
	zoneID := "00000000-0000-4000-8000-000000000001"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/storage-pools", strings.NewReader(`{"name":"fast","backend":"lvm","capacity_bytes":1073741824}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, request)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"state":"unreachable"`) || !strings.Contains(w.Body.String(), `"available_bytes":0`) {
		t.Fatalf("register: status=%d body=%s", w.Code, w.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/zones/"+zoneID+"/storage-pools", nil)
	request.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	authorizedHandler(store, nil, true).ServeHTTP(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"storage_pools":[{"id":"pool-id"`) {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCreateAndListDiscoveredHost(t *testing.T) {
	store := &zoneStore{}
	handler := authorizedHandler(store, nil, true)
	zoneID := "00000000-0000-4000-8000-000000000001"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts", strings.NewReader(`{"name":"kvm1","management_address":"192.0.2.10"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"state":"discovered"`) || !strings.Contains(w.Body.String(), `"cpus":0`) || !strings.Contains(w.Body.String(), `"memory_bytes":0`) || store.hostSpec.ZoneID != zoneID {
		t.Fatalf("create: status=%d body=%s spec=%#v", w.Code, w.Body.String(), store.hostSpec)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/zones/"+zoneID+"/hosts", nil)
	request.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"hosts":[{"id":"host-id"`) {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCreateHostRejectsInvalidAddressAndUnknownFields(t *testing.T) {
	for _, body := range []string{
		`{"name":"kvm1","management_address":"127.0.0.1"}`,
		`{"name":"kvm1","management_address":"192.0.2.10","state":"enabled"}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/00000000-0000-4000-8000-000000000001/hosts", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		authorizedHandler(&zoneStore{}, nil, true).ServeHTTP(w, request)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body=%s: got %d, want 400", body, w.Code)
		}
	}
}

func TestCreateAndListZones(t *testing.T) {
	store := &zoneStore{}
	handler := authorizedHandler(store, nil, true)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones", strings.NewReader(`{"name":"  west  ","description":"primary"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusCreated || w.Header().Get("Location") != "/api/v1/zones/zone-id" {
		t.Fatalf("create: status=%d location=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"name":"west"`) || !strings.Contains(w.Body.String(), `"description":"primary"`) {
		t.Fatalf("unexpected create response: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	request.Header.Set("Authorization", "Bearer good")
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"zones":[{"id":"zone-id"`) {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestProjectListUsesAuthenticatedPrincipal(t *testing.T) {
	store := &projectStore{projects: []catalog.Project{{ID: "project-1", Name: "dev", State: "enabled"}}}
	authenticator := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "user-7", Type: "user"}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	Handler(nil, nil, store, nil, nil, authenticator, nil, nil).ServeHTTP(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"project-1"`) {
		t.Fatalf("list projects: status=%d body=%s", w.Code, w.Body.String())
	}
	if store.issuer != authenticator.principal.Issuer || store.subject != authenticator.principal.Subject {
		t.Fatalf("project query identity = %q/%q", store.issuer, store.subject)
	}
}

func TestProjectListRequiresAuthentication(t *testing.T) {
	store := &projectStore{}
	for _, tc := range []struct {
		name   string
		auth   TokenAuthenticator
		header string
		want   int
	}{
		{"not configured", nil, "", http.StatusServiceUnavailable},
		{"missing bearer", fakeTokenAuthenticator{}, "", http.StatusUnauthorized},
		{"provider error", fakeTokenAuthenticator{err: authn.ErrProviderUnavailable}, "Bearer good", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
			request.Header.Set("Authorization", tc.header)
			w := httptest.NewRecorder()
			Handler(nil, nil, store, nil, nil, tc.auth, nil, nil).ServeHTTP(w, request)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}
}

type accountRoleAuthorizer struct{ allowed bool }

func (a accountRoleAuthorizer) AccountAccess(context.Context, string, string, string, authz.Permission) (bool, error) {
	return a.allowed, nil
}
func (a accountRoleAuthorizer) ProjectAccess(context.Context, string, string, string, authz.Permission) (bool, error) {
	return a.allowed, nil
}

func TestAccountAndProjectCreationRequireScopedAuthorization(t *testing.T) {
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin"}}
	for _, tc := range []struct {
		name, method, path, body string
		system, account          bool
		want                     int
	}{
		{"account denied", http.MethodPost, "/api/v1/accounts", `{"name":"team"}`, false, false, http.StatusForbidden},
		{"account created", http.MethodPost, "/api/v1/accounts", `{"name":"team"}`, true, false, http.StatusCreated},
		{"project denied", http.MethodPost, "/api/v1/accounts/00000000-0000-4000-8000-000000000000/projects", `{"name":"dev"}`, false, false, http.StatusForbidden},
		{"project invalid quota", http.MethodPost, "/api/v1/accounts/00000000-0000-4000-8000-000000000000/projects", `{"name":"dev","quotas":{"bogus":1}}`, false, true, http.StatusBadRequest},
		{"malformed account ID", http.MethodPost, "/api/v1/accounts/not-a-uuid/projects", `{"name":"dev"}`, false, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer good")
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			Handler(nil, nil, &projectStore{}, accountStore{}, &projectStore{}, auth, &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: tc.system}}, accountRoleAuthorizer{tc.account}).ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestMembershipMutationEnforcesScopeAndIssuer(t *testing.T) {
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}}
	for _, tc := range []struct {
		name, method, path, body string
		allowed                  bool
		want                     int
	}{
		{"account denied", http.MethodPost, "/api/v1/accounts/00000000-0000-4000-8000-000000000000/members", `{"issuer":"https://idp.example","subject":"person","principal_type":"user","role":"account_reader"}`, false, http.StatusForbidden},
		{"account members listed", http.MethodGet, "/api/v1/accounts/00000000-0000-4000-8000-000000000000/members", "", true, http.StatusOK},
		{"account member created", http.MethodPost, "/api/v1/accounts/00000000-0000-4000-8000-000000000000/members", `{"issuer":"https://idp.example","subject":"person","principal_type":"user","role":"account_reader"}`, true, http.StatusOK},
		{"account member revoked", http.MethodDelete, "/api/v1/accounts/00000000-0000-4000-8000-000000000000/members/00000000-0000-4000-8000-000000000001", "", true, http.StatusNoContent},
		{"cross-issuer rejected", http.MethodPost, "/api/v1/accounts/00000000-0000-4000-8000-000000000000/members", `{"issuer":"https://other.example","subject":"person","principal_type":"user","role":"account_reader"}`, true, http.StatusBadRequest},
		{"project member created", http.MethodPost, "/api/v1/projects/00000000-0000-4000-8000-000000000000/members", `{"issuer":"https://idp.example","subject":"person","principal_type":"user","role":"project_operator"}`, true, http.StatusOK},
		{"project role rejected", http.MethodPost, "/api/v1/projects/00000000-0000-4000-8000-000000000000/members", `{"issuer":"https://idp.example","subject":"person","principal_type":"user","role":"account_admin"}`, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &projectStore{}
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer good")
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			Handler(nil, nil, store, accountStore{}, store, auth, &fakeSystemAuthorizer{}, accountRoleAuthorizer{tc.allowed}).ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
			}
			if (tc.name == "account member created" || tc.name == "project member created") && (!strings.Contains(w.Body.String(), `"subject":"person"`) || store.role == "") {
				t.Fatalf("membership not persisted as requested: scope=%q role=%q body=%s", store.scope, store.role, w.Body.String())
			}
		})
	}
}

func TestVMCreateIsProjectScopedAndDurable(t *testing.T) {
	const projectID = "00000000-0000-4000-8000-000000000000"
	for _, tc := range []struct {
		name, idempotency string
		allowed           bool
		err               error
		want              int
	}{
		{"denied", "key-1", false, nil, http.StatusForbidden},
		{"missing idempotency", "", true, nil, http.StatusBadRequest},
		{"quota exceeded", "key-1", true, catalog.ErrQuotaExceeded, http.StatusConflict},
		{"template unavailable", "key-1", true, catalog.ErrNotFound, http.StatusNotFound},
		{"offering incompatible", "key-1", true, catalog.ErrOfferingUnavailable, http.StatusUnprocessableEntity},
		{"idempotency conflict", "key-1", true, jobs.ErrIdempotencyConflict, http.StatusConflict},
		{"accepted", "key-1", true, nil, http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &projectStore{err: tc.err}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/vms", strings.NewReader(`{"name":"worker-1","template_id":"00000000-0000-4000-8000-000000000001","offering_id":"00000000-0000-4000-8000-000000000002"}`))
			req.Header.Set("Authorization", "Bearer good")
			req.Header.Set("Content-Type", "application/json")
			if tc.idempotency != "" {
				req.Header.Set("Idempotency-Key", tc.idempotency)
			}
			w := httptest.NewRecorder()
			Handler(nil, nil, store, nil, nil, fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "operator", Type: "user"}}, nil, accountRoleAuthorizer{tc.allowed}).ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
			}
			if tc.name == "accepted" && (!strings.Contains(w.Body.String(), `"state":"queued"`) || !strings.Contains(w.Body.String(), `"job_id":"job-id"`) || store.vmActor.Subject != "operator" || store.vmSpec.IdempotencyKey != "key-1") {
				t.Fatalf("VM desired state/job not returned: actor=%#v spec=%#v body=%s", store.vmActor, store.vmSpec, w.Body.String())
			}
		})
	}
}

func TestJobStatusIsProjectScopedAndSanitized(t *testing.T) {
	const projectID = "00000000-0000-4000-8000-000000000000"
	const jobID = "00000000-0000-4000-8000-000000000001"
	const otherProjectID = "00000000-0000-4000-8000-000000000002"
	retryAt := time.Date(2026, time.January, 1, 2, 3, 4, 0, time.UTC)
	store := &projectStore{job: catalog.Job{
		ID: jobID, ProjectID: projectID, Status: "queued", Attempts: 1, MaxAttempts: 5, RetryAt: &retryAt,
		FailureCategory: "execution", FailureReason: "The executor did not complete the VM operation.",
	}}
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "reader", Type: "user"}}
	for _, tc := range []struct {
		name, project, suffix string
		allowed               bool
		wantStatus            int
		wantJob               bool
	}{
		{"get", projectID, "/" + jobID, true, http.StatusOK, true},
		{"list", projectID, "", true, http.StatusOK, true},
		{"get wrong project", otherProjectID, "/" + jobID, true, http.StatusNotFound, false},
		{"list wrong project", otherProjectID, "", true, http.StatusOK, false},
		{"get denied", projectID, "/" + jobID, false, http.StatusForbidden, false},
		{"list denied", projectID, "", false, http.StatusForbidden, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+tc.project+"/jobs"+tc.suffix, nil)
			req.Header.Set("Authorization", "Bearer good")
			w := httptest.NewRecorder()
			Handler(nil, nil, store, nil, nil, auth, nil, accountRoleAuthorizer{tc.allowed}).ServeHTTP(w, req)
			payload := w.Body.String()
			if w.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.wantStatus, payload)
			}
			if !tc.wantJob {
				if strings.Contains(payload, jobID) || strings.Contains(payload, "failure_reason") || strings.Contains(payload, "retry_at") {
					t.Fatalf("job data leaked: %s", payload)
				}
				return
			}
			for _, field := range []string{`"id":"` + jobID + `"`, `"status":"queued"`, `"retry_at":"2026-01-01T02:03:04Z"`, `"failure_category":"execution"`, `"failure_reason":"The executor did not complete the VM operation."`} {
				if !strings.Contains(payload, field) {
					t.Fatalf("missing %s in %s", field, payload)
				}
			}
			for _, field := range []string{"fencing_token", "last_error", "request"} {
				if strings.Contains(payload, field) {
					t.Fatalf("private field %s in %s", field, payload)
				}
			}
		})
	}
}

func TestCreateZoneRejectsInvalidRequests(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		body        string
		want        int
	}{
		{"wrong media type", "text/plain", `{"name":"west"}`, http.StatusUnsupportedMediaType},
		{"invalid JSON", "application/json", `{`, http.StatusBadRequest},
		{"unknown field", "application/json", `{"name":"west","state":"enabled"}`, http.StatusBadRequest},
		{"multiple values", "application/json", `{"name":"west"}{}`, http.StatusBadRequest},
		{"empty name", "application/json", `{"name":" "}`, http.StatusBadRequest},
		{"long name", "application/json", fmt.Sprintf(`{"name":%q}`, strings.Repeat("a", 129)), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/zones", strings.NewReader(tc.body))
			request.Header.Set("Content-Type", tc.contentType)
			request.Header.Set("Authorization", "Bearer good")
			w := httptest.NewRecorder()
			authorizedHandler(&zoneStore{}, nil, true).ServeHTTP(w, request)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestAPIErrorUsesProblemDetails(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	authorizedHandler(&zoneStore{}, nil, true).ServeHTTP(w, request)
	if w.Code != http.StatusBadRequest || w.Header().Get("Content-Type") != "application/problem+json" ||
		!strings.Contains(w.Body.String(), `"status":400`) || !strings.Contains(w.Body.String(), `"detail":"invalid JSON body"`) {
		t.Fatalf("unexpected problem response: status=%d content-type=%q body=%s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
}

func TestZoneStoreErrorsAreMapped(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{{catalog.ErrConflict, http.StatusConflict}, {errors.New("database offline"), http.StatusInternalServerError}} {
		store := &zoneStore{err: tc.err}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/zones", strings.NewReader(`{"name":"west"}`))
		request.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		request.Header.Set("Authorization", "Bearer good")
		authorizedHandler(store, nil, true).ServeHTTP(w, request)
		if w.Code != tc.want {
			t.Fatalf("got %d, want %d", w.Code, tc.want)
		}
	}
}

type fakeTokenAuthenticator struct {
	principal authn.Principal
	err       error
}

func (a fakeTokenAuthenticator) Authenticate(_ context.Context, token string) (authn.Principal, error) {
	if a.err != nil {
		return authn.Principal{}, a.err
	}
	if token != "Bearer good" {
		return authn.Principal{}, authn.ErrUnauthenticated
	}
	return a.principal, nil
}

type fakeSystemAuthorizer struct {
	allowed map[authz.Permission]bool
	err     error
	seen    []authz.Permission
}

func (a *fakeSystemAuthorizer) SystemAccess(_ context.Context, _, _ string, permission authz.Permission) (bool, error) {
	a.seen = append(a.seen, permission)
	return a.allowed[permission], a.err
}

func authorizedHandler(zones catalog.Infrastructure, authErr error, allowed bool) http.Handler {
	return Handler(nil, zones, nil, nil, nil,
		fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}, err: authErr},
		&fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: allowed, authz.Admin: allowed}}, nil)
}

func TestZoneRoutesRequireAuthenticationAndSystemRole(t *testing.T) {
	tests := []struct {
		name      string
		auth      TokenAuthenticator
		authority SystemAuthorizer
		header    string
		want      int
	}{
		{"auth not configured", nil, nil, "", http.StatusServiceUnavailable},
		{"missing bearer", fakeTokenAuthenticator{}, &fakeSystemAuthorizer{}, "", http.StatusUnauthorized},
		{"provider unavailable", fakeTokenAuthenticator{err: authn.ErrProviderUnavailable}, &fakeSystemAuthorizer{}, "Bearer good", http.StatusServiceUnavailable},
		{"denied", fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "reader"}}, &fakeSystemAuthorizer{}, "Bearer good", http.StatusForbidden},
		{"authorized", fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin"}}, &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: true}}, "Bearer good", http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
			request.Header.Set("Authorization", tc.header)
			w := httptest.NewRecorder()
			Handler(nil, &zoneStore{}, nil, nil, nil, tc.auth, tc.authority, nil).ServeHTTP(w, request)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestControllerRejectsExtraHyphenUUIDsAndNULBytesAndInvalidGateways(t *testing.T) {
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}}
	sysAuth := &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: true, authz.Admin: true}}
	store := &projectStore{}
	handler := Handler(nil, &zoneStore{}, store, accountStore{}, store, auth, sysAuth, accountRoleAuthorizer{true})

	// Extra-hyphen 36-char UUID must be rejected as 400.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones/12345678-1234-1234-1234-1234567890--/hosts", nil)
	req.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed UUID: status=%d want 400 body=%s", w.Code, w.Body.String())
	}

	// NUL bytes in zone, host, and account names must be rejected as 400.
	for _, tc := range []struct{ path, body string }{
		{"/api/v1/zones", `{"name":"west\u00001","description":"ok"}`},
		{"/api/v1/zones/00000000-0000-4000-8000-000000000001/hosts", `{"name":"kvm\u00001","management_address":"192.0.2.10"}`},
		{"/api/v1/accounts", `{"name":"team\u00001"}`},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer good")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("NUL byte at %s: status=%d want 400 body=%s", tc.path, w.Code, w.Body.String())
		}
	}

	// Unspecified/multicast/IPv4-mapped IPv6 gateways and ErrInvalidSpecification -> 400.
	projectID := "00000000-0000-4000-8000-000000000003"
	for _, body := range []string{
		`{"zone_id":"00000000-0000-4000-8000-000000000001","offering_id":"00000000-0000-4000-8000-000000000002","name":"bad-gw","ipv4_cidr":"0.0.0.0/8","ipv4_gateway":"0.0.0.0"}`,
		`{"zone_id":"00000000-0000-4000-8000-000000000001","offering_id":"00000000-0000-4000-8000-000000000002","name":"bad-gw","ipv4_cidr":"224.0.0.0/24","ipv4_gateway":"224.0.0.1"}`,
		`{"zone_id":"00000000-0000-4000-8000-000000000001","offering_id":"00000000-0000-4000-8000-000000000002","name":"bad-v6","ipv6_prefix":"::ffff:10.0.0.0/64"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/networks", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer good")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid network %s: status=%d want 400 body=%s", body, w.Code, w.Body.String())
		}
	}

	store.err = fmt.Errorf("%w: routed networks must belong to a VPC (vpc_id is required)", catalog.ErrInvalidSpecification)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/networks", strings.NewReader(`{"zone_id":"00000000-0000-4000-8000-000000000001","offering_id":"00000000-0000-4000-8000-000000000002","name":"n1","ipv4_cidr":"10.8.0.0/16"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "routed networks must belong to a VPC") {
		t.Fatalf("ErrInvalidSpecification mapping: status=%d want 400 with detail, body=%s", w.Code, w.Body.String())
	}
}

type deadlineCheckZones struct {
	zoneStore
	hasDeadline bool
}

func (z *deadlineCheckZones) ListZones(ctx context.Context) ([]catalog.Zone, error) {
	_, z.hasDeadline = ctx.Deadline()
	return nil, nil
}

func TestRequireSystemDoesNotLeakAuthTimeoutContext(t *testing.T) {
	zones := &deadlineCheckZones{}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	req.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	authorizedHandler(zones, nil, true).ServeHTTP(w, req)
	if w.Code != http.StatusOK || zones.hasDeadline {
		t.Fatalf("expected downstream handler to keep the request context: status=%d hasDeadline=%t", w.Code, zones.hasDeadline)
	}
}

type fakeTemplateRecorder struct {
	err    error
	calls  int
	lastID string
	size   int64
	digest [32]byte
}

func (r *fakeTemplateRecorder) RecordVerifiedRawTemplate(_ context.Context, id string, size int64, digest [32]byte, sourceURL, sourceSHA256 string) error {
	r.calls++
	r.lastID, r.size, r.digest = id, size, digest
	return r.err
}

type fakeHostTasks struct {
	verifyErr   error
	templateErr error
	claimTask   catalog.HostVMTask
	claimed     bool
	claimErr    error
	renewErr    error
	completeErr error
	failErr     error
	failedMsg   string
}

func (f *fakeHostTasks) VerifyHostCertificate(context.Context, string, []byte) error {
	return f.verifyErr
}
func (f *fakeHostTasks) HostCanDownloadTemplate(context.Context, string, []byte, string) error {
	return f.templateErr
}
func (f *fakeHostTasks) ClaimHostVMTask(context.Context, string, []byte, time.Duration) (catalog.HostVMTask, bool, error) {
	return f.claimTask, f.claimed, f.claimErr
}
func (f *fakeHostTasks) RenewHostVMTask(context.Context, string, []byte, string, int64, time.Duration) error {
	return f.renewErr
}
func (f *fakeHostTasks) CompleteHostVMTask(context.Context, string, []byte, string, int64) error {
	return f.completeErr
}
func (f *fakeHostTasks) FailHostVMTask(_ context.Context, _ string, _ []byte, _ string, _ int64, err error, _ time.Duration) error {
	f.failedMsg = err.Error()
	return f.failErr
}

func TestTemplateImportAndHostTaskEndpoints(t *testing.T) {
	tplStore, err := templates.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer tplStore.Close()
	recorder := &fakeTemplateRecorder{}
	tasks := &fakeHostTasks{}
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}}
	sysAuth := &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: true, authz.Admin: true}}
	handler := HandlerWithOptions(HandlerOptions{
		Zones:            &zoneStore{},
		Authenticator:    auth,
		Authorizer:       sysAuth,
		HostTasks:        tasks,
		TemplateStore:    tplStore,
		TemplateRecorder: recorder,
		MaxTemplateBytes: 1024 * 1024,
	})

	templateID := "00000000-0000-4000-8000-000000000010"
	rawPayload := strings.Repeat("A", 1024)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/templates/"+templateID+"/import", strings.NewReader(rawPayload))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/octet-stream")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || recorder.calls != 1 || recorder.size != 1024 || !strings.Contains(w.Body.String(), `"state":"ready"`) {
		t.Fatalf("import template: status=%d body=%s", w.Code, w.Body.String())
	}

	// DB failure rolls back newly staged raw file.
	recorder.err = catalog.ErrInvalidState
	badID := "00000000-0000-4000-8000-000000000011"
	req = httptest.NewRequest(http.MethodPost, "/api/v1/templates/"+badID+"/import", strings.NewReader(rawPayload))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/octet-stream")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("import DB conflict: status=%d body=%s", w.Code, w.Body.String())
	}
	if _, _, err := tplStore.OpenRaw(badID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected rolled back blob to be deleted, got %v", err)
	}

	// Agent raw template download requires mTLS.
	req = httptest.NewRequest(http.MethodGet, "/api/agent/v1/templates/"+templateID+"/raw", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated template download: status=%d", w.Code)
	}

	hostID := "00000000-0000-4000-8000-000000000001"
	identity, _ := url.Parse("spiffe://latticeve/host/" + hostID)
	leaf := &x509.Certificate{Raw: []byte("verified-certificate"), URIs: []*url.URL{identity}}
	tlsState := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}

	req = httptest.NewRequest(http.MethodGet, "/api/agent/v1/templates/"+templateID+"/raw", nil)
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != rawPayload {
		t.Fatalf("agent template download: status=%d len=%d", w.Code, w.Body.Len())
	}
	tasks.templateErr = catalog.ErrForbidden
	req = httptest.NewRequest(http.MethodGet, "/api/agent/v1/templates/"+templateID+"/raw", nil)
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unassigned template download: status=%d body=%s", w.Code, w.Body.String())
	}
	tasks.templateErr = nil

	// Claim: 204 when empty, 200 when claimed.
	req = httptest.NewRequest(http.MethodPost, "/api/agent/v1/tasks/claim", strings.NewReader(`{"lease_seconds":60}`))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("empty claim: status=%d body=%s", w.Code, w.Body.String())
	}

	jobID := "00000000-0000-4000-8000-000000000020"
	tasks.claimed = true
	tasks.claimTask = catalog.HostVMTask{JobID: jobID, Action: "create", VMID: "00000000-0000-4000-8000-000000000021", FencingToken: 1}
	req = httptest.NewRequest(http.MethodPost, "/api/agent/v1/tasks/claim", strings.NewReader(`{"lease_seconds":60}`))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), jobID) {
		t.Fatalf("claimed task: status=%d body=%s", w.Code, w.Body.String())
	}

	// Renew, complete, fail, and stale-lease 409.
	req = httptest.NewRequest(http.MethodPost, "/api/agent/v1/tasks/"+jobID+"/renew", strings.NewReader(`{"fencing_token":1,"lease_seconds":60}`))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("renew task: status=%d body=%s", w.Code, w.Body.String())
	}

	tasks.completeErr = jobs.ErrStaleLease
	req = httptest.NewRequest(http.MethodPost, "/api/agent/v1/tasks/"+jobID+"/complete", strings.NewReader(`{"fencing_token":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("stale complete: status=%d body=%s", w.Code, w.Body.String())
	}

	tasks.completeErr = nil
	req = httptest.NewRequest(http.MethodPost, "/api/agent/v1/tasks/"+jobID+"/complete", strings.NewReader(`{"fencing_token":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("complete task: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/agent/v1/tasks/"+jobID+"/fail", strings.NewReader(`{"fencing_token":1,"error":"disk full","retry_after_seconds":5}`))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = tlsState
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || tasks.failedMsg != "disk full" {
		t.Fatalf("fail task: status=%d msg=%q body=%s", w.Code, tasks.failedMsg, w.Body.String())
	}
}

type fakeSessionStore struct {
	mu       sync.Mutex
	sessions map[string]authn.BrowserSession
}

func newFakeSessionStore() *fakeSessionStore {
	return &fakeSessionStore{sessions: make(map[string]authn.BrowserSession)}
}

func (s *fakeSessionStore) CreateBrowserSession(_ context.Context, tokenHash []byte, session authn.BrowserSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[string(tokenHash)] = session
	return nil
}

func (s *fakeSessionStore) GetBrowserSession(_ context.Context, tokenHash []byte) (authn.BrowserSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[string(tokenHash)]
	if !ok {
		return authn.BrowserSession{}, catalog.ErrNotFound
	}
	return sess, nil
}

func (s *fakeSessionStore) RevokeBrowserSession(_ context.Context, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, string(tokenHash))
	return nil
}

type fakeOIDCAuth struct{}

func (fakeOIDCAuth) Providers() []string { return []string{"corp"} }
func (fakeOIDCAuth) BeginLogin(_ context.Context, provider, redirect string) (string, string, error) {
	return "https://idp.example/authorize?state=oidc-state-123&redirect=" + redirect + "&provider=" + provider, "oidc-state-123", nil
}
func (fakeOIDCAuth) CompleteLogin(_ context.Context, state, code string) (authn.Principal, string, error) {
	if state != "oidc-state-123" || code != "good-code" {
		return authn.Principal{}, "", authn.ErrUnauthenticated
	}
	return authn.Principal{Issuer: "https://idp.example", Subject: "alice", Type: "user"}, "/projects", nil
}

func TestBrowserOIDCSessionCSRFAndLogout(t *testing.T) {
	sessions := newFakeSessionStore()
	handler := HandlerWithOptions(HandlerOptions{
		Zones:         &zoneStore{},
		Projects:      &projectStore{projects: []catalog.Project{{ID: "p1", Name: "dev"}}},
		Authenticator: fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "api-user", Type: "user"}},
		Authorizer:    &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: true, authz.Admin: true}},
		Sessions:      sessions,
		OIDC:          fakeOIDCAuth{},
	})

	// List providers.
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/providers", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"corp"`) {
		t.Fatalf("/auth/providers = %d %s", w.Code, w.Body.String())
	}

	// Begin login sets state cookie and redirects.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/login?redirect=/projects", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("/auth/login = %d %s", w.Code, w.Body.String())
	}
	var stateCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || stateCookie.Value != "oidc-state-123" || !stateCookie.HttpOnly {
		t.Fatalf("missing/invalid OIDC state cookie: %#v", stateCookie)
	}

	// Mismatched state cookie is rejected.
	badCB := httptest.NewRequest(http.MethodGet, "/auth/callback?state=oidc-state-123&code=good-code", nil)
	badCB.AddCookie(&http.Cookie{Name: oidcStateCookieName, Value: "wrong"})
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, badCB)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatched state cookie: status=%d", w.Code)
	}

	// Valid callback sets HttpOnly session cookie and redirects to /projects.
	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?state=oidc-state-123&code=good-code", nil)
	cbReq.AddCookie(stateCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, cbReq)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/projects" {
		t.Fatalf("/auth/callback = %d loc=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("missing HttpOnly session cookie: %#v", sessCookie)
	}

	// /auth/me returns principal and CSRF token.
	meReq := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	meReq.AddCookie(sessCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, meReq)
	if w.Code != http.StatusOK {
		t.Fatalf("/auth/me = %d %s", w.Code, w.Body.String())
	}
	var me struct {
		Subject   string `json:"subject"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || me.Subject != "alice" || me.CSRFToken == "" {
		t.Fatalf("invalid /auth/me response: %s (%v)", w.Body.String(), err)
	}

	// Cookie GET /api/v1/projects succeeds.
	projReq := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	projReq.AddCookie(sessCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, projReq)
	if w.Code != http.StatusOK {
		t.Fatalf("cookie GET /api/v1/projects = %d %s", w.Code, w.Body.String())
	}

	// Invalid Authorization Bearer header does not fall back to session cookie.
	badAuthReq := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	badAuthReq.Header.Set("Authorization", "Bearer bad-token")
	badAuthReq.AddCookie(sessCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, badAuthReq)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bad bearer with valid cookie = %d, want 401", w.Code)
	}

	// Cookie POST without X-CSRF-Token is rejected with 403.
	noCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/zones", strings.NewReader(`{"name":"west"}`))
	noCSRF.Header.Set("Content-Type", "application/json")
	noCSRF.AddCookie(sessCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, noCSRF)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cookie POST without CSRF = %d, want 403", w.Code)
	}

	// Cookie POST with valid X-CSRF-Token succeeds.
	withCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/zones", strings.NewReader(`{"name":"west"}`))
	withCSRF.Header.Set("Content-Type", "application/json")
	withCSRF.Header.Set("X-CSRF-Token", me.CSRFToken)
	withCSRF.AddCookie(sessCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, withCSRF)
	if w.Code != http.StatusCreated {
		t.Fatalf("cookie POST with CSRF = %d %s", w.Code, w.Body.String())
	}

	// Logout requires CSRF, then revokes session.
	logoutReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	logoutReq.Header.Set("X-CSRF-Token", me.CSRFToken)
	logoutReq.AddCookie(sessCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, logoutReq)
	if w.Code != http.StatusNoContent {
		t.Fatalf("/auth/logout = %d %s", w.Code, w.Body.String())
	}
	afterLogout := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	afterLogout.AddCookie(sessCookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, afterLogout)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("/auth/me after logout = %d, want 401", w.Code)
	}
}

type fakeNetworkPorts struct {
	ports []catalog.Port
	alloc catalog.IPAllocation
	err   error
}

func (f *fakeNetworkPorts) ListPorts(context.Context, string, string) ([]catalog.Port, error) {
	return f.ports, f.err
}
func (f *fakeNetworkPorts) CreatePort(_ context.Context, spec catalog.PortSpec) (catalog.Port, error) {
	if f.err != nil {
		return catalog.Port{}, f.err
	}
	return catalog.Port{ID: "00000000-0000-4000-8000-000000000099", ProjectID: spec.ProjectID, NetworkID: spec.NetworkID, OwnerType: spec.OwnerType, OwnerID: spec.OwnerID, MAC: spec.MAC, State: "pending"}, nil
}
func (f *fakeNetworkPorts) AllocateIP(_ context.Context, projectID, portID, address, allocType string) (catalog.IPAllocation, error) {
	if f.err != nil {
		return catalog.IPAllocation{}, f.err
	}
	if address == "" {
		address = "198.51.100.10"
	}
	return catalog.IPAllocation{ProjectID: projectID, PortID: portID, Address: address, Type: allocType}, nil
}

func TestProviderStateAndPortAllocationRoutes(t *testing.T) {
	zones := &zoneStore{}
	ports := &fakeNetworkPorts{ports: []catalog.Port{{ID: "00000000-0000-4000-8000-000000000099"}}}
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}}
	handler := HandlerWithOptions(HandlerOptions{
		Zones:             zones,
		Projects:          &projectStore{},
		Authenticator:     auth,
		Authorizer:        &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: true}},
		AccountAuthorizer: accountRoleAuthorizer{true},
		NetworkPorts:      ports,
	})

	zoneID := "00000000-0000-4000-8000-000000000001"
	providerID := "00000000-0000-4000-8000-000000000002"
	projectID := "00000000-0000-4000-8000-000000000003"
	networkID := "00000000-0000-4000-8000-000000000004"
	portID := "00000000-0000-4000-8000-000000000099"

	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/provider-networks/"+providerID+"/state", strings.NewReader(`{"state":"enabled"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"enabled"`) {
		t.Fatalf("set provider state: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/networks/"+networkID+"/ports", strings.NewReader(`{"owner_type":"vm","owner_id":"00000000-0000-4000-8000-000000000005","mac_address":"02:00:00:00:00:01"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create port: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/networks/"+networkID+"/ports", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), portID) {
		t.Fatalf("list ports: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/ports/"+portID+"/allocations", strings.NewReader(`{"allocation_type":"public"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"198.51.100.10"`) {
		t.Fatalf("allocate public IP: %d %s", w.Code, w.Body.String())
	}

	ports.err = catalog.ErrQuotaExceeded
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/ports/"+portID+"/allocations", strings.NewReader(`{"allocation_type":"public"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("quota exceeded: %d %s", w.Code, w.Body.String())
	}
}

type fakeCARotation struct {
	records []catalog.AgentCARecord
	bundle  catalog.AgentCABundle
	err     error
}

func (f *fakeCARotation) ListAgentCAs(context.Context) ([]catalog.AgentCARecord, error) {
	return f.records, f.err
}
func (f *fakeCARotation) StageAgentCA(_ context.Context, certPEM, fp []byte, notAfter time.Time) (catalog.AgentCARecord, error) {
	if f.err != nil {
		return catalog.AgentCARecord{}, f.err
	}
	rec := catalog.AgentCARecord{Fingerprint: fmt.Sprintf("%x", fp), CertificatePEM: string(certPEM), State: "staged", NotAfter: notAfter}
	f.records = append(f.records, rec)
	return rec, nil
}
func (f *fakeCARotation) PromoteAgentCA(_ context.Context, fp []byte) (catalog.AgentCARecord, error) {
	if f.err != nil {
		return catalog.AgentCARecord{}, f.err
	}
	return catalog.AgentCARecord{Fingerprint: fmt.Sprintf("%x", fp), State: "active"}, nil
}
func (f *fakeCARotation) RetireAgentCA(_ context.Context, fp []byte) (catalog.AgentCARecord, error) {
	if f.err != nil {
		return catalog.AgentCARecord{}, f.err
	}
	return catalog.AgentCARecord{Fingerprint: fmt.Sprintf("%x", fp), State: "retired"}, nil
}
func (f *fakeCARotation) TrustedAgentCABundle(context.Context) (catalog.AgentCABundle, error) {
	return f.bundle, f.err
}

func TestAgentCARotationEndpoints(t *testing.T) {
	caCertPEM, _, err := hostagent.GenerateCertificateAuthority()
	if err != nil {
		t.Fatal(err)
	}
	rot := &fakeCARotation{bundle: catalog.AgentCABundle{ActiveFingerprint: strings.Repeat("a", 64), BundlePEM: string(caCertPEM)}}
	tasks := &fakeHostTasks{}
	handler := HandlerWithOptions(HandlerOptions{
		Zones:           &zoneStore{},
		Authenticator:   fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}},
		Authorizer:      &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: true, authz.Admin: true}},
		HostTasks:       tasks,
		AgentCARotation: rot,
	})

	stageBody, _ := json.Marshal(map[string]string{"certificate_pem": string(caCertPEM)})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/cluster/agent-ca/stage", bytes.NewReader(stageBody))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated || len(rot.records) != 1 {
		t.Fatalf("stage CA: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/cluster/agent-ca", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"staged"`) {
		t.Fatalf("list CAs: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/agent-ca/promote", strings.NewReader(`{"fingerprint":"`+rot.records[0].Fingerprint+`"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"active"`) {
		t.Fatalf("promote CA: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/agent-ca/retire", strings.NewReader(`{"fingerprint":"`+rot.records[0].Fingerprint+`"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"retired"`) {
		t.Fatalf("retire CA: %d %s", w.Code, w.Body.String())
	}

	// Agent CA bundle requires mTLS.
	req = httptest.NewRequest(http.MethodGet, "/api/agent/v1/ca-bundle", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated ca-bundle: %d", w.Code)
	}

	hostID := "00000000-0000-4000-8000-000000000001"
	identity, _ := url.Parse("spiffe://latticeve/host/" + hostID)
	leaf := &x509.Certificate{Raw: []byte("verified-certificate"), URIs: []*url.URL{identity}}
	req = httptest.NewRequest(http.MethodGet, "/api/agent/v1/ca-bundle", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"bundle_pem"`) {
		t.Fatalf("agent ca-bundle: %d %s", w.Code, w.Body.String())
	}
}

type fakeK3sClusters struct {
	cluster   catalog.K3sCluster
	nodes     []catalog.K3sNode
	err       error
	scaleSpec catalog.K3sClusterScaleSpec
}

func (f *fakeK3sClusters) ListK3sClusters(context.Context, string) ([]catalog.K3sCluster, error) {
	return []catalog.K3sCluster{f.cluster}, f.err
}
func (f *fakeK3sClusters) GetK3sCluster(context.Context, string, string) (catalog.K3sCluster, error) {
	return f.cluster, f.err
}
func (f *fakeK3sClusters) CreateK3sCluster(_ context.Context, _ catalog.Principal, spec catalog.K3sClusterCreateSpec) (catalog.K3sCluster, string, error) {
	if f.err != nil {
		return catalog.K3sCluster{}, "", f.err
	}
	f.cluster = catalog.K3sCluster{
		ID:                "00000000-0000-4000-8000-000000000050",
		ProjectID:         spec.ProjectID,
		NetworkID:         spec.NetworkID,
		Name:              spec.Name,
		K3sVersion:        spec.K3sVersion,
		ControlPlaneCount: spec.ControlPlaneCount,
		WorkerCount:       spec.WorkerCount,
		State:             "creating",
	}
	return f.cluster, "k3s-join-secret", nil
}
func (f *fakeK3sClusters) ScaleOrUpgradeK3sCluster(_ context.Context, _ catalog.Principal, _, _ string, spec catalog.K3sClusterScaleSpec) (catalog.K3sCluster, error) {
	f.scaleSpec = spec
	if f.err != nil {
		return catalog.K3sCluster{}, f.err
	}
	if spec.WorkerCount != nil {
		f.cluster.WorkerCount = *spec.WorkerCount
	}
	if spec.K3sVersion != "" {
		f.cluster.K3sVersion = spec.K3sVersion
		f.cluster.State = "upgrading"
	}
	return f.cluster, nil
}
func (f *fakeK3sClusters) DeleteK3sCluster(context.Context, catalog.Principal, string, string) (catalog.K3sCluster, error) {
	f.cluster.State = "deleting"
	return f.cluster, f.err
}
func (f *fakeK3sClusters) ListK3sNodes(context.Context, string, string) ([]catalog.K3sNode, error) {
	return f.nodes, f.err
}
func (f *fakeK3sClusters) RecordK3sKubeconfig(_ context.Context, _, token, yaml string) error {
	if token != "cb-secret" {
		return catalog.ErrForbidden
	}
	f.nodes = append(f.nodes, catalog.K3sNode{ID: yaml})
	f.cluster.KubeconfigReady = true
	return f.err
}
func (f *fakeK3sClusters) GetK3sKubeconfig(context.Context, string, string) (string, error) {
	if !f.cluster.KubeconfigReady {
		return "", catalog.ErrInvalidState
	}
	return f.nodes[len(f.nodes)-1].ID, f.err
}

func TestK3sClusterRoutes(t *testing.T) {
	k3sStore := &fakeK3sClusters{
		nodes: []catalog.K3sNode{{ID: "n1", Role: "server", Ordinal: 0, State: "ready"}},
	}
	handler := HandlerWithOptions(HandlerOptions{
		Projects:          &projectStore{},
		Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "op", Type: "user"}},
		AccountAuthorizer: accountRoleAuthorizer{true},
		K3sClusters:       k3sStore,
	})

	projectID := "00000000-0000-4000-8000-000000000003"
	body := `{"name":"prod","network_id":"00000000-0000-4000-8000-000000000001","k3s_version":"v1.31.4+k3s1","template_id":"00000000-0000-4000-8000-000000000002","control_plane_offering_id":"00000000-0000-4000-8000-000000000004","worker_offering_id":"00000000-0000-4000-8000-000000000004","control_plane_count":1,"worker_count":2}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"join_token":"k3s-join-secret"`) {
		t.Fatalf("create k3s cluster: %d %s", w.Code, w.Body.String())
	}

	// template_id is optional; the controller resolves the official image.
	noTemplateBody := `{"name":"prod-auto","network_id":"00000000-0000-4000-8000-000000000001","k3s_version":"v1.31.4+k3s1","control_plane_offering_id":"00000000-0000-4000-8000-000000000004","worker_offering_id":"00000000-0000-4000-8000-000000000004","control_plane_count":1,"worker_count":1}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters", strings.NewReader(noTemplateBody))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create k3s cluster without template_id: %d %s", w.Code, w.Body.String())
	}

	// Reject invalid control_plane_count=2 and invalid k3s_version.
	for _, bad := range []string{
		`{"name":"bad","network_id":"00000000-0000-4000-8000-000000000001","k3s_version":"v1.31.4+k3s1","template_id":"00000000-0000-4000-8000-000000000002","control_plane_offering_id":"00000000-0000-4000-8000-000000000004","worker_offering_id":"00000000-0000-4000-8000-000000000004","control_plane_count":2}`,
		`{"name":"bad","network_id":"00000000-0000-4000-8000-000000000001","k3s_version":"bad","template_id":"00000000-0000-4000-8000-000000000002","control_plane_offering_id":"00000000-0000-4000-8000-000000000004","worker_offering_id":"00000000-0000-4000-8000-000000000004","control_plane_count":1}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters", strings.NewReader(bad))
		req.Header.Set("Authorization", "Bearer good")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid k3s spec %s: %d", bad, w.Code)
		}
	}

	clusterID := "00000000-0000-4000-8000-000000000050"
	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID, nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"nodes":[`) {
		t.Fatalf("get k3s cluster: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/scale", strings.NewReader(`{"worker_count":5,"k3s_version":"v1.31.5+k3s1","template_id":"00000000-0000-4000-8000-000000000009"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"upgrading"`) {
		t.Fatalf("scale k3s cluster: %d %s", w.Code, w.Body.String())
	}
	if k3sStore.scaleSpec.TemplateID != "00000000-0000-4000-8000-000000000009" {
		t.Fatalf("scale template_id = %q", k3sStore.scaleSpec.TemplateID)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/internal/k3s/"+clusterID+"/kubeconfig", strings.NewReader("apiVersion: v1\n"))
	req.Header.Set("X-Cluster-Token", "wrong")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bad callback token: %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/internal/k3s/"+clusterID+"/kubeconfig", strings.NewReader("apiVersion: v1\n"))
	req.Header.Set("X-Cluster-Token", "cb-secret")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("good callback: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/kubeconfig", nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "apiVersion: v1") {
		t.Fatalf("get kubeconfig: %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID, nil)
	req.Header.Set("Authorization", "Bearer good")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"state":"deleting"`) {
		t.Fatalf("delete k3s cluster: %d %s", w.Code, w.Body.String())
	}
}

func TestUpdateAndDeleteZonesAndProjects(t *testing.T) {
	zones := &zoneStore{}
	projects := &projectStore{}
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}}
	adminAuth := accountRoleAuthorizer{true}
	sysAllow := &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.View: true, authz.Admin: true}}
	handler := Handler(nil, zones, projects, nil, nil, auth, sysAllow, adminAuth)
	zoneID := "00000000-0000-4000-8000-000000000101"
	projectID := "00000000-0000-4000-8000-000000000202"

	req := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer good")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	if w := req(http.MethodPatch, "/api/v1/zones/"+zoneID, `{"name":"east","description":"updated"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"east"`) {
		t.Fatalf("update zone: %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPatch, "/api/v1/zones/"+zoneID, `{"name":" "}`); w.Code != http.StatusBadRequest {
		t.Fatalf("blank zone name: %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/zones/"+zoneID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete zone: %d %s", w.Code, w.Body.String())
	}
	zones.err = catalog.ErrConflict
	if w := req(http.MethodDelete, "/api/v1/zones/"+zoneID, ""); w.Code != http.StatusConflict {
		t.Fatalf("delete busy zone: %d %s", w.Code, w.Body.String())
	}
	zones.err = nil

	if w := req(http.MethodPatch, "/api/v1/projects/"+projectID, `{"name":"platform"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"platform"`) {
		t.Fatalf("update project: %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodPatch, "/api/v1/projects/"+projectID, `{"name":""}`); w.Code != http.StatusBadRequest {
		t.Fatalf("blank project name: %d %s", w.Code, w.Body.String())
	}
	if w := req(http.MethodDelete, "/api/v1/projects/"+projectID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete project: %d %s", w.Code, w.Body.String())
	}
	projects.err = catalog.ErrConflict
	if w := req(http.MethodDelete, "/api/v1/projects/"+projectID, ""); w.Code != http.StatusConflict {
		t.Fatalf("delete busy project: %d %s", w.Code, w.Body.String())
	}
	projects.err = nil

	sysDeny := &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{}}
	deniedHandler := Handler(nil, zones, projects, nil, nil, auth, sysDeny, accountRoleAuthorizer{false})
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPatch, "/api/v1/zones/" + zoneID, `{"name":"x"}`},
		{http.MethodDelete, "/api/v1/zones/" + zoneID, ""},
		{http.MethodPatch, "/api/v1/projects/" + projectID, `{"name":"x"}`},
		{http.MethodDelete, "/api/v1/projects/" + projectID, ""},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer good")
		if tc.body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		deniedHandler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("denied %s %s: got %d want 403", tc.method, tc.path, w.Code)
		}
	}
}

func (s *zoneStore) DeleteVMOffering(_ context.Context, projectID, offeringID string) error {
	if projectID != "" {
		return catalog.ErrInvalidSpecification
	}
	if s.err != nil {
		return s.err
	}
	return nil
}

func TestDeleteGlobalInstanceTypeRoutesAndSafeguards(t *testing.T) {
	zones := &zoneStore{}
	auth := fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "admin", Type: "user"}}
	sysAllow := &fakeSystemAuthorizer{allowed: map[authz.Permission]bool{authz.Admin: true}}
	handler := Handler(nil, zones, nil, nil, nil, auth, sysAllow, nil)
	offeringID := "00000000-0000-4000-8000-000000000099"

	doDelete := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodDelete, path, nil)
		r.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	if w := doDelete("/api/v1/instance-types/" + offeringID); w.Code != http.StatusNoContent {
		t.Fatalf("delete global instance type = %d, want 204 (%s)", w.Code, w.Body.String())
	}
	if w := doDelete("/api/v1/vm-offerings/" + offeringID); w.Code != http.StatusNoContent || w.Header().Get("Deprecation") != "true" {
		t.Fatalf("deprecated delete global vm offering = %d dep=%q, want 204 + Deprecation", w.Code, w.Header().Get("Deprecation"))
	}
	zones.err = catalog.ErrConflict
	if w := doDelete("/api/v1/instance-types/" + offeringID); w.Code != http.StatusConflict {
		t.Fatalf("delete referenced global instance type = %d, want 409 (%s)", w.Code, w.Body.String())
	}
	zones.err = catalog.ErrNotFound
	if w := doDelete("/api/v1/instance-types/" + offeringID); w.Code != http.StatusNotFound {
		t.Fatalf("delete missing global instance type = %d, want 404", w.Code)
	}
	if w := doDelete("/api/v1/instance-types/not-a-uuid"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid uuid = %d, want 400", w.Code)
	}
}
