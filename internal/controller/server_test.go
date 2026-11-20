package controller

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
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
}

func (s *projectStore) ListForPrincipal(_ context.Context, issuer, subject string) ([]catalog.Project, error) {
	s.issuer, s.subject = issuer, subject
	return s.projects, s.err
}

func (s *projectStore) CreateProject(context.Context, string, string, map[string]int64) (catalog.Project, error) {
	return catalog.Project{}, s.err
}

func (s *projectStore) CreateVM(_ context.Context, actor catalog.Principal, projectID string, spec catalog.VMCreateSpec) (catalog.VM, string, error) {
	s.vmActor, s.vmSpec = actor, spec
	return catalog.VM{ID: "vm-id", ProjectID: projectID, Name: spec.Name, State: "queued"}, "job-id", s.err
}
func (s *projectStore) ListVMs(context.Context, string) ([]catalog.VM, error) {
	return []catalog.VM{}, s.err
}
func (s *projectStore) GetJob(_ context.Context, projectID, jobID string) (catalog.Job, error) {
	return catalog.Job{ID: jobID, ProjectID: projectID, Status: "queued"}, s.err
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
	s.host = catalog.Host{ID: "host-id", ZoneID: spec.ZoneID, Name: spec.Name, ManagementAddress: spec.ManagementAddress, State: "discovered", CPUs: spec.CPUs, MemoryBytes: spec.MemoryBytes}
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
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts/join", strings.NewReader(`{"name":"worker-2","management_address":"192.0.2.12","cpus":8,"memory_bytes":17179869184}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusCreated || service.registered != 1 || service.registeredSpec.Name != "worker-2" || service.registeredSpec.ZoneID != zoneID || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"cluster_id":"cluster-id"`) || !strings.Contains(w.Body.String(), `"enrollment_token":"one-time-enrollment-token"`) || !strings.Contains(w.Body.String(), `"state":"discovered"`) {
		t.Fatalf("join status=%d headers=%v body=%s spec=%#v", w.Code, w.Header(), w.Body.String(), service.registeredSpec)
	}
	denied := Handler(nil, &zoneStore{}, nil, nil, nil, fakeTokenAuthenticator{}, &fakeSystemAuthorizer{}, nil, service)
	request = httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts/join", strings.NewReader(`{"name":"worker-3","management_address":"192.0.2.13","cpus":4,"memory_bytes":8589934592}`))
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
		`{"agent_version":"0.1.0","architecture":"amd64","cpus":4,"memory_bytes":1024,"kvm_available":true,"libvirt_version":""}`,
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
	for _, tc := range []struct{ path, body, want string }{
		{"/api/v1/templates", `{"name":"ubuntu","image_ref":"sha256:abc","os_type":"linux","minimum_cpus":1,"minimum_memory_bytes":1073741824}`, `"state":"preparing"`},
		{"/api/v1/vm-offerings", `{"name":"small","cpus":2,"memory_bytes":2147483648,"root_disk_bytes":10737418240}`, `"state":"enabled"`},
	} {
		request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		authorizedHandler(store, nil, true).ServeHTTP(w, request)
		if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s: status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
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
	request := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/hosts", strings.NewReader(`{"name":"kvm1","management_address":"192.0.2.10","cpus":8,"memory_bytes":17179869184}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"state":"discovered"`) || store.hostSpec.ZoneID != zoneID {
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
		`{"name":"kvm1","management_address":"127.0.0.1","cpus":2,"memory_bytes":1024}`,
		`{"name":"kvm1","management_address":"192.0.2.10","cpus":2,"memory_bytes":1024,"state":"enabled"}`,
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
	store := &projectStore{}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/jobs/"+jobID, nil)
	req.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	Handler(nil, nil, store, nil, nil, fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "reader", Type: "user"}}, nil, accountRoleAuthorizer{true}).ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"queued"`) || strings.Contains(w.Body.String(), "fencing_token") || strings.Contains(w.Body.String(), "last_error") || strings.Contains(w.Body.String(), "request") {
		t.Fatalf("unexpected job response: status=%d body=%s", w.Code, w.Body.String())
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
