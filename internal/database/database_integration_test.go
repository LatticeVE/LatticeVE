package database

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/autoscale"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/jobs"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/networking"
	"github.com/latticeve/latticeve/internal/ovn"
)

// The caller must supply a newly created disposable database.
func TestMigrateAndReadyPostgres(t *testing.T) {
	dsn := os.Getenv("LATTICEVE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LATTICEVE_TEST_DATABASE_URL not set")
	}
	t.Setenv("LATTICEVE_SECRET_KEY", "integration-test-secret-key")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var db string
	if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&db); err != nil || db != "latticeve_disposable_test" {
		t.Fatal("dedicated latticeve_disposable_test database required", err)
	}
	var present bool
	if err := pool.QueryRow(ctx, "SELECT to_regnamespace('latticeve') IS NOT NULL").Scan(&present); err != nil || present {
		t.Fatal("test requires an empty LatticeVE schema", err)
	}
	if err := Ready(ctx, pool); err == nil {
		t.Fatal("uninitialized database reported ready")
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal("migration retry:", err)
	}
	if err := Ready(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var version, tableCount int
	if err := pool.QueryRow(ctx, "SELECT version FROM latticeve.schema_version WHERE singleton = true").Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version = %d, want %d: %v", version, schemaVersion, err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'latticeve' AND table_type = 'BASE TABLE'").Scan(&tableCount); err != nil || tableCount != 76 {
		t.Fatalf("LatticeVE schema table count = %d, want 76: %v", tableCount, err)
	}
	clusterID, err := NewCatalog(pool).ClusterID(ctx)
	if err != nil || !catalog.ValidUUID(clusterID) {
		t.Fatalf("cluster id=%q err=%v", clusterID, err)
	}
	clusterIDAgain, err := NewCatalog(pool).ClusterID(ctx)
	if err != nil || clusterIDAgain != clusterID {
		t.Fatalf("cluster id changed across reads: %q != %q err=%v", clusterIDAgain, clusterID, err)
	}
	if err := ValidateHostAgentCA(ctx, pool, nil); err != nil {
		t.Fatalf("unconfigured CA on a new installation: %v", err)
	}
	agentCAFingerprint := sha256.Sum256([]byte("installation agent CA"))
	if err := ValidateHostAgentCA(ctx, pool, agentCAFingerprint[:]); err != nil {
		t.Fatalf("pin installation CA: %v", err)
	}
	if err := ValidateHostAgentCA(ctx, pool, agentCAFingerprint[:]); err != nil {
		t.Fatalf("validate unchanged installation CA: %v", err)
	}
	wrongAgentCA := sha256.Sum256([]byte("different installation CA"))
	if err := ValidateHostAgentCA(ctx, pool, wrongAgentCA[:]); err == nil {
		t.Fatal("accepted a replacement CA without rotation")
	}
	if err := ValidateHostAgentCA(ctx, pool, nil); err == nil {
		t.Fatal("accepted missing CA after installation CA was pinned")
	}
	catalogStore := NewCatalog(pool)
	defaultOfferings, err := catalogStore.ListVMOfferings(ctx)
	if err != nil || len(defaultOfferings) != 3 {
		t.Fatalf("default VM offerings = %#v, %v; want 3", defaultOfferings, err)
	}
	wantDefaults := map[string]struct {
		cpus   int
		memory int64
		disk   int64
	}{
		"small":  {cpus: 1, memory: 2 << 30, disk: 20 << 30},
		"medium": {cpus: 2, memory: 4 << 30, disk: 40 << 30},
		"large":  {cpus: 4, memory: 8 << 30, disk: 80 << 30},
	}
	for _, offering := range defaultOfferings {
		want, ok := wantDefaults[offering.Name]
		if !ok || offering.CPUs != want.cpus || offering.MemoryBytes != want.memory || offering.RootDiskBytes != want.disk || offering.State != "enabled" {
			t.Fatalf("unexpected default VM offering: %#v", offering)
		}
		delete(wantDefaults, offering.Name)
	}
	if len(wantDefaults) != 0 {
		t.Fatalf("missing default VM offerings: %#v", wantDefaults)
	}
	createdAccount, err := catalogStore.CreateAccount(ctx, "api-test-account")
	if err != nil || createdAccount.ID == "" || createdAccount.State != "enabled" {
		t.Fatalf("create account: %#v, %v", createdAccount, err)
	}
	if _, err := catalogStore.CreateAccount(ctx, "api-test-account"); err != catalog.ErrConflict {
		t.Fatalf("duplicate account error=%v, want conflict", err)
	}
	createdProject, err := catalogStore.CreateProject(ctx, createdAccount.ID, "api-test-project", map[string]int64{"instances": 4, "vcpus": 12})
	if err != nil || createdProject.AccountID != createdAccount.ID {
		t.Fatalf("create project: %#v, %v", createdProject, err)
	}
	var quotaCount int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM latticeve.project_quotas WHERE project_id = $1", createdProject.ID).Scan(&quotaCount); err != nil || quotaCount != 2 {
		t.Fatalf("project quotas=%d err=%v", quotaCount, err)
	}
	if _, err := catalogStore.CreateProject(ctx, "00000000-0000-4000-8000-000000000000", "missing-account-project", nil); err != catalog.ErrNotFound {
		t.Fatalf("missing account error=%v, want not found", err)
	}
	networkOfferingRecord, err := catalogStore.CreateNetworkOffering(ctx, catalog.NetworkOfferingSpec{Name: "api-routed-dual", Topology: "routed", IPv4Enabled: true, IPv6Enabled: true, DHCP4Enabled: true, DHCP6Enabled: true, RAEnabled: true})
	if err != nil || networkOfferingRecord.State != "enabled" {
		t.Fatalf("create network offering: %#v, %v", networkOfferingRecord, err)
	}
	networkOfferings, err := catalogStore.ListNetworkOfferings(ctx)
	if err != nil || len(networkOfferings) != 3 {
		t.Fatalf("list network offerings: %#v, %v", networkOfferings, err)
	}
	foundCreatedOffering := false
	for _, off := range networkOfferings {
		if off.ID == networkOfferingRecord.ID {
			foundCreatedOffering = true
		}
	}
	if !foundCreatedOffering {
		t.Fatalf("created network offering %q missing from %#v", networkOfferingRecord.ID, networkOfferings)
	}
	zone, err := catalogStore.CreateZone(ctx, "test-zone", "isolated integration fixture")
	if err != nil || zone.ID == "" || zone.State != "enabled" {
		t.Fatalf("create zone: %#v, %v", zone, err)
	}
	zones, err := catalogStore.ListZones(ctx)
	if err != nil || len(zones) != 1 || zones[0].ID != zone.ID {
		t.Fatalf("list zones: %#v, %v", zones, err)
	}
	if _, err := catalogStore.CreateZone(ctx, "test-zone", "duplicate"); err != catalog.ErrConflict {
		t.Fatalf("duplicate zone error = %v, want conflict", err)
	}
	providerRecord, err := catalogStore.CreateProviderNetwork(ctx, catalog.ProviderNetworkSpec{ZoneID: zone.ID, Name: "api-uplink", PhysicalNetwork: "uplink-api", VLANID: 30, MTU: 1450, IPv4CIDR: "203.0.113.0/24", IPv4Gateway: "203.0.113.1", IPv4AllocationStart: "203.0.113.10", IPv4AllocationEnd: "203.0.113.200"})
	if err != nil || providerRecord.State != "disabled" {
		t.Fatalf("create provider network: %#v, %v", providerRecord, err)
	}
	providerRecords, err := catalogStore.ListProviderNetworks(ctx, zone.ID)
	if err != nil || len(providerRecords) != 1 || providerRecords[0].ID != providerRecord.ID {
		t.Fatalf("list provider networks: %#v, %v", providerRecords, err)
	}
	if _, err := catalogStore.CreateProviderNetwork(ctx, catalog.ProviderNetworkSpec{ZoneID: zone.ID, Name: "bad-uplink", PhysicalNetwork: "uplink-api", VLANID: 31, MTU: 1450, IPv4CIDR: "203.0.114.0/24", IPv4Gateway: "203.0.114.1", IPv4AllocationStart: "203.0.114.1", IPv4AllocationEnd: "203.0.114.20"}); err != catalog.ErrInvalidSpecification {
		t.Fatalf("gateway inside provider allocation range error=%v, want invalid specification", err)
	}
	host, err := catalogStore.CreateHost(ctx, catalog.HostSpec{ZoneID: zone.ID, Name: "kvm1", ManagementAddress: "192.0.2.10"})
	if err != nil || host.ID == "" || host.State != "discovered" || host.ZoneID != zone.ID || host.CPUs != 0 || host.MemoryBytes != 0 {
		t.Fatalf("register host: %#v, %v", host, err)
	}
	oldEnrollment, err := catalogStore.IssueHostEnrollment(ctx, zone.ID, host.ID)
	if err != nil {
		t.Fatal("issue first host enrollment:", err)
	}
	enrollmentToken, err := catalogStore.IssueHostEnrollment(ctx, zone.ID, host.ID)
	if err != nil {
		t.Fatal("rotate host enrollment:", err)
	}
	if _, err := catalogStore.EnrollmentHost(ctx, oldEnrollment); err != catalog.ErrNotFound {
		t.Fatalf("superseded token error=%v, want not found", err)
	}
	if enrolledHost, err := catalogStore.EnrollmentHost(ctx, enrollmentToken); err != nil || enrolledHost != host.ID {
		t.Fatalf("resolve enrollment host=%q err=%v", enrolledHost, err)
	}
	fingerprint := sha256.Sum256([]byte("test-client-certificate"))
	if err := catalogStore.ConsumeHostEnrollment(ctx, enrollmentToken, host.ID, fingerprint[:], "abc123", time.Now().Add(90*24*time.Hour)); err != nil {
		t.Fatal("consume host enrollment:", err)
	}
	if err := catalogStore.ConsumeHostEnrollment(ctx, enrollmentToken, host.ID, fingerprint[:], "abc123", time.Now().Add(90*24*time.Hour)); err != catalog.ErrNotFound {
		t.Fatalf("replayed token error=%v, want not found", err)
	}
	replacementToken, err := catalogStore.IssueHostEnrollment(ctx, zone.ID, host.ID)
	if err != nil {
		t.Fatal("issue replacement enrollment:", err)
	}
	var revoked bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM latticeve.host_agent_certificates WHERE fingerprint=$1`, fingerprint[:]).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("previous host certificate revoked=%t err=%v", revoked, err)
	}
	validHeartbeat := catalog.HostHeartbeat{AgentVersion: "0.1.1", Architecture: "amd64", CPUs: 4, MemoryBytes: 8 << 30, KVMAvailable: true, LibvirtVersion: "libvirt 10.0"}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, host.ID, fingerprint[:], validHeartbeat); err != catalog.ErrNotFound {
		t.Fatalf("revoked certificate heartbeat error=%v, want not found", err)
	}
	if _, err := catalogStore.EnrollmentHost(ctx, replacementToken); err != nil {
		t.Fatal("resolve replacement token:", err)
	}
	newFingerprint := sha256.Sum256([]byte("replacement-client-certificate"))
	if err := catalogStore.ConsumeHostEnrollment(ctx, replacementToken, host.ID, newFingerprint[:], "def456", time.Now().Add(90*24*time.Hour)); err != nil {
		t.Fatal("consume replacement enrollment:", err)
	}
	ineligibleHeartbeat := validHeartbeat
	ineligibleHeartbeat.KVMAvailable = false
	ineligibleHeartbeat.LibvirtVersion = ""
	heartbeatHost, err := catalogStore.RecordHostHeartbeat(ctx, host.ID, newFingerprint[:], ineligibleHeartbeat)
	if err != nil || heartbeatHost.State != "discovered" || heartbeatHost.KVMAvailable || heartbeatHost.LastHeartbeatAt == nil {
		t.Fatalf("record ineligible host heartbeat: %#v, %v", heartbeatHost, err)
	}
	noLibvirtHeartbeat := validHeartbeat
	noLibvirtHeartbeat.LibvirtVersion = ""
	heartbeatHost, err = catalogStore.RecordHostHeartbeat(ctx, host.ID, newFingerprint[:], noLibvirtHeartbeat)
	if err != nil || heartbeatHost.State != "discovered" || !heartbeatHost.KVMAvailable || heartbeatHost.LastHeartbeatAt == nil {
		t.Fatalf("KVM without libvirt heartbeat: %#v, %v", heartbeatHost, err)
	}
	heartbeatHost, err = catalogStore.RecordHostHeartbeat(ctx, host.ID, newFingerprint[:], validHeartbeat)
	if err != nil || heartbeatHost.State != "enabled" || heartbeatHost.AgentVersion != "0.1.1" || heartbeatHost.Architecture != "amd64" || !heartbeatHost.KVMAvailable || heartbeatHost.CPUs != 4 || heartbeatHost.MemoryBytes != 8<<30 || heartbeatHost.LastHeartbeatAt == nil {
		t.Fatalf("record host heartbeat: %#v, %v", heartbeatHost, err)
	}
	renewedFingerprint := sha256.Sum256([]byte("renewed-client-certificate"))
	if err := catalogStore.RegisterRenewedHostCertificate(ctx, host.ID, newFingerprint[:], renewedFingerprint[:], "ghi789", time.Now().Add(90*24*time.Hour)); err != nil {
		t.Fatalf("register renewed host certificate: %v", err)
	}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, host.ID, newFingerprint[:], validHeartbeat); err != nil {
		t.Fatalf("old certificate stopped working before replacement confirmation: %v", err)
	}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, host.ID, renewedFingerprint[:], validHeartbeat); err != nil {
		t.Fatalf("renewed certificate heartbeat: %v", err)
	}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, host.ID, newFingerprint[:], validHeartbeat); err != catalog.ErrNotFound {
		t.Fatalf("old certificate remained valid after replacement confirmation: %v", err)
	}
	invalidRenewalFingerprint := sha256.Sum256([]byte("invalid-renewal"))
	if err := catalogStore.RegisterRenewedHostCertificate(ctx, host.ID, fingerprint[:], invalidRenewalFingerprint[:], "jkl012", time.Now().Add(90*24*time.Hour)); err != catalog.ErrNotFound {
		t.Fatalf("renewal with revoked certificate error=%v, want not found", err)
	}
	hosts, err := catalogStore.ListHosts(ctx, zone.ID)
	if err != nil || len(hosts) != 1 || hosts[0].ID != host.ID {
		t.Fatalf("list hosts: %#v, %v", hosts, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET last_heartbeat_at=clock_timestamp()-interval '2 minutes' WHERE id=$1`, host.ID); err != nil {
		t.Fatal("age host heartbeat:", err)
	}
	marked, err := catalogStore.MarkStaleHostsUnreachable(ctx, time.Minute)
	if err != nil || marked != 1 {
		t.Fatalf("mark stale host: count=%d err=%v", marked, err)
	}
	marked, err = catalogStore.MarkStaleHostsUnreachable(ctx, time.Minute)
	if err != nil || marked != 0 {
		t.Fatalf("repeat stale sweep: count=%d err=%v", marked, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET state='maintenance' WHERE id=$1`, host.ID); err != nil {
		t.Fatal("set host maintenance:", err)
	}
	marked, err = catalogStore.MarkStaleHostsUnreachable(ctx, time.Minute)
	if err != nil || marked != 0 {
		t.Fatalf("maintenance host changed by stale sweep: count=%d err=%v", marked, err)
	}
	if _, err := catalogStore.CreateHost(ctx, catalog.HostSpec{ZoneID: zone.ID, Name: "other", ManagementAddress: "192.0.2.10"}); err != catalog.ErrConflict {
		t.Fatalf("duplicate host address error=%v, want conflict", err)
	}
	if _, err := catalogStore.CreateHost(ctx, catalog.HostSpec{ZoneID: "00000000-0000-4000-8000-000000000000", Name: "missing-zone", ManagementAddress: "192.0.2.11"}); err != catalog.ErrNotFound {
		t.Fatalf("missing zone host error=%v, want not found", err)
	}
	poolRecord, err := catalogStore.CreateStoragePool(ctx, catalog.StoragePoolSpec{ZoneID: zone.ID, Name: "local", Backend: "directory", CapacityBytes: 100 << 30})
	if err != nil || poolRecord.State != "unreachable" || poolRecord.AvailableBytes != 0 {
		t.Fatalf("register storage pool: %#v, %v", poolRecord, err)
	}
	storagePools, err := catalogStore.ListStoragePools(ctx, zone.ID)
	if err != nil || len(storagePools) != 1 || storagePools[0].ID != poolRecord.ID {
		t.Fatalf("list storage pools: %#v, %v", storagePools, err)
	}
	const cephSecret = "AQBtestCephXKey123456=="
	cephPoolRecord, err := catalogStore.CreateStoragePool(ctx, catalog.StoragePoolSpec{
		ZoneID: zone.ID, Name: "ceph-rbd", Backend: "ceph", Shared: true,
		BackendConfig: &catalog.StoragePoolBackendConfig{Monitors: "10.88.0.21:6789", CephPool: "latticeve", CephUser: "latticeve"},
		BackendSecret: cephSecret,
		CapacityBytes: 200 << 30,
	})
	if err != nil || !cephPoolRecord.HasSecret || !cephPoolRecord.Shared || cephPoolRecord.BackendConfig == nil || cephPoolRecord.BackendConfig.CephPool != "latticeve" {
		t.Fatalf("register ceph storage pool: %#v, %v", cephPoolRecord, err)
	}
	var encSecret []byte
	if err := pool.QueryRow(ctx, `SELECT backend_secret_enc FROM latticeve.storage_pools WHERE id = $1::uuid`, cephPoolRecord.ID).Scan(&encSecret); err != nil {
		t.Fatalf("query encrypted storage secret: %v", err)
	}
	if len(encSecret) == 0 || strings.Contains(string(encSecret), cephSecret) {
		t.Fatalf("expected encrypted backend_secret_enc without plaintext, got %d bytes", len(encSecret))
	}
	storagePoolsAfterCeph, err := catalogStore.ListStoragePools(ctx, zone.ID)
	if err != nil || len(storagePoolsAfterCeph) != 2 {
		t.Fatalf("list storage pools after ceph: %#v, %v", storagePoolsAfterCeph, err)
	}
	templateRecord, err := catalogStore.CreateTemplate(ctx, catalog.TemplateSpec{Name: "ubuntu-image", ImageRef: "sha256:abc", OSType: "linux", MinimumCPUs: 1, MinimumMemoryBytes: 1 << 30})
	if err != nil || templateRecord.State != "preparing" {
		t.Fatalf("create template: %#v, %v", templateRecord, err)
	}
	templates, err := catalogStore.ListTemplates(ctx)
	if err != nil || len(templates) != 1 || templates[0].ID != templateRecord.ID {
		t.Fatalf("list templates: %#v, %v", templates, err)
	}
	offeringRecord, err := catalogStore.CreateVMOffering(ctx, catalog.VMOfferingSpec{Name: "integration-custom", CPUs: 2, MemoryBytes: 2 << 30, RootDiskBytes: 10 << 30})
	if err != nil || offeringRecord.State != "enabled" {
		t.Fatalf("create VM offering: %#v, %v", offeringRecord, err)
	}
	offerings, err := catalogStore.ListVMOfferings(ctx)
	if err != nil || len(offerings) != 4 {
		t.Fatalf("list VM offerings: %#v, %v", offerings, err)
	}
	foundCustom := false
	for _, offering := range offerings {
		if offering.ID == offeringRecord.ID && offering.Name == "integration-custom" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("created VM offering missing from list: %#v", offerings)
	}
	accountID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	projectID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.accounts (id, name) VALUES ($1, 'job-test-account')", accountID); err != nil {
		t.Fatal("create job test account:", err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.projects (id, account_id, name) VALUES ($1, $2, 'job-test-project')", projectID, accountID); err != nil {
		t.Fatal("create job test project:", err)
	}
	otherAccountID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	otherProjectID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.accounts (id, name) VALUES ($1, 'other-test-account')", otherAccountID); err != nil {
		t.Fatal("create other account:", err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.projects (id, account_id, name) VALUES ($1, $2, 'other-project')", otherProjectID, otherAccountID); err != nil {
		t.Fatal("create other project:", err)
	}
	principalID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	issuer, subject := "https://identity.example.test", "user-123"
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.principals (id, issuer, subject, principal_type) VALUES ($1, $2, $3, 'user')", principalID, issuer, subject); err != nil {
		t.Fatal("create principal:", err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.project_role_bindings (project_id, principal_id, role) VALUES ($1, $2, 'project_operator')", projectID, principalID); err != nil {
		t.Fatal("grant project role:", err)
	}
	policy := authz.New(pool)
	for _, test := range []struct {
		label      string
		issuer     string
		subject    string
		projectID  string
		permission authz.Permission
		want       bool
	}{
		{"operator view", issuer, subject, projectID, authz.View, true},
		{"operator action", issuer, subject, projectID, authz.Operate, true},
		{"operator cannot administer", issuer, subject, projectID, authz.Admin, false},
		{"unknown identity", issuer, "unknown", projectID, authz.View, false},
	} {
		allowed, err := policy.ProjectAccess(ctx, test.issuer, test.subject, test.projectID, test.permission)
		if err != nil || allowed != test.want {
			t.Fatalf("%s: allowed=%t want=%t err=%v", test.label, allowed, test.want, err)
		}
	}
	visibleProjects, err := NewCatalog(pool).ListForPrincipal(ctx, issuer, subject)
	if err != nil || len(visibleProjects) != 1 || visibleProjects[0].ID != projectID {
		t.Fatalf("project-scoped listing leaked or lost projects: %#v err=%v", visibleProjects, err)
	}
	if unknown, err := NewCatalog(pool).ListForPrincipal(ctx, issuer, "unbound-subject"); err != nil || len(unknown) != 0 {
		t.Fatalf("unbound principal project listing = %#v err=%v", unknown, err)
	}
	accountPrincipalID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.principals (id, issuer, subject, principal_type) VALUES ($1, $2, 'account-admin', 'user')", accountPrincipalID, issuer); err != nil {
		t.Fatal("create account principal:", err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.account_role_bindings (account_id, principal_id, role) VALUES ($1, $2, 'account_admin')", accountID, accountPrincipalID); err != nil {
		t.Fatal("grant account role:", err)
	}
	adminIdentity := catalog.Principal{Issuer: issuer, Subject: "account-admin", Type: "user"}
	memberIdentity := catalog.Principal{Issuer: issuer, Subject: "managed-member", Type: "user"}
	member, err := catalogStore.SetMembership(ctx, "account", accountID, adminIdentity, memberIdentity, "account_reader")
	if err != nil || member.ID == "" || member.Role != "account_reader" {
		t.Fatalf("set account membership: %#v err=%v", member, err)
	}
	managedProjects, err := catalogStore.ListForPrincipal(ctx, issuer, "managed-member")
	if err != nil || len(managedProjects) != 1 || managedProjects[0].ID != projectID {
		t.Fatalf("managed account member project visibility: %#v err=%v", managedProjects, err)
	}
	conflictingIdentity := memberIdentity
	conflictingIdentity.Type = "service"
	if _, err := catalogStore.SetMembership(ctx, "account", accountID, adminIdentity, conflictingIdentity, "account_reader"); err == nil {
		t.Fatal("principal type change unexpectedly succeeded")
	}
	if err := catalogStore.RevokeMembership(ctx, "account", accountID, adminIdentity, member.ID); err != nil {
		t.Fatal("revoke account membership:", err)
	}
	if err := catalogStore.RevokeMembership(ctx, "account", accountID, adminIdentity, member.ID); err != nil {
		t.Fatal("idempotent account membership revoke:", err)
	}
	if remaining, err := catalogStore.ListForPrincipal(ctx, issuer, "managed-member"); err != nil || len(remaining) != 0 {
		t.Fatalf("revoked account membership remains visible: %#v err=%v", remaining, err)
	}
	disabledID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.principals (id, issuer, subject, principal_type, state) VALUES ($1, $2, 'disabled-member', 'user', 'disabled')", disabledID, issuer); err != nil {
		t.Fatal("create disabled principal:", err)
	}
	if _, err := catalogStore.SetMembership(ctx, "account", accountID, adminIdentity, catalog.Principal{Issuer: issuer, Subject: "disabled-member", Type: "user"}, "account_reader"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("disabled principal membership error = %v, want ErrConflict", err)
	}
	projectMember, err := catalogStore.SetMembership(ctx, "project", projectID, adminIdentity, memberIdentity, "project_operator")
	if err != nil || projectMember.Role != "project_operator" {
		t.Fatalf("set project membership: %#v err=%v", projectMember, err)
	}
	if allowed, err := policy.ProjectAccess(ctx, issuer, "managed-member", projectID, authz.Operate); err != nil || !allowed {
		t.Fatalf("project membership did not grant project operation: allowed=%t err=%v", allowed, err)
	}
	if err := catalogStore.RevokeMembership(ctx, "project", projectID, adminIdentity, projectMember.ID); err != nil {
		t.Fatal("revoke project membership:", err)
	}
	if allowed, err := policy.ProjectAccess(ctx, issuer, "managed-member", projectID, authz.View); err != nil || allowed {
		t.Fatalf("revoked project member retained access: allowed=%t err=%v", allowed, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.authorization_audit WHERE target_id=$1`, member.ID).Scan(&auditCount); err != nil || auditCount != 4 {
		t.Fatalf("membership audit events=%d, want four grant/revoke events; err=%v", auditCount, err)
	}
	if auditCount != 4 {
		t.Fatalf("membership audit events=%d, want 4", auditCount)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.authorization_audit SET role=role WHERE target_id=$1`, member.ID); err == nil {
		t.Fatal("authorization audit update unexpectedly succeeded")
	}
	if allowed, err := policy.ProjectAccess(ctx, issuer, "account-admin", projectID, authz.Admin); err != nil || !allowed {
		t.Fatalf("account admin project access: allowed=%t err=%v", allowed, err)
	}
	accountProjects, err := NewCatalog(pool).ListForPrincipal(ctx, issuer, "account-admin")
	if err != nil || len(accountProjects) != 1 || accountProjects[0].ID != projectID {
		t.Fatalf("account-scoped project listing: %#v err=%v", accountProjects, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE latticeve.principals SET state = 'disabled' WHERE id = $1", principalID); err != nil {
		t.Fatal("disable principal:", err)
	}
	if allowed, err := policy.ProjectAccess(ctx, issuer, subject, projectID, authz.View); err != nil || allowed {
		t.Fatalf("disabled principal retained access: allowed=%t err=%v", allowed, err)
	}
	systemReaderID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.principals (id, issuer, subject, principal_type) VALUES ($1, $2, 'system-reader', 'user')", systemReaderID, issuer); err != nil {
		t.Fatal("create system reader:", err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.system_role_bindings (principal_id, role) VALUES ($1, 'system_reader')", systemReaderID); err != nil {
		t.Fatal("grant system reader:", err)
	}
	if allowed, err := policy.SystemAccess(ctx, issuer, "system-reader", authz.View); err != nil || !allowed {
		t.Fatalf("system reader view: allowed=%t err=%v", allowed, err)
	}
	if allowed, err := policy.SystemAccess(ctx, issuer, "system-reader", authz.Admin); err != nil || allowed {
		t.Fatalf("system reader admin access: allowed=%t err=%v", allowed, err)
	}
	if allowed, err := policy.AccountAccess(ctx, issuer, "system-reader", accountID, authz.View); err != nil || !allowed {
		t.Fatalf("system reader account view: allowed=%t err=%v", allowed, err)
	}
	if allowed, err := policy.AccountAccess(ctx, issuer, "system-reader", accountID, authz.Operate); err != nil || allowed {
		t.Fatalf("system reader account operate: allowed=%t err=%v", allowed, err)
	}
	if allowed, err := policy.AccountAccess(ctx, issuer, "system-reader", accountID, authz.Admin); err != nil || allowed {
		t.Fatalf("system reader account admin: allowed=%t err=%v", allowed, err)
	}
	systemProjects, err := NewCatalog(pool).ListForPrincipal(ctx, issuer, "system-reader")
	if err != nil || len(systemProjects) != 3 {
		t.Fatalf("system-scoped project listing: %d projects, want 3 err=%v", len(systemProjects), err)
	}
	vmTemplateID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	vmOfferingID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.templates (id,name,image_ref,os_type,minimum_cpus,minimum_memory_bytes,state)
		VALUES ($1,'vm-test-template','test-image','linux',1,1073741824,'preparing')`, vmTemplateID); err != nil {
		t.Fatal("create VM template:", err)
	}
	rawDigest := sha256.Sum256([]byte("verified raw fixture"))
	const rawBytes = 8 << 20
	if err := catalogStore.RecordVerifiedRawTemplate(ctx, vmTemplateID, 513, rawDigest, "", ""); err != catalog.ErrInvalidSpecification {
		t.Fatalf("accepted a non-sector-aligned template: %v", err)
	}
	for range 2 {
		if err := catalogStore.RecordVerifiedRawTemplate(ctx, vmTemplateID, rawBytes, rawDigest, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := catalogStore.RecordVerifiedRawTemplate(ctx, vmTemplateID, rawBytes, sha256.Sum256([]byte("changed fixture")), "", ""); err != catalog.ErrInvalidState {
		t.Fatalf("replaced a verified template: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.vm_offerings (id,name,cpus,memory_bytes,root_disk_bytes,state)
		VALUES ($1,'vm-test-offering',2,2147483648,10737418240,'enabled')`, vmOfferingID); err != nil {
		t.Fatal("create VM offering:", err)
	}
	vmProjectID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.projects (id,account_id,name) VALUES ($1,$2,'vm-quota-test-project')`, vmProjectID, accountID); err != nil {
		t.Fatal("create VM quota test project:", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.project_quotas (project_id,resource,hard_limit) VALUES
		($1,'instances',1),($1,'vcpus',2),($1,'memory_bytes',4294967296),($1,'storage_bytes',21474836480)`, vmProjectID); err != nil {
		t.Fatal("set VM test quotas:", err)
	}
	vmCatalog := NewCatalog(pool)
	createSpecs := []catalog.VMCreateSpec{
		{Name: "concurrent-vm-a", TemplateID: vmTemplateID, OfferingID: vmOfferingID, IdempotencyKey: "vm-create-a"},
		{Name: "concurrent-vm-b", TemplateID: vmTemplateID, OfferingID: vmOfferingID, IdempotencyKey: "vm-create-b"},
	}
	type vmCreateResult struct {
		vm   catalog.VM
		job  string
		err  error
		spec catalog.VMCreateSpec
	}
	vmResults := make(chan vmCreateResult, len(createSpecs))
	for _, spec := range createSpecs {
		spec := spec
		go func() {
			vm, job, err := vmCatalog.CreateVM(ctx, adminIdentity, vmProjectID, spec)
			vmResults <- vmCreateResult{vm: vm, job: job, err: err, spec: spec}
		}()
	}
	var winner vmCreateResult
	var successes, quotaFailures int
	for range createSpecs {
		result := <-vmResults
		if result.err == nil {
			winner = result
			successes++
		} else if errors.Is(result.err, catalog.ErrQuotaExceeded) {
			quotaFailures++
		} else {
			t.Fatalf("concurrent VM create: %v", result.err)
		}
	}
	if successes != 1 || quotaFailures != 1 {
		t.Fatalf("quota race: successful=%d exceeded=%d", successes, quotaFailures)
	}
	retryVM, retryJob, err := vmCatalog.CreateVM(ctx, adminIdentity, vmProjectID, winner.spec)
	if err != nil || retryVM.ID != winner.vm.ID || retryJob != winner.job {
		t.Fatalf("idempotent VM retry returned %#v/%s, want %#v/%s err=%v", retryVM, retryJob, winner.vm, winner.job, err)
	}
	conflictingSpec := winner.spec
	conflictingSpec.Name = "different-name"
	if _, _, err := vmCatalog.CreateVM(ctx, adminIdentity, vmProjectID, conflictingSpec); !errors.Is(err, jobs.ErrIdempotencyConflict) {
		t.Fatalf("changed idempotent VM request error=%v, want conflict", err)
	}
	vmItems, err := vmCatalog.ListVMs(ctx, vmProjectID)
	if err != nil || len(vmItems) != 1 || vmItems[0].ID != winner.vm.ID {
		t.Fatalf("VM catalog after quota race: %#v err=%v", vmItems, err)
	}
	var createJobCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.jobs WHERE project_id=$1 AND action='create' AND resource_id=$2`, vmProjectID, winner.vm.ID).Scan(&createJobCount); err != nil || createJobCount != 1 {
		t.Fatalf("create jobs for reserved VM=%d err=%v", createJobCount, err)
	}
	jobStatus, err := vmCatalog.GetJob(ctx, vmProjectID, winner.job)
	if err != nil || jobStatus.Status != "queued" || jobStatus.ResourceID != winner.vm.ID ||
		jobStatus.RetryAt != nil || jobStatus.FailureCategory != "" || jobStatus.FailureReason != "" {
		t.Fatalf("read VM operation status: %#v err=%v", jobStatus, err)
	}
	if _, err := vmCatalog.GetJob(ctx, projectID, winner.job); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("cross-project job lookup error=%v, want not found", err)
	}
	otherJobs, err := vmCatalog.ListJobs(ctx, projectID)
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range otherJobs {
		if job.ID == winner.job {
			t.Fatalf("cross-project job listing returned job %s", winner.job)
		}
	}
	assertVMState := func(state string, generation int64) {
		t.Helper()
		vm, err := scanVMRow(pool.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines WHERE id=$1`, winner.vm.ID))
		if err != nil || vm.State != state || vm.ObservedGeneration != generation {
			t.Fatalf("VM state=%q observed generation=%d, want %q/%d: %v", vm.State, vm.ObservedGeneration, state, generation, err)
		}
	}
	vmFixtureJob, ok, err := jobs.NewStore(pool).Claim(ctx, "vm-fixture-worker", time.Minute)
	if err != nil || !ok || vmFixtureJob.ID != winner.job {
		t.Fatalf("claim VM fixture job: %#v ok=%t err=%v", vmFixtureJob, ok, err)
	}
	if _, err := vmCatalog.PrepareRootDisk(ctx, winner.job, "vm-fixture-worker", vmFixtureJob.FencingToken, host.ID, poolRecord.ID); err != catalog.ErrInvalidState {
		t.Fatalf("disk intent accepted unavailable placement: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET state='enabled' WHERE id=$1`, host.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.storage_pools SET state='enabled' WHERE id=$1`, poolRecord.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET root_disk_bytes=$2 WHERE id=$1`, winner.vm.ID, rawBytes-512); err != nil {
		t.Fatal(err)
	}
	if _, err := vmCatalog.PrepareRootDisk(ctx, winner.job, "vm-fixture-worker", vmFixtureJob.FencingToken, host.ID, poolRecord.ID); err != catalog.ErrOfferingUnavailable {
		t.Fatalf("accepted a template larger than the root disk: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET root_disk_bytes=$2 WHERE id=$1`, winner.vm.ID, winner.vm.RootDiskBytes); err != nil {
		t.Fatal(err)
	}
	intent, err := vmCatalog.PrepareRootDisk(ctx, winner.job, "vm-fixture-worker", vmFixtureJob.FencingToken, host.ID, poolRecord.ID)
	if err != nil || intent.ID == "" || intent.SizeBytes != winner.vm.RootDiskBytes || intent.VMID != winner.vm.ID ||
		intent.TemplateID != vmTemplateID || intent.RawSizeBytes != rawBytes || intent.RawSHA256 != rawDigest {
		t.Fatalf("prepare disk intent: %#v %v", intent, err)
	}
	store := jobs.NewStore(pool)
	if err := store.Fail(ctx, winner.job, "vm-fixture-worker", vmFixtureJob.FencingToken, errors.New("simulated interruption"), 0); err != nil {
		t.Fatal(err)
	}
	previousFence := vmFixtureJob.FencingToken
	vmFixtureJob, ok, err = store.Claim(ctx, "vm-fixture-worker", time.Minute)
	if err != nil || !ok || vmFixtureJob.ID != winner.job {
		t.Fatalf("reclaim VM create job: %#v %t %v", vmFixtureJob, ok, err)
	}
	restartedCatalog := NewCatalog(pool)
	if _, err := restartedCatalog.PrepareRootDisk(ctx, winner.job, "vm-fixture-worker", previousFence, host.ID, poolRecord.ID); err != jobs.ErrStaleLease {
		t.Fatalf("old lease could prepare a disk: %v", err)
	}
	recovered, err := restartedCatalog.PrepareRootDisk(ctx, winner.job, "vm-fixture-worker", vmFixtureJob.FencingToken, host.ID, poolRecord.ID)
	if err != nil || recovered != intent {
		t.Fatalf("retry changed disk intent: %#v %v", recovered, err)
	}
	if _, err := restartedCatalog.PrepareRootDisk(ctx, winner.job, "vm-fixture-worker", vmFixtureJob.FencingToken, host.ID, zone.ID); err != catalog.ErrConflict {
		t.Fatalf("retry could change the storage pool: %v", err)
	}
	if err := jobs.NewStore(pool).Complete(ctx, vmFixtureJob.ID, "vm-fixture-worker", vmFixtureJob.FencingToken); err != nil {
		t.Fatal("complete isolated VM fixture job:", err)
	}
	assertVMState("stopped", 1)
	startedVM, startJobID, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, winner.vm.ID, "start", "vm-start-1")
	if err != nil || startedVM.State != "provisioning" || startedVM.DesiredGeneration != 2 {
		t.Fatalf("queue start: %#v job=%s err=%v", startedVM, startJobID, err)
	}
	startRetry, retryStartJob, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, winner.vm.ID, "start", "vm-start-1")
	if err != nil || startRetry.DesiredGeneration != startedVM.DesiredGeneration || retryStartJob != startJobID {
		t.Fatalf("idempotent start retry: %#v %s err=%v", startRetry, retryStartJob, err)
	}
	if _, _, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, winner.vm.ID, "stop", "vm-stop-competing"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("competing VM action error=%v, want conflict", err)
	}
	startJob, ok, err := jobs.NewStore(pool).Claim(ctx, "vm-action-worker", time.Minute)
	if err != nil || !ok || startJob.ID != startJobID {
		t.Fatalf("claim start action: %#v ok=%t err=%v", startJob, ok, err)
	}
	if err := jobs.NewStore(pool).Complete(ctx, startJob.ID, "vm-action-worker", startJob.FencingToken+1); err != jobs.ErrStaleLease {
		t.Fatalf("complete start with stale token: %v", err)
	}
	assertVMState("provisioning", 1)
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET desired_generation=3 WHERE id=$1`, winner.vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := jobs.NewStore(pool).Complete(ctx, startJob.ID, "vm-action-worker", startJob.FencingToken); err != jobs.ErrStaleLease {
		t.Fatalf("complete start with wrong generation: %v", err)
	}
	jobStatus, err = vmCatalog.GetJob(ctx, vmProjectID, startJobID)
	if err != nil || jobStatus.Status != "running" {
		t.Fatalf("generation mismatch did not roll back job update: %#v err=%v", jobStatus, err)
	}
	assertVMState("provisioning", 1)
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET desired_generation=2 WHERE id=$1`, winner.vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := jobs.NewStore(pool).Complete(ctx, startJob.ID, "vm-action-worker", startJob.FencingToken); err != nil {
		t.Fatal("complete start action:", err)
	}
	assertVMState("running", 2)
	stoppingVM, stopJobID, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, winner.vm.ID, "stop", "vm-stop-1")
	if err != nil || stoppingVM.State != "provisioning" || stoppingVM.DesiredGeneration != 3 {
		t.Fatalf("queue stop: %#v job=%s err=%v", stoppingVM, stopJobID, err)
	}
	stopJob, ok, err := jobs.NewStore(pool).Claim(ctx, "vm-action-worker", time.Minute)
	if err != nil || !ok || stopJob.ID != stopJobID {
		t.Fatalf("claim stop action: %#v ok=%t err=%v", stopJob, ok, err)
	}
	if err := jobs.NewStore(pool).Complete(ctx, stopJob.ID, "vm-action-worker", stopJob.FencingToken); err != nil {
		t.Fatal("complete stop action:", err)
	}
	assertVMState("stopped", 3)
	deletedVM, deleteJobID, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, winner.vm.ID, "delete", "vm-delete-1")
	if err != nil || deletedVM.State != "deleting" || deletedVM.DesiredGeneration != 4 {
		t.Fatalf("queue delete: %#v job=%s err=%v", deletedVM, deleteJobID, err)
	}
	if _, _, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, winner.vm.ID, "start", "vm-start-during-delete"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("competing action during delete error=%v, want conflict", err)
	}
	deleteJob, ok, err := jobs.NewStore(pool).Claim(ctx, "vm-action-worker", time.Minute)
	if err != nil || !ok || deleteJob.ID != deleteJobID {
		t.Fatalf("claim delete action: %#v ok=%t err=%v", deleteJob, ok, err)
	}
	if err := jobs.NewStore(pool).Complete(ctx, deleteJob.ID, "vm-action-worker", deleteJob.FencingToken); err != nil {
		t.Fatal("complete delete action:", err)
	}
	assertVMState("deleted", 4)
	if _, _, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, winner.vm.ID, "start", "vm-start-after-delete"); !errors.Is(err, catalog.ErrInvalidState) {
		t.Fatalf("start deleting VM error=%v, want invalid state", err)
	}
	offeringID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.network_offerings
		(id, name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled)
		VALUES ($1, 'dual-stack-routed', 'routed', true, true, true, true, true)`, offeringID); err != nil {
		t.Fatal("create network offering:", err)
	}
	directOfferingID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.network_offerings
		(id, name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled)
		VALUES ($1, 'provider-l2', 'l2', true, true, true, true, true)`, directOfferingID); err != nil {
		t.Fatal("create provider-backed offering:", err)
	}
	providerID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.provider_networks
		(id, zone_id, name, physical_network, vlan_id, mtu, ipv4_cidr, ipv4_gateway,
		 ipv4_allocation_start, ipv4_allocation_end, ipv6_prefix, ipv6_gateway, state)
		VALUES ($1, $2, 'uplink-vlan-120', 'uplink0', 120, 1450, '198.51.100.0/24',
		 '198.51.100.1', '198.51.100.10', '198.51.100.200', '2001:db8:120::/64',
		 '2001:db8:120::1', 'enabled')`, providerID, zone.ID); err != nil {
		t.Fatal("create explicit provider network:", err)
	}
	networkID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	networkStore := networking.NewStore(pool)
	// Routed networks must belong to a VPC.
	if _, err := networkStore.CreateNetwork(ctx, networking.NetworkSpec{ID: networkID, ProjectID: projectID, ZoneID: zone.ID, OfferingID: offeringID,
		Name: "no-vpc-routed", IPv4CIDR: "10.20.0.0/16", IPv4Gateway: "10.20.0.1"}); !errors.Is(err, networking.ErrInvalidSpecification) {
		t.Fatalf("routed network without VPC error = %v, want ErrInvalidSpecification", err)
	}
	tenantVPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{ProjectID: projectID, ZoneID: zone.ID, Name: "tenant-vpc-main", CIDR: "10.20.0.0/16"})
	if err != nil {
		t.Fatal("create tenant VPC:", err)
	}
	apiVPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{ProjectID: projectID, ZoneID: zone.ID, Name: "tenant-vpc-api", CIDR: "10.30.0.0/16"})
	if err != nil {
		t.Fatal("create api VPC:", err)
	}
	networkSpec := networking.NetworkSpec{ID: networkID, ProjectID: projectID, ZoneID: zone.ID, OfferingID: offeringID, VPCID: tenantVPC.ID,
		Name: "tenant-dual-stack", IPv4CIDR: "10.20.0.0/16", IPv4Gateway: "10.20.0.1",
		IPv6Prefix: "fd12:3456:789a:1::/64", IPv6Gateway: "fd12:3456:789a:1::1"}
	createdNetwork, err := networkStore.CreateNetwork(ctx, networkSpec)
	if err != nil || createdNetwork.State != "pending" {
		t.Fatalf("create tenant network: %#v, %v", createdNetwork, err)
	}
	apiNetwork, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{ProjectID: projectID, ZoneID: zone.ID, OfferingID: offeringID, VPCID: apiVPC.ID,
		Name: "api-network", IPv4CIDR: "10.30.0.0/16", IPv4Gateway: "10.30.0.1"})
	if err != nil || apiNetwork.State != "pending" || apiNetwork.ProjectID != projectID {
		t.Fatalf("create network through catalog API: %#v, %v", apiNetwork, err)
	}
	apiNetworks, err := catalogStore.ListNetworks(ctx, projectID)
	if err != nil || len(apiNetworks) != 2 {
		t.Fatalf("list project networks: %#v, %v", apiNetworks, err)
	}
	if _, err := networkStore.CreateNetwork(ctx, networkSpec); err != nil {
		t.Fatal("idempotent network create:", err)
	}
	overlapID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	overlap := networkSpec
	overlap.ID, overlap.Name, overlap.IPv4CIDR, overlap.IPv4Gateway = overlapID, "overlapping-routed-network", "10.20.128.0/17", "10.20.128.1"
	if _, err := networkStore.CreateNetwork(ctx, overlap); err != networking.ErrCIDROverlap {
		t.Fatalf("overlapping routed network error = %v", err)
	}
	providerOverlapID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	providerOverlap := networkSpec
	providerOverlap.ID, providerOverlap.Name, providerOverlap.IPv4CIDR, providerOverlap.IPv4Gateway = providerOverlapID, "provider-overlap", "198.51.100.0/24", "198.51.100.1"
	providerOverlap.IPv6Prefix, providerOverlap.IPv6Gateway = "", ""
	if _, err := networkStore.CreateNetwork(ctx, providerOverlap); !errors.Is(err, networking.ErrInvalidSpecification) {
		t.Fatalf("out-of-VPC subnet error = %v, want ErrInvalidSpecification", err)
	}
	portStore := networking.NewStore(pool)
	createPortOwner := func(projectID, name string) string {
		t.Helper()
		id, err := newUUID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
			(id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, $2, $3, $4, $5, 1, 1073741824, 1073741824)`,
			id, projectID, name, templateRecord.ID, offeringRecord.ID); err != nil {
			t.Fatalf("create port owner VM %s: %v", name, err)
		}
		return id
	}
	directNetworkID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	directSpec := networking.NetworkSpec{ID: directNetworkID, ProjectID: projectID,
		ZoneID: zone.ID, OfferingID: directOfferingID, Name: "tenant-provider-network",
		IPv4CIDR: "198.51.100.0/24", IPv4Gateway: "198.51.100.1", ProviderNetworkID: providerID}
	directNetwork, err := networkStore.CreateNetwork(ctx, directSpec)
	if err != nil || directNetwork.ProviderNetworkID != providerID {
		t.Fatalf("create provider-backed network: %#v, %v", directNetwork, err)
	}
	if _, err := networkStore.CreateNetwork(ctx, directSpec); err != nil {
		t.Fatal("idempotent provider-backed network create:", err)
	}
	directPortID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	directVMID := createPortOwner(projectID, "port-owner-direct")
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{ID: directPortID, ProjectID: projectID, NetworkID: directNetworkID, OwnerType: "vm", OwnerID: directVMID, MAC: "02:00:00:00:30:01"}); err != nil {
		t.Fatal("create provider-backed port:", err)
	}
	foreignOwnerID := createPortOwner(otherProjectID, "port-owner-foreign")
	foreignPortID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{ID: foreignPortID, ProjectID: projectID, NetworkID: directNetworkID, OwnerType: "vm", OwnerID: foreignOwnerID, MAC: "02:00:00:00:30:02"}); err != networking.ErrNotFound {
		t.Fatalf("cross-project port owner error = %v, want ErrNotFound", err)
	}
	if _, err := portStore.AllocateAddress(ctx, directPortID, "198.51.100.20", "private"); err != networking.ErrProviderAllocationUnsupported {
		t.Fatalf("unimplemented provider IP allocation error = %v", err)
	}
	// Public IP allocation within provider range & public_ipv4 quota enforcement.
	if _, err := portStore.AllocateAddress(ctx, directPortID, "198.51.100.5", "public"); err != networking.ErrAddressOutsideAllocationRange {
		t.Fatalf("out-of-range public IP error = %v, want ErrAddressOutsideAllocationRange", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.project_quotas (project_id, resource, hard_limit) VALUES ($1, 'public_ipv4', 1) ON CONFLICT (project_id, resource) DO UPDATE SET hard_limit=1`, projectID); err != nil {
		t.Fatal(err)
	}
	pubAlloc, err := portStore.AllocateNextPublicIPv4(ctx, directPortID)
	if err != nil || pubAlloc.Address != "198.51.100.10" || pubAlloc.Type != "public" {
		t.Fatalf("AllocateNextPublicIPv4 = %#v err=%v", pubAlloc, err)
	}
	if _, err := portStore.AllocateAddress(ctx, directPortID, "198.51.100.11", "public"); err != networking.ErrQuotaExceeded {
		t.Fatalf("public_ipv4 quota error = %v, want ErrQuotaExceeded", err)
	}
	if _, err := catalogStore.SetProviderNetworkState(ctx, zone.ID, providerID, "disabled"); err != nil {
		t.Fatal("disable provider network:", err)
	}
	if _, err := catalogStore.SetProviderNetworkState(ctx, zone.ID, providerID, "enabled"); err != nil {
		t.Fatal("re-enable provider network:", err)
	}
	vmID := createPortOwner(projectID, "port-owner-main")
	portID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	portSpec := networking.PortSpec{ID: portID, ProjectID: projectID, NetworkID: networkID, OwnerType: "vm", OwnerID: vmID, MAC: "02:00:00:00:10:01"}
	port, err := portStore.CreatePort(ctx, portSpec)
	if err != nil || port.State != "pending" || port.ID != portID {
		t.Fatalf("create managed port: %#v, %v", port, err)
	}
	securityGroupID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	var defaultSGAttached bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.port_security_groups psg
		JOIN latticeve.security_groups sg ON sg.id = psg.security_group_id
		WHERE psg.port_id = $1 AND sg.project_id = $2 AND sg.name = 'default'
	)`, portID, projectID).Scan(&defaultSGAttached); err != nil || !defaultSGAttached {
		t.Fatalf("expected CreatePort to auto-attach project default security group, attached=%t err=%v", defaultSGAttached, err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO latticeve.security_groups (id, project_id, name) VALUES ($1, $2, 'custom-ssh')", securityGroupID, projectID); err != nil {
		t.Fatal("create security group:", err)
	}
	ruleID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.security_group_rules
		(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr, port_start, port_end)
		VALUES ($1, $2, $3, 'ingress', 100, 'allow', 'tcp', '192.0.2.0/24', 22, 22)`, ruleID, projectID, securityGroupID); err != nil {
		t.Fatal("create security group rule:", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.port_security_groups (port_id, security_group_id, project_id)
		VALUES ($1, $2, $3)`, portID, securityGroupID, projectID); err != nil {
		t.Fatal("attach security group:", err)
	}
	portRetry, err := portStore.CreatePort(ctx, portSpec)
	if err != nil || portRetry.ID != port.ID {
		t.Fatalf("idempotent port creation: %#v, %v", portRetry, err)
	}
	addresses := []struct{ ip, kind string }{
		{"10.20.1.10", "private"}, {"fd12:3456:789a:1::10", "private"},
	}
	for _, item := range addresses {
		if _, err := portStore.AllocateAddress(ctx, portID, item.ip, item.kind); err != nil {
			t.Fatalf("allocate %s: %v", item.ip, err)
		}
		if _, err := portStore.AllocateAddress(ctx, portID, item.ip, item.kind); err != nil {
			t.Fatalf("idempotently allocate %s: %v", item.ip, err)
		}
	}
	otherPortID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	otherVMID := createPortOwner(projectID, "port-owner-other")
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{ID: otherPortID, ProjectID: projectID, NetworkID: networkID, OwnerType: "vm", OwnerID: otherVMID, MAC: "02:00:00:00:10:02"}); err != nil {
		t.Fatal("create second port:", err)
	}
	if _, err := portStore.AllocateAddress(ctx, otherPortID, "10.20.1.10", "private"); err != networking.ErrAddressInUse {
		t.Fatalf("duplicate allocation error = %v, want address conflict", err)
	}
	if _, err := portStore.AllocateAddress(ctx, portID, "10.21.1.10", "private"); err != networking.ErrAddressOutsideNetwork {
		t.Fatalf("out-of-network allocation error = %v", err)
	}
	for _, reserved := range []string{"10.20.0.0", "10.20.0.1", "10.20.255.255", "fd12:3456:789a:1::", "fd12:3456:789a:1::1"} {
		if _, err := portStore.AllocateAddress(ctx, portID, reserved, "private"); err != networking.ErrAddressReserved {
			t.Fatalf("reserved address %s allocation error = %v, want ErrAddressReserved", reserved, err)
		}
	}
	if _, err := portStore.AllocateAddress(ctx, portID, "10.20.1.11", "public_ipv6"); err == nil {
		t.Fatal("IPv4 address was accepted as public IPv6")
	}
	if err := portStore.ReleaseAddress(ctx, portID, "10.20.1.10"); err != nil {
		t.Fatal("release owned address:", err)
	}
	if _, err := portStore.AllocateAddress(ctx, otherPortID, "10.20.1.10", "private"); err != nil {
		t.Fatal("allocate released address to second port:", err)
	}
	if err := portStore.MarkPortDeleting(ctx, portID, "vm", vmID); err != nil {
		t.Fatal("mark port deleting:", err)
	}
	if _, err := portStore.AllocateAddress(ctx, portID, "10.20.1.11", "private"); err != networking.ErrPortDeleting {
		t.Fatalf("deleting port allocation error = %v", err)
	}
	if err := portStore.FinalizePortDeletion(ctx, portID, "vm", otherVMID); err != networking.ErrNotFound {
		t.Fatalf("wrong owner finalized port: %v", err)
	}
	if err := portStore.FinalizePortDeletion(ctx, portID, "vm", vmID); err != nil {
		t.Fatal("finalize port deletion:", err)
	}
	var remainingAllocations int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM latticeve.ip_allocations WHERE port_id = $1", portID).Scan(&remainingAllocations); err != nil || remainingAllocations != 0 {
		t.Fatalf("allocations after finalized port deletion = %d: %v", remainingAllocations, err)
	}
	concurrentPorts := make([]networking.PortSpec, 2)
	for i := range concurrentPorts {
		id, err := newUUID()
		if err != nil {
			t.Fatal(err)
		}
		owner := createPortOwner(projectID, fmt.Sprintf("port-owner-concurrent-%d", i))
		concurrentPorts[i] = networking.PortSpec{ID: id, ProjectID: projectID, NetworkID: networkID, OwnerType: "vm", OwnerID: owner, MAC: fmt.Sprintf("02:00:00:00:20:%02x", i+1)}
		if _, err := portStore.CreatePort(ctx, concurrentPorts[i]); err != nil {
			t.Fatal("create allocation race port:", err)
		}
	}
	startAllocations := make(chan struct{})
	allocationResults := make(chan error, len(concurrentPorts))
	for _, spec := range concurrentPorts {
		go func(portID string) {
			<-startAllocations
			_, err := portStore.AllocateAddress(ctx, portID, "10.20.1.12", "private")
			allocationResults <- err
		}(spec.ID)
	}
	close(startAllocations)
	allocationSuccesses := 0
	for range concurrentPorts {
		err := <-allocationResults
		if err == nil {
			allocationSuccesses++
		} else if err != networking.ErrAddressInUse {
			t.Fatalf("concurrent address reservation error: %v", err)
		}
	}
	if allocationSuccesses != 1 {
		t.Fatalf("concurrent address reservations succeeded %d times, want exactly once", allocationSuccesses)
	}
	var addressOwner string
	if err := pool.QueryRow(ctx, "SELECT port_id::text FROM latticeve.ip_allocations WHERE network_id = $1 AND address = '10.20.1.12'", networkID).Scan(&addressOwner); err != nil {
		t.Fatal("find address owner:", err)
	}
	nonOwner := concurrentPorts[0].ID
	if addressOwner == nonOwner {
		nonOwner = concurrentPorts[1].ID
	}
	if err := portStore.ReleaseAddress(ctx, nonOwner, "10.20.1.12"); err != nil {
		t.Fatal("release from non-owner port:", err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM latticeve.ip_allocations WHERE network_id = $1 AND address = '10.20.1.12'", networkID).Scan(&remainingAllocations); err != nil || remainingAllocations != 1 {
		t.Fatalf("non-owner release changed allocation: count=%d err=%v", remainingAllocations, err)
	}
	jobStore := jobs.NewStore(pool)
	resourceID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	op := jobs.Operation{ProjectID: projectID, ResourceID: resourceID, Action: "create", IdempotencyKey: "create-vm-1", Request: json.RawMessage(`{"template_id":"template-ref"}`)}
	job, err := jobStore.Submit(ctx, op)
	if err != nil || job.Status != "queued" || job.FencingToken != 0 {
		t.Fatalf("submit job: %#v, %v", job, err)
	}
	retried, err := jobStore.Submit(ctx, op)
	if err != nil || retried.ID != job.ID {
		t.Fatalf("idempotent submit: %#v, %v", retried, err)
	}
	changed := op
	changed.Action = "start"
	if _, err := jobStore.Submit(ctx, changed); err != jobs.ErrIdempotencyConflict {
		t.Fatalf("changed idempotency request error = %v, want conflict", err)
	}
	first, ok, err := jobStore.Claim(ctx, "worker-a", time.Second)
	if err != nil || !ok || first.Attempts != 1 || first.FencingToken != 1 {
		t.Fatalf("first claim: %#v, %t, %v", first, ok, err)
	}
	if err := jobStore.Renew(ctx, first.ID, "worker-a", first.FencingToken, time.Second); err != nil {
		t.Fatal("renew lease:", err)
	}
	if err := jobStore.Fail(ctx, first.ID, "worker-a", first.FencingToken, errors.New("temporary failure"), 0); err != nil {
		t.Fatal("requeue job:", err)
	}
	second, ok, err := jobStore.Claim(ctx, "worker-b", 2*time.Millisecond)
	if err != nil || !ok || second.FencingToken != 2 || second.Attempts != 2 {
		t.Fatalf("second claim: %#v, %t, %v", second, ok, err)
	}
	time.Sleep(10 * time.Millisecond)
	third, ok, err := jobStore.Claim(ctx, "worker-c", time.Second)
	if err != nil || !ok || third.FencingToken != 3 || third.Attempts != 3 {
		t.Fatalf("expired lease takeover: %#v, %t, %v", third, ok, err)
	}
	if err := jobStore.Complete(ctx, second.ID, "worker-b", second.FencingToken); err != jobs.ErrStaleLease {
		t.Fatalf("stale worker completion error = %v, want stale lease", err)
	}
	if err := jobStore.Complete(ctx, third.ID, "worker-c", third.FencingToken); err != nil {
		t.Fatal("complete fenced job:", err)
	}
	if _, ok, err := jobStore.Claim(ctx, "worker-d", time.Second); err != nil || ok {
		t.Fatalf("completed job was claimable: ok=%t err=%v", ok, err)
	}
	const concurrentJobs = 8
	for i := 0; i < concurrentJobs; i++ {
		resourceID, err := newUUID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jobStore.Submit(ctx, jobs.Operation{ProjectID: projectID, ResourceID: resourceID, Action: "start", IdempotencyKey: fmt.Sprintf("concurrent-%d", i)}); err != nil {
			t.Fatal("submit concurrent job:", err)
		}
	}
	type claimResult struct {
		job jobs.Job
		ok  bool
		err error
	}
	results := make(chan claimResult, concurrentJobs)
	var wg sync.WaitGroup
	for i := 0; i < concurrentJobs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			job, ok, err := jobStore.Claim(ctx, fmt.Sprintf("parallel-%d", i), time.Minute)
			results <- claimResult{job: job, ok: ok, err: err}
		}(i)
	}
	wg.Wait()
	close(results)
	claimed := make(map[string]jobs.Job, concurrentJobs)
	for result := range results {
		if result.err != nil || !result.ok {
			t.Fatalf("concurrent claim: ok=%t err=%v", result.ok, result.err)
		}
		if _, exists := claimed[result.job.ID]; exists {
			t.Fatalf("job claimed more than once: %s", result.job.ID)
		}
		claimed[result.job.ID] = result.job
	}
	if len(claimed) != concurrentJobs {
		t.Fatalf("claimed %d unique jobs, want %d", len(claimed), concurrentJobs)
	}
	for _, job := range claimed {
		if err := jobStore.Complete(ctx, job.ID, *job.LeaseOwner, job.FencingToken); err != nil {
			t.Fatal("complete concurrently claimed job:", err)
		}
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.project_quotas WHERE project_id=$1`, vmProjectID); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"reported", "expired"} {
		vm, jobID, err := vmCatalog.CreateVM(ctx, adminIdentity, vmProjectID, catalog.VMCreateSpec{
			Name: "failure-" + mode, TemplateID: vmTemplateID, OfferingID: vmOfferingID, IdempotencyKey: "failure-" + mode,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET max_attempts=2 WHERE id=$1`, jobID); err != nil {
			t.Fatal(err)
		}
		job, ok, err := jobStore.Claim(ctx, "failure-worker", time.Minute)
		if err != nil || !ok || job.ID != jobID {
			t.Fatalf("claim failure fixture: %#v %t %v", job, ok, err)
		}
		const privateError = "lease expired after maximum attempts: virsh output private-fixture-secret"
		message, wantCategory := "invalid template SHA-256 digest", "template"
		if mode == "expired" {
			message, wantCategory = privateError, "execution"
		}
		if err := jobStore.Fail(ctx, jobID, "failure-worker", job.FencingToken, errors.New(message), 17*time.Minute); err != nil {
			t.Fatal(err)
		}
		var availableAt time.Time
		if err := pool.QueryRow(ctx, `SELECT available_at FROM latticeve.jobs WHERE id=$1`, jobID).Scan(&availableAt); err != nil {
			t.Fatal(err)
		}
		retryJob, err := vmCatalog.GetJob(ctx, vmProjectID, jobID)
		if err != nil || retryJob.Status != "queued" || retryJob.Attempts != 1 ||
			retryJob.RetryAt == nil || !retryJob.RetryAt.Equal(availableAt) ||
			retryJob.FailureCategory != wantCategory || retryJob.FailureReason == "" || retryJob.FailureReason == message {
			t.Fatalf("public retry status: %#v %v", retryJob, err)
		}
		listed, err := vmCatalog.ListJobs(ctx, vmProjectID)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(retryJob)
		if err != nil {
			t.Fatal(err)
		}
		var listBody []byte
		for _, item := range listed {
			if item.ID == jobID {
				listBody, err = json.Marshal(item)
				if err != nil {
					t.Fatal(err)
				}
				break
			}
		}
		if string(listBody) != string(body) {
			t.Fatalf("job list/detail differ: list=%s detail=%s", listBody, body)
		}
		for _, private := range []string{"private-fixture-secret", "virsh", "last_error", "available_at", "request", "idempotency_key", "fencing_token", "lease_owner", "lease_until"} {
			if strings.Contains(string(body), private) {
				t.Fatalf("public job contains %q: %s", private, body)
			}
		}
		pending, err := scanVMRow(pool.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines WHERE id=$1`, vm.ID))
		if err != nil || pending.State != "queued" {
			t.Fatalf("retry changed VM state: %#v %v", pending, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET available_at=clock_timestamp() WHERE id=$1`, jobID); err != nil {
			t.Fatal(err)
		}
		job, ok, err = jobStore.Claim(ctx, "failure-worker", time.Minute)
		if err != nil || !ok || job.ID != jobID || job.Attempts != 2 {
			t.Fatalf("claim final attempt: %#v %t %v", job, ok, err)
		}
		running, err := vmCatalog.GetJob(ctx, vmProjectID, jobID)
		if err != nil || running.Status != "running" || running.RetryAt != nil || running.FailureCategory != "" || running.FailureReason != "" {
			t.Fatalf("running attempt must not expose stale retry details: %#v %v", running, err)
		}
		wantCategory = "execution"
		if mode == "reported" {
			if err := jobStore.Fail(ctx, jobID, "failure-worker", job.FencingToken-1, errors.New("stale"), 0); err != jobs.ErrStaleLease {
				t.Fatalf("stale failure: %v", err)
			}
			if err := jobStore.Fail(ctx, jobID, "failure-worker", job.FencingToken, errors.New("runtime unknown"), 0); err != nil {
				t.Fatal(err)
			}
		} else {
			wantCategory = "lease_expired"
			if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET lease_until=clock_timestamp() WHERE id=$1`, jobID); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := jobStore.Claim(ctx, "failure-reaper", time.Minute); err != nil || ok {
				t.Fatalf("expired final attempt was reclaimed: %t %v", ok, err)
			}
		}
		failed, err := scanVMRow(pool.QueryRow(ctx, `SELECT `+vmColumns+` FROM latticeve.virtual_machines WHERE id=$1`, vm.ID))
		if err != nil || failed.State != "error" || failed.DesiredGeneration != 1 || failed.ObservedGeneration != 0 {
			t.Fatalf("terminal %s VM failure: %#v %v", mode, failed, err)
		}
		failedJob, err := vmCatalog.GetJob(ctx, vmProjectID, jobID)
		if err != nil || failedJob.Status != "failed" || failedJob.RetryAt != nil ||
			failedJob.FailureCategory != wantCategory || failedJob.FailureReason == "" || strings.Contains(failedJob.FailureReason, "runtime unknown") {
			t.Fatalf("terminal %s job failure: %#v %v", mode, failedJob, err)
		}
		deleted, deleteJob, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, vm.ID, "delete", "delete-uncertain-"+mode)
		if err != nil || deleted.State != "deleted" {
			t.Fatalf("delete unobserved failed VM: %#v err=%v", deleted, err)
		}
		if deleteJobInfo, err := vmCatalog.GetJob(ctx, vmProjectID, deleteJob); err != nil || deleteJobInfo.Status != "succeeded" {
			t.Fatalf("delete job for failed VM: %#v err=%v", deleteJobInfo, err)
		}
	}
	if _, err := pool.Exec(ctx, "UPDATE latticeve.schema_version SET version = 99"); err != nil {
		t.Fatal(err)
	}
	if Ready(ctx, pool) == nil || Migrate(ctx, pool) == nil {
		t.Fatal("unknown schema version accepted")
	}
	joinedHost, joinedClusterID, joinToken, err := catalogStore.CreateHostAndEnrollment(ctx, catalog.HostSpec{ZoneID: zone.ID, Name: "joined-node", ManagementAddress: "192.0.2.20"})
	if err != nil || joinedHost.State != "discovered" || joinedHost.CPUs != 0 || joinedHost.MemoryBytes != 0 || joinToken == "" {
		t.Fatalf("atomic host registration: host=%#v token=%t err=%v", joinedHost, joinToken != "", err)
	}
	if joinedClusterID != clusterID {
		t.Fatalf("joined host cluster id=%q want %q", joinedClusterID, clusterID)
	}
	registeredID, err := catalogStore.EnrollmentHost(ctx, joinToken)
	if err != nil || registeredID != joinedHost.ID {
		t.Fatalf("resolve join token: host=%q err=%v", registeredID, err)
	}
	if _, _, _, err := catalogStore.CreateHostAndEnrollment(ctx, catalog.HostSpec{ZoneID: zone.ID, Name: "conflicting-node", ManagementAddress: "192.0.2.20"}); err != catalog.ErrConflict {
		t.Fatalf("duplicate join error=%v, want conflict", err)
	}
	if _, err := catalogStore.EnrollmentHost(ctx, joinToken); err != nil {
		t.Fatalf("failed join transaction invalidated issued token: %v", err)
	}

	// Verify heartbeat storage pool capacity reporting, host VM task claim,
	// storage reservation, and capacity release on delete.
	execPool, err := catalogStore.CreateStoragePool(ctx, catalog.StoragePoolSpec{
		ZoneID: zone.ID, Name: "exec-pool", Backend: "directory", CapacityBytes: 32 << 30,
	})
	if err != nil {
		t.Fatal("create exec storage pool:", err)
	}
	execHeartbeat := validHeartbeat
	execHeartbeat.StoragePools = []catalog.HostStoragePoolReport{{
		PoolID: execPool.ID, LocalPath: "/var/lib/latticeve/pools/exec",
		CapacityBytes: 32 << 30, AvailableBytes: 24 << 30, Reachable: true,
	}}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, host.ID, renewedFingerprint[:], execHeartbeat); err != nil {
		t.Fatal("record heartbeat with storage pool:", err)
	}
	poolsAfterHB, err := catalogStore.ListStoragePools(ctx, zone.ID)
	if err != nil {
		t.Fatal(err)
	}
	var foundExecPool catalog.StoragePool
	for _, p := range poolsAfterHB {
		if p.ID == execPool.ID {
			foundExecPool = p
		}
	}
	if foundExecPool.State != "enabled" || foundExecPool.AvailableBytes != 24<<30 || foundExecPool.LastReportedAt == nil {
		t.Fatalf("reported storage pool = %#v, want enabled with 24GiB available", foundExecPool)
	}

	execVM, execCreateJobID, err := vmCatalog.CreateVM(ctx, adminIdentity, vmProjectID, catalog.VMCreateSpec{
		Name: "exec-vm", TemplateID: vmTemplateID, OfferingID: vmOfferingID, IdempotencyKey: "exec-vm-create",
	})
	if err != nil {
		t.Fatal("create exec VM:", err)
	}
	task, ok, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !ok || task.JobID != execCreateJobID || task.Action != "create" || task.StoragePoolID != execPool.ID || task.PoolPath != "/var/lib/latticeve/pools/exec" || task.TemplateID != vmTemplateID || task.RawSizeBytes != rawBytes {
		t.Fatalf("ClaimHostVMTask create = %#v, ok=%t, err=%v", task, ok, err)
	}
	if err := catalogStore.HostCanDownloadTemplate(ctx, host.ID, renewedFingerprint[:], vmTemplateID); err != nil {
		t.Fatalf("HostCanDownloadTemplate assigned = %v, want nil", err)
	}
	if err := catalogStore.HostCanDownloadTemplate(ctx, host.ID, renewedFingerprint[:], "00000000-0000-4000-8000-000000009999"); !errors.Is(err, catalog.ErrForbidden) {
		t.Fatalf("HostCanDownloadTemplate unassigned = %v, want ErrForbidden", err)
	}
	if err := catalogStore.RenewHostVMTask(ctx, host.ID, renewedFingerprint[:], task.JobID, task.FencingToken, time.Minute); err != nil {
		t.Fatal("RenewHostVMTask:", err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, host.ID, renewedFingerprint[:], task.JobID, task.FencingToken); err != nil {
		t.Fatal("CompleteHostVMTask create:", err)
	}
	var reservedAfterCreate int64
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, execPool.ID).Scan(&reservedAfterCreate); err != nil || reservedAfterCreate != execVM.RootDiskBytes {
		t.Fatalf("reserved_bytes after create = %d, want %d (err=%v)", reservedAfterCreate, execVM.RootDiskBytes, err)
	}
	// Existing VMs remain startable while a template is transitioning during an update.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.templates SET state = 'preparing' WHERE id = $1`, vmTemplateID); err != nil {
		t.Fatal("mark template preparing:", err)
	}
	for _, action := range []string{"start", "stop", "delete"} {
		if _, _, err := vmCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, execVM.ID, action, "exec-vm-"+action); err != nil {
			t.Fatalf("queue %s: %v", action, err)
		}
		actionTask, ok, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
		if err != nil || !ok || actionTask.Action != action || actionTask.DiskID != task.DiskID || actionTask.StoragePoolID != execPool.ID {
			t.Fatalf("ClaimHostVMTask %s = %#v, ok=%t, err=%v", action, actionTask, ok, err)
		}
		if err := catalogStore.CompleteHostVMTask(ctx, host.ID, renewedFingerprint[:], actionTask.JobID, actionTask.FencingToken); err != nil {
			t.Fatalf("CompleteHostVMTask %s: %v", action, err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.templates SET state = 'ready' WHERE id = $1`, vmTemplateID); err != nil {
		t.Fatal("restore template ready:", err)
	}
	var reservedAfterDelete int64
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, execPool.ID).Scan(&reservedAfterDelete); err != nil || reservedAfterDelete != 0 {
		t.Fatalf("reserved_bytes after delete = %d, want 0 (err=%v)", reservedAfterDelete, err)
	}

	// Storage jobs: online volume operations, snapshots, clone, and failure recovery.
	storageCatalog := NewCatalog(pool)
	claimStorageTask := func(wantAction string) catalog.HostVMTask {
		t.Helper()
		storageTask, ok, err := storageCatalog.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
		if err != nil || !ok || storageTask.Storage == nil || storageTask.Action != wantAction {
			t.Fatalf("claim storage task %s = %#v ok=%t err=%v", wantAction, storageTask, ok, err)
		}
		return storageTask
	}
	completeStorageTask := func(wantAction string) {
		t.Helper()
		storageTask := claimStorageTask(wantAction)
		if err := storageCatalog.CompleteHostVMTask(ctx, host.ID, renewedFingerprint[:], storageTask.JobID, storageTask.FencingToken); err != nil {
			t.Fatalf("complete storage task %s: %v", wantAction, err)
		}
	}
	vol1, err := storageCatalog.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: vmProjectID, ZoneID: zone.ID, StoragePoolID: execPool.ID,
		Name: "storage-it-source", SizeBytes: 1 << 30, Format: "raw",
	})
	if err != nil || vol1.State != "available" {
		t.Fatalf("create source volume: %#v err=%v", vol1, err)
	}
	volSnap, err := storageCatalog.CreateVolumeSnapshot(ctx, catalog.VolumeSnapshotSpec{ProjectID: vmProjectID, VolumeID: vol1.ID, Name: "storage-it-snap", Description: "integration"})
	if err != nil || volSnap.State != "creating" || volSnap.HostID != host.ID || volSnap.StoragePoolID != execPool.ID {
		t.Fatalf("create volume snapshot: %#v err=%v", volSnap, err)
	}
	completeStorageTask("volume_snapshot_create")
	volumeSnapshots, err := storageCatalog.ListVolumeSnapshots(ctx, vmProjectID)
	if err != nil || len(volumeSnapshots) != 1 || volumeSnapshots[0].ID != volSnap.ID || volumeSnapshots[0].State != "ready" || volumeSnapshots[0].Format != "raw" {
		t.Fatalf("list volume snapshots after create: %#v err=%v", volumeSnapshots, err)
	}
	vol2, err := storageCatalog.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: vmProjectID, Name: "storage-it-clone", SourceSnapshotID: volSnap.ID,
		SizeBytes: 2 << 30, Format: "raw",
	})
	if err != nil || vol2.State != "creating" || vol2.ZoneID != zone.ID || vol2.StoragePoolID != execPool.ID || vol2.SizeBytes != 2<<30 {
		t.Fatalf("create volume clone: %#v err=%v", vol2, err)
	}
	completeStorageTask("volume_clone")
	volumeList, err := storageCatalog.ListVolumes(ctx, vmProjectID)
	if err != nil {
		t.Fatal(err)
	}
	var cloneFound catalog.Volume
	for _, item := range volumeList {
		if item.ID == vol2.ID {
			cloneFound = item
		}
	}
	if cloneFound.State != "available" || cloneFound.SizeBytes != 2<<30 {
		t.Fatalf("clone after job = %#v", cloneFound)
	}
	attachVMID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	rootDiskID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, root_disk_id, host_id, storage_pool_id, runtime, state)
		VALUES ($1, $2, 'storage-it-vm', $3, $4, 1, 536870912, 1073741824, $5, $6, $7, 'libvirt', 'running')`,
		attachVMID, vmProjectID, vmTemplateID, vmOfferingID, rootDiskID, host.ID, execPool.ID); err != nil {
		t.Fatal("create running VM fixture for storage jobs:", err)
	}
	attachedVol, err := storageCatalog.AttachVolume(ctx, vmProjectID, vol2.ID, attachVMID, "vdb")
	if err != nil || attachedVol.State != "attaching" || attachedVol.AttachedVMID != attachVMID {
		t.Fatalf("attach running volume: %#v err=%v", attachedVol, err)
	}
	completeStorageTask("volume_attach")
	attachedVol, err = storageCatalog.ResizeVolume(ctx, vmProjectID, vol2.ID, 3<<30)
	if err != nil || attachedVol.State != "resizing" {
		t.Fatalf("resize running volume: %#v err=%v", attachedVol, err)
	}
	completeStorageTask("volume_resize")
	vmSnap, err := storageCatalog.CreateVMSnapshot(ctx, catalog.VMSnapshotSpec{ProjectID: vmProjectID, VMID: attachVMID, Name: "storage-it-vm-snap", Quiesce: true})
	if err != nil || vmSnap.State != "creating" || len(vmSnap.Disks) != 2 || vmSnap.Disks[0].Kind != "root" || vmSnap.Disks[1].VolumeID != vol2.ID {
		t.Fatalf("create VM snapshot: %#v err=%v", vmSnap, err)
	}
	if _, err := storageCatalog.CreateVMSnapshot(ctx, catalog.VMSnapshotSpec{ProjectID: vmProjectID, VMID: attachVMID, Name: "memory-unsupported", IncludeMemory: true}); !errors.Is(err, catalog.ErrUnsupportedFeature) {
		t.Fatalf("include_memory error=%v, want ErrUnsupportedFeature", err)
	}
	completeStorageTask("vm_snapshot_create")
	vmSnapshots, err := storageCatalog.ListVMSnapshots(ctx, vmProjectID)
	if err != nil || len(vmSnapshots) != 1 || vmSnapshots[0].ID != vmSnap.ID || vmSnapshots[0].State != "ready" {
		t.Fatalf("list VM snapshots after create: %#v err=%v", vmSnapshots, err)
	}
	// Grow the attached volume past the snapshot size so the revert must shrink it.
	resizedAfterSnap, err := storageCatalog.ResizeVolume(ctx, vmProjectID, vol2.ID, 4<<30)
	if err != nil || resizedAfterSnap.State != "resizing" {
		t.Fatalf("resize after snapshot: %#v err=%v", resizedAfterSnap, err)
	}
	completeStorageTask("volume_resize")
	// A failed revert must leave disk sizes untouched.
	if _, err := storageCatalog.RevertVMSnapshot(ctx, vmProjectID, vmSnap.ID); err != nil {
		t.Fatalf("schedule failing revert VM snapshot: %v", err)
	}
	var pendingRevertSize int64
	if err := pool.QueryRow(ctx, `SELECT size_bytes FROM latticeve.volumes WHERE id=$1`, vol2.ID).Scan(&pendingRevertSize); err != nil || pendingRevertSize != 4<<30 {
		t.Fatalf("volume size while revert pending = %d err=%v, want %d", pendingRevertSize, err, int64(4<<30))
	}
	for attempt := 0; attempt < 5; attempt++ {
		revertTask := claimStorageTask("vm_snapshot_revert")
		if err := storageCatalog.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], revertTask.JobID, revertTask.FencingToken, errors.New("simulated revert failure"), 0); err != nil {
			t.Fatalf("fail revert attempt %d: %v", attempt, err)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT size_bytes FROM latticeve.volumes WHERE id=$1`, vol2.ID).Scan(&pendingRevertSize); err != nil || pendingRevertSize != 4<<30 {
		t.Fatalf("volume size after failed revert = %d err=%v, want %d", pendingRevertSize, err, int64(4<<30))
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.vm_snapshots SET state='ready', error='' WHERE id=$1`, vmSnap.ID); err != nil {
		t.Fatal("reset failed revert snapshot fixture:", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state='running' WHERE id=$1`, attachVMID); err != nil {
		t.Fatal("reset failed revert VM fixture:", err)
	}
	reverting, err := storageCatalog.RevertVMSnapshot(ctx, vmProjectID, vmSnap.ID)
	if err != nil || reverting.State != "reverting" {
		t.Fatalf("revert VM snapshot: %#v err=%v", reverting, err)
	}
	completeStorageTask("vm_snapshot_revert")
	var vmStateAfterRevert string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id=$1`, attachVMID).Scan(&vmStateAfterRevert); err != nil || vmStateAfterRevert != "running" {
		t.Fatalf("VM state after revert = %q err=%v, want running", vmStateAfterRevert, err)
	}
	if err := pool.QueryRow(ctx, `SELECT size_bytes FROM latticeve.volumes WHERE id=$1`, vol2.ID).Scan(&pendingRevertSize); err != nil || pendingRevertSize != 3<<30 {
		t.Fatalf("volume size after revert = %d err=%v, want %d", pendingRevertSize, err, int64(3<<30))
	}
	// A queued volume snapshot job blocks VM lifecycle actions on the attached VM.
	snapGuard, err := storageCatalog.CreateVolumeSnapshot(ctx, catalog.VolumeSnapshotSpec{ProjectID: vmProjectID, VolumeID: vol2.ID, Name: "serialize-volume-snap"})
	if err != nil || snapGuard.State != "creating" {
		t.Fatalf("create serialization snapshot: %#v err=%v", snapGuard, err)
	}
	if _, _, err := storageCatalog.QueueVMAction(ctx, adminIdentity, vmProjectID, attachVMID, "stop", "snap-vm-stop"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("queue VM action while volume snapshot active error=%v, want conflict", err)
	}
	completeStorageTask("volume_snapshot_create")
	if err := storageCatalog.DeleteVolumeSnapshot(ctx, vmProjectID, snapGuard.ID); err != nil {
		t.Fatalf("delete serialization snapshot: %v", err)
	}
	completeStorageTask("volume_snapshot_delete")
	// An active VM job blocks volume snapshot creation on the attached volume.
	dummyJobID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.jobs
		(id, project_id, resource_type, resource_id, action, idempotency_key, request, status)
		VALUES ($1, $2, 'vm', $3, 'stop', $4, '{"action":"stop"}'::jsonb, 'queued')`,
		dummyJobID, vmProjectID, attachVMID, "active-vm-guard-"+dummyJobID); err != nil {
		t.Fatal("insert active VM job fixture:", err)
	}
	if _, err := storageCatalog.CreateVolumeSnapshot(ctx, catalog.VolumeSnapshotSpec{ProjectID: vmProjectID, VolumeID: vol2.ID, Name: "vm-job-blocked-snap"}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("create volume snapshot with active VM job error=%v, want conflict", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.jobs WHERE id=$1`, dummyJobID); err != nil {
		t.Fatal("delete active VM job fixture:", err)
	}
	blockedSnap, err := storageCatalog.CreateVolumeSnapshot(ctx, catalog.VolumeSnapshotSpec{ProjectID: vmProjectID, VolumeID: vol2.ID, Name: "vm-job-cleared-snap"})
	if err != nil || blockedSnap.State != "creating" {
		t.Fatalf("create volume snapshot after clearing VM job: %#v err=%v", blockedSnap, err)
	}
	completeStorageTask("volume_snapshot_create")
	if err := storageCatalog.DeleteVolumeSnapshot(ctx, vmProjectID, blockedSnap.ID); err != nil {
		t.Fatalf("delete cleared-guard snapshot: %v", err)
	}
	completeStorageTask("volume_snapshot_delete")

	// Clone VM from ready VM snapshot, then test scheduled snapshot policy & retention pruning.
	clonedVM, err := storageCatalog.CloneVMFromSnapshot(ctx, adminIdentity, catalog.VMCloneFromSnapshotSpec{
		ProjectID:  vmProjectID,
		SnapshotID: vmSnap.ID,
		Name:       "cloned-from-snap",
	})
	if err != nil || clonedVM.State != "provisioning" {
		t.Fatalf("CloneVMFromSnapshot: %#v err=%v", clonedVM, err)
	}
	completeStorageTask("vm_snapshot_clone")
	var clonedState string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id=$1`, clonedVM.ID).Scan(&clonedState); err != nil || clonedState != "stopped" {
		t.Fatalf("cloned VM state = %q err=%v, want stopped", clonedState, err)
	}

	// Direct VM clone from stopped VM.
	directClone, err := storageCatalog.CloneVM(ctx, adminIdentity, catalog.VMCloneSpec{
		ProjectID:      vmProjectID,
		SourceVMID:     clonedVM.ID,
		Name:           "direct-clone-vm",
		IncludeVolumes: true,
	})
	if err != nil || directClone.State != "provisioning" {
		t.Fatalf("CloneVM: %#v err=%v", directClone, err)
	}
	completeStorageTask("vm_clone")
	var directCloneState string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id=$1`, directClone.ID).Scan(&directCloneState); err != nil || directCloneState != "stopped" {
		t.Fatalf("direct clone state = %q err=%v, want stopped", directCloneState, err)
	}

	// Export template from ready VM snapshot.
	snapTpl, err := storageCatalog.CreateTemplateFromSnapshot(ctx, adminIdentity, catalog.CreateTemplateFromSnapshotSpec{
		ProjectID:          vmProjectID,
		SnapshotID:         vmSnap.ID,
		Name:               "snap-exported-tpl",
		OSType:             "linux",
		MinimumCPUs:        1,
		MinimumMemoryBytes: 512 << 20,
	})
	if err != nil || snapTpl.State != "preparing" || snapTpl.SourceVMID != vmSnap.VMID {
		t.Fatalf("CreateTemplateFromSnapshot: %#v err=%v", snapTpl, err)
	}
	snapTplTask, ok, err := storageCatalog.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !ok || snapTplTask.Action != "vm_export_template" || snapTplTask.Storage == nil || snapTplTask.Storage.SourceSnapshotID != vmSnap.ID || snapTplTask.Storage.TemplateID != snapTpl.ID {
		t.Fatalf("ClaimHostVMTask snapshot vm_export_template = (%#v, %t, %v)", snapTplTask, ok, err)
	}
	if err := storageCatalog.HostCanUploadExportTemplate(ctx, host.ID, renewedFingerprint[:], snapTplTask.JobID, snapTplTask.FencingToken, snapTpl.ID); err != nil {
		t.Fatalf("HostCanUploadExportTemplate snapshot: %v", err)
	}
	var snapDigest [32]byte
	if err := storageCatalog.RecordVerifiedRawTemplate(ctx, snapTpl.ID, 4096, snapDigest, "", ""); err != nil {
		t.Fatalf("RecordVerifiedRawTemplate snapshot: %v", err)
	}
	if err := storageCatalog.CompleteHostVMTask(ctx, host.ID, renewedFingerprint[:], snapTplTask.JobID, snapTplTask.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask snapshot vm_export_template: %v", err)
	}

	pol, err := storageCatalog.CreateSnapshotPolicy(ctx, catalog.SnapshotPolicySpec{
		ProjectID:       vmProjectID,
		Name:            "it-vm-policy",
		TargetType:      "vm",
		TargetID:        clonedVM.ID,
		IntervalMinutes: 60,
		RetentionCount:  1,
		RetentionDays:   0,
	})
	if err != nil || !pol.Enabled {
		t.Fatalf("CreateSnapshotPolicy: %#v err=%v", pol, err)
	}
	if _, err := storageCatalog.RunSnapshotPolicyNow(ctx, vmProjectID, pol.ID); err != nil {
		t.Fatalf("RunSnapshotPolicyNow 1: %v", err)
	}
	completeStorageTask("vm_snapshot_create")
	time.Sleep(1100 * time.Millisecond)
	if _, err := storageCatalog.RunSnapshotPolicyNow(ctx, vmProjectID, pol.ID); err != nil {
		t.Fatalf("RunSnapshotPolicyNow 2: %v", err)
	}
	completeStorageTask("vm_snapshot_create")
	// Snapshot #1 is kept until snapshot #2 is ready; the next run prunes #1 (retention_count=1).
	time.Sleep(1100 * time.Millisecond)
	if _, err := storageCatalog.RunSnapshotPolicyNow(ctx, vmProjectID, pol.ID); err != nil {
		t.Fatalf("RunSnapshotPolicyNow 3: %v", err)
	}
	completeStorageTask("vm_snapshot_create")
	completeStorageTask("vm_snapshot_delete")
	if err := storageCatalog.DeleteSnapshotPolicy(ctx, vmProjectID, pol.ID); err != nil {
		t.Fatalf("DeleteSnapshotPolicy: %v", err)
	}
	retainedSnaps, err := storageCatalog.ListVMSnapshots(ctx, vmProjectID)
	if err != nil {
		t.Fatal(err)
	}
	for _, rs := range retainedSnaps {
		if rs.VMID == clonedVM.ID {
			if err := storageCatalog.DeleteVMSnapshot(ctx, vmProjectID, rs.ID); err != nil {
				t.Fatal(err)
			}
			completeStorageTask("vm_snapshot_delete")
		}
	}

	// Cold & live migration of clonedVM across hosts sharing execPool.
	migHost, err := catalogStore.CreateHost(ctx, catalog.HostSpec{ZoneID: zone.ID, Name: "mig-target-host", ManagementAddress: "10.0.0.99"})
	if err != nil {
		t.Fatal(err)
	}
	migTok, err := catalogStore.IssueHostEnrollment(ctx, zone.ID, migHost.ID)
	if err != nil {
		t.Fatal(err)
	}
	migHostFP := sha256.Sum256([]byte("mig-target-host-cert"))
	if err := catalogStore.ConsumeHostEnrollment(ctx, migTok, migHost.ID, migHostFP[:], "mig123", time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, migHost.ID, migHostFP[:], catalog.HostHeartbeat{
		AgentVersion:   "0.1.0",
		Architecture:   "amd64",
		CPUs:           4,
		MemoryBytes:    8 << 30,
		KVMAvailable:   true,
		LibvirtVersion: "libvirt 10.0",
		StoragePools:   []catalog.HostStoragePoolReport{{PoolID: execPool.ID, LocalPath: "/var/lib/latticeve/pools/exec", CapacityBytes: 100 << 30, AvailableBytes: 50 << 30, Reachable: true}},
	}); err != nil {
		t.Fatal(err)
	}
	var origIntentHostID string
	if err := pool.QueryRow(ctx, `SELECT host_id::text FROM latticeve.vm_root_disk_intents WHERE vm_id=$1`, clonedVM.ID).Scan(&origIntentHostID); err != nil {
		t.Fatal(err)
	}
	coldMigVM, coldMig, err := storageCatalog.MigrateVM(ctx, adminIdentity, catalog.VMMigrateSpec{
		ProjectID:    vmProjectID,
		VMID:         clonedVM.ID,
		TargetHostID: migHost.ID,
		Mode:         "cold",
	})
	if err != nil || coldMigVM.HostID != migHost.ID || coldMig.Mode != "cold" || coldMig.State != "completed" {
		t.Fatalf("cold MigrateVM: vm=%#v mig=%#v err=%v", coldMigVM, coldMig, err)
	}
	var postMigIntentHostID string
	if err := pool.QueryRow(ctx, `SELECT host_id::text FROM latticeve.vm_root_disk_intents WHERE vm_id=$1`, clonedVM.ID).Scan(&postMigIntentHostID); err != nil || postMigIntentHostID != origIntentHostID {
		t.Fatalf("vm_root_disk_intents.host_id mutated during migration: got %q want %q", postMigIntentHostID, origIntentHostID)
	}
	// Live migrate clonedVM back from migHost.ID to host.ID.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running' WHERE id = $1`, clonedVM.ID); err != nil {
		t.Fatal(err)
	}
	liveMigVM, liveMig, err := storageCatalog.MigrateVM(ctx, adminIdentity, catalog.VMMigrateSpec{
		ProjectID:    vmProjectID,
		VMID:         clonedVM.ID,
		TargetHostID: host.ID,
		Mode:         "live",
	})
	if err != nil || liveMigVM.State != "migrating" || liveMig.Mode != "live" || liveMig.State != "migrating" {
		t.Fatalf("live MigrateVM: vm=%#v mig=%#v err=%v", liveMigVM, liveMig, err)
	}
	migTask, ok, err := storageCatalog.ClaimHostVMTask(ctx, migHost.ID, migHostFP[:], time.Minute)
	if err != nil || !ok || migTask.Action != "migrate" || !migTask.MigrationLive || migTask.MigrationTargetHostID != host.ID {
		t.Fatalf("ClaimHostVMTask migrate: task=%#v ok=%t err=%v", migTask, ok, err)
	}
	if err := storageCatalog.CompleteHostVMTask(ctx, migHost.ID, migHostFP[:], migTask.JobID, migTask.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask migrate: %v", err)
	}
	migs, err := storageCatalog.ListVMMigrations(ctx, vmProjectID, clonedVM.ID)
	if err != nil || len(migs) != 2 || migs[0].State != "completed" {
		t.Fatalf("ListVMMigrations = %#v, err=%v", migs, err)
	}
	detachedVol, err := storageCatalog.DetachVolume(ctx, vmProjectID, vol2.ID)
	if err != nil || detachedVol.State != "detaching" {
		t.Fatalf("detach running volume: %#v err=%v", detachedVol, err)
	}
	completeStorageTask("volume_detach")
	if err := storageCatalog.DeleteVMSnapshot(ctx, vmProjectID, vmSnap.ID); err != nil {
		t.Fatalf("delete VM snapshot: %v", err)
	}
	completeStorageTask("vm_snapshot_delete")
	if vmSnapshots, err = storageCatalog.ListVMSnapshots(ctx, vmProjectID); err != nil || len(vmSnapshots) != 0 {
		t.Fatalf("VM snapshots after delete: %#v err=%v", vmSnapshots, err)
	}
	// A failed online attach must restore the volume to available after retries exhaust.
	failedAttach, err := storageCatalog.AttachVolume(ctx, vmProjectID, vol2.ID, attachVMID, "vdb")
	if err != nil || failedAttach.State != "attaching" {
		t.Fatalf("second attach: %#v err=%v", failedAttach, err)
	}
	for attempt := 0; attempt < 5; attempt++ {
		failedTask := claimStorageTask("volume_attach")
		if err := storageCatalog.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], failedTask.JobID, failedTask.FencingToken, errors.New("simulated attach failure"), 0); err != nil {
			t.Fatalf("fail attach attempt %d: %v", attempt, err)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.volumes WHERE id=$1`, vol2.ID).Scan(&detachedVol.State); err != nil || detachedVol.State != "available" {
		t.Fatalf("volume after failed attach retries = %q err=%v", detachedVol.State, err)
	}
	// A failed volume clone leaves an error volume that can be deleted, and its active job protects the source snapshot.
	failedClone, err := storageCatalog.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: vmProjectID, Name: "storage-it-failed-clone", SourceSnapshotID: volSnap.ID, SizeBytes: 1 << 30, Format: "raw",
	})
	if err != nil || failedClone.State != "creating" {
		t.Fatalf("create failing volume clone: %#v err=%v", failedClone, err)
	}
	if err := storageCatalog.DeleteVolumeSnapshot(ctx, vmProjectID, volSnap.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("delete source snapshot while queued clone references it error=%v, want conflict", err)
	}
	for attempt := 0; attempt < 4; attempt++ {
		failedCloneTask := claimStorageTask("volume_clone")
		if err := storageCatalog.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], failedCloneTask.JobID, failedCloneTask.FencingToken, errors.New("simulated clone failure"), 0); err != nil {
			t.Fatalf("fail clone attempt %d: %v", attempt, err)
		}
		if attempt == 0 {
			if err := storageCatalog.DeleteVolumeSnapshot(ctx, vmProjectID, volSnap.ID); !errors.Is(err, catalog.ErrConflict) {
				t.Fatalf("delete source snapshot while clone retry queued error=%v, want conflict", err)
			}
		}
	}
	failedCloneTask := claimStorageTask("volume_clone")
	if err := storageCatalog.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], failedCloneTask.JobID, failedCloneTask.FencingToken, errors.New("simulated clone failure"), 0); err != nil {
		t.Fatalf("terminal clone failure: %v", err)
	}
	var failedCloneState string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.volumes WHERE id=$1`, failedClone.ID).Scan(&failedCloneState); err != nil || failedCloneState != "error" {
		t.Fatalf("failed clone volume state = %q err=%v, want error", failedCloneState, err)
	}
	completeVolumeDelete := func(volID string) {
		t.Helper()
		var assignedHost string
		if err := pool.QueryRow(ctx, `SELECT host_id::text FROM latticeve.jobs WHERE resource_id = $1 AND action = 'volume_delete' AND status = 'queued'`, volID).Scan(&assignedHost); err != nil {
			t.Fatalf("lookup queued volume_delete job for %s: %v", volID, err)
		}
		targetHost, targetFP := host.ID, renewedFingerprint[:]
		if strings.EqualFold(assignedHost, migHost.ID) {
			targetHost, targetFP = migHost.ID, migHostFP[:]
		}
		delTask, ok, err := storageCatalog.ClaimHostVMTask(ctx, targetHost, targetFP, time.Minute)
		if err != nil || !ok || delTask.Storage == nil || delTask.Action != "volume_delete" {
			t.Fatalf("claim volume_delete on %s = %#v ok=%t err=%v", targetHost, delTask, ok, err)
		}
		if err := storageCatalog.CompleteHostVMTask(ctx, targetHost, targetFP, delTask.JobID, delTask.FencingToken); err != nil {
			t.Fatalf("complete volume_delete on %s: %v", targetHost, err)
		}
	}
	if err := storageCatalog.DeleteVolume(ctx, vmProjectID, failedClone.ID); err != nil {
		t.Fatalf("delete failed clone error volume: %v", err)
	}
	completeVolumeDelete(failedClone.ID)
	if err := storageCatalog.DeleteVolumeSnapshot(ctx, vmProjectID, volSnap.ID); err != nil {
		t.Fatalf("delete volume snapshot after clone failure: %v", err)
	}
	completeStorageTask("volume_snapshot_delete")
	if err := storageCatalog.DeleteVolume(ctx, vmProjectID, vol1.ID); err != nil {
		t.Fatalf("delete source volume: %v", err)
	}
	completeVolumeDelete(vol1.ID)
	if err := storageCatalog.DeleteVolume(ctx, vmProjectID, vol2.ID); err != nil {
		t.Fatalf("delete clone volume: %v", err)
	}
	completeVolumeDelete(vol2.ID)

	// Storage quota counts data volumes in every non-deleted state and serializes concurrent allocations.
	storageQuotaProjectID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.projects (id, account_id, name) VALUES ($1, $2, 'storage-quota-fix-project')`, storageQuotaProjectID, accountID); err != nil {
		t.Fatal("create storage quota project:", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.project_quotas (project_id, resource, hard_limit) VALUES ($1, 'storage_bytes', $2)`, storageQuotaProjectID, 1<<30); err != nil {
		t.Fatal("set storage quota:", err)
	}
	storageQuotaSpecs := []catalog.VolumeSpec{
		{ProjectID: storageQuotaProjectID, ZoneID: zone.ID, StoragePoolID: execPool.ID, Name: "quota-race-a", SizeBytes: 1 << 30, Format: "raw"},
		{ProjectID: storageQuotaProjectID, ZoneID: zone.ID, StoragePoolID: execPool.ID, Name: "quota-race-b", SizeBytes: 1 << 30, Format: "raw"},
	}
	type storageQuotaResult struct {
		vol catalog.Volume
		err error
	}
	storageQuotaResults := make(chan storageQuotaResult, len(storageQuotaSpecs))
	for _, spec := range storageQuotaSpecs {
		spec := spec
		go func() {
			vol, err := storageCatalog.CreateVolume(ctx, spec)
			storageQuotaResults <- storageQuotaResult{vol: vol, err: err}
		}()
	}
	var quotaVolumes []catalog.Volume
	quotaExceededCount := 0
	for range storageQuotaSpecs {
		result := <-storageQuotaResults
		if result.err == nil {
			quotaVolumes = append(quotaVolumes, result.vol)
		} else if errors.Is(result.err, catalog.ErrQuotaExceeded) {
			quotaExceededCount++
		} else {
			t.Fatalf("concurrent volume create: %v", result.err)
		}
	}
	if len(quotaVolumes) != 1 || quotaExceededCount != 1 {
		t.Fatalf("volume quota race: successes=%d exceeded=%d", len(quotaVolumes), quotaExceededCount)
	}
	quotaVolume := quotaVolumes[0]
	if err := storageCatalog.DeleteVolume(ctx, storageQuotaProjectID, quotaVolume.ID); err != nil {
		t.Fatalf("delete quota race volume: %v", err)
	}
	completeVolumeDelete(quotaVolume.ID)
	if _, err := pool.Exec(ctx, `UPDATE latticeve.project_quotas SET hard_limit=$2 WHERE project_id=$1 AND resource='storage_bytes'`, storageQuotaProjectID, 2<<30); err != nil {
		t.Fatal("raise storage quota:", err)
	}
	quotaResizeVol, err := storageCatalog.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: storageQuotaProjectID, ZoneID: zone.ID, StoragePoolID: execPool.ID, Name: "quota-resize-volume", SizeBytes: 1 << 30, Format: "raw",
	})
	if err != nil {
		t.Fatalf("create quota resize volume: %v", err)
	}
	if _, err := storageCatalog.ResizeVolume(ctx, storageQuotaProjectID, quotaResizeVol.ID, 3<<30); !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("resize beyond storage quota error=%v, want ErrQuotaExceeded", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.project_quotas SET hard_limit=$2 WHERE project_id=$1 AND resource='storage_bytes'`, storageQuotaProjectID, 12<<30); err != nil {
		t.Fatal("set VM storage quota:", err)
	}
	if _, err := storageCatalog.ResizeVolume(ctx, storageQuotaProjectID, quotaResizeVol.ID, 3<<30); err != nil {
		t.Fatalf("resize quota volume within limit: %v", err)
	}
	if _, _, err := catalogStore.CreateVM(ctx, adminIdentity, storageQuotaProjectID, catalog.VMCreateSpec{
		Name: "quota-vm-counts-volume", TemplateID: vmTemplateID, OfferingID: vmOfferingID, IdempotencyKey: "quota-vm-counts-volume",
	}); !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("VM create ignoring data volume quota error=%v, want ErrQuotaExceeded", err)
	}
	if err := storageCatalog.DeleteVolume(ctx, storageQuotaProjectID, quotaResizeVol.ID); err != nil {
		t.Fatalf("delete quota resize volume: %v", err)
	}
	completeVolumeDelete(quotaResizeVol.ID)

	// A disabled intent pool must not block later jobs on the host; the blocked create eventually fails and releases its reservation.
	var poisonBaselineReserved int64
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, execPool.ID).Scan(&poisonBaselineReserved); err != nil {
		t.Fatal(err)
	}
	poisonVM, poisonJobID, err := catalogStore.CreateVM(ctx, adminIdentity, vmProjectID, catalog.VMCreateSpec{
		Name: "poison-disabled-intent", TemplateID: vmTemplateID, OfferingID: vmOfferingID, StoragePoolID: execPool.ID, IdempotencyKey: "poison-disabled-intent",
	})
	if err != nil {
		t.Fatalf("create poison VM fixture: %v", err)
	}
	poisonTask, poisonClaimed, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !poisonClaimed || poisonTask.Action != "create" || poisonTask.VMID != poisonVM.ID || poisonTask.JobID != poisonJobID {
		t.Fatalf("claim poison create fixture = %#v ok=%t err=%v", poisonTask, poisonClaimed, err)
	}
	if err := catalogStore.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], poisonTask.JobID, poisonTask.FencingToken, errors.New("simulated transient failure"), 0); err != nil {
		t.Fatalf("requeue poison create fixture: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.host_storage_pools SET state='disabled' WHERE host_id=$1 AND storage_pool_id=$2`, host.ID, execPool.ID); err != nil {
		t.Fatal("disable intent pool fixture:", err)
	}
	laterVMID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	laterDiskID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, root_disk_id, host_id, storage_pool_id, runtime, state)
		VALUES ($1, $2, 'poison-later-vm', $3, $4, 1, 536870912, 1073741824, $5, $6, $7, 'libvirt', 'stopped')`,
		laterVMID, vmProjectID, vmTemplateID, vmOfferingID, laterDiskID, host.ID, execPool.ID); err != nil {
		t.Fatal("create later host VM fixture:", err)
	}
	if _, _, err := catalogStore.QueueVMAction(ctx, adminIdentity, vmProjectID, laterVMID, "start", "poison-later-start"); err != nil {
		t.Fatalf("queue later host job: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET available_at=clock_timestamp()-interval '1 minute' WHERE id=$1`, poisonJobID); err != nil {
		t.Fatal("age poison job fixture:", err)
	}
	nextHostTask, nextClaimed, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !nextClaimed || nextHostTask.Action != "start" || nextHostTask.VMID != laterVMID {
		t.Fatalf("disabled intent blocked later job: task=%#v ok=%t err=%v", nextHostTask, nextClaimed, err)
	}
	var poisonStatus string
	var poisonAttempts int
	if err := pool.QueryRow(ctx, `SELECT status, attempts FROM latticeve.jobs WHERE id=$1`, poisonJobID).Scan(&poisonStatus, &poisonAttempts); err != nil || poisonStatus != "queued" || poisonAttempts != 2 {
		t.Fatalf("poison job after skip status=%q attempts=%d err=%v, want queued/2", poisonStatus, poisonAttempts, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.host_storage_pools SET state='enabled' WHERE host_id=$1 AND storage_pool_id=$2`, host.ID, execPool.ID); err != nil {
		t.Fatal("restore intent pool fixture:", err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, host.ID, renewedFingerprint[:], nextHostTask.JobID, nextHostTask.FencingToken); err != nil {
		t.Fatalf("complete later host job: %v", err)
	}
	if _, _, err := catalogStore.QueueVMAction(ctx, adminIdentity, vmProjectID, laterVMID, "delete", "poison-later-delete"); err != nil {
		t.Fatalf("queue later VM cleanup: %v", err)
	}
	laterDeleteTask, laterDeleteClaimed, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !laterDeleteClaimed || laterDeleteTask.Action != "delete" || laterDeleteTask.VMID != laterVMID {
		t.Fatalf("claim later VM cleanup = %#v ok=%t err=%v", laterDeleteTask, laterDeleteClaimed, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, host.ID, renewedFingerprint[:], laterDeleteTask.JobID, laterDeleteTask.FencingToken); err != nil {
		t.Fatalf("complete later VM cleanup: %v", err)
	}
	for range 3 {
		if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET available_at=clock_timestamp() WHERE id=$1`, poisonJobID); err != nil {
			t.Fatal("retry poison job fixture:", err)
		}
		poisonRetryTask, poisonRetryClaimed, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
		if err != nil || !poisonRetryClaimed || poisonRetryTask.JobID != poisonJobID || poisonRetryTask.VMID != poisonVM.ID || poisonRetryTask.Action != "create" {
			t.Fatalf("claim terminal poison attempt = %#v ok=%t err=%v", poisonRetryTask, poisonRetryClaimed, err)
		}
		if err := catalogStore.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], poisonRetryTask.JobID, poisonRetryTask.FencingToken, errors.New("simulated prepare failure"), 0); err != nil {
			t.Fatalf("fail terminal poison attempt: %v", err)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM latticeve.jobs WHERE id=$1`, poisonJobID).Scan(&poisonStatus); err != nil || poisonStatus != "failed" {
		t.Fatalf("poison job final status=%q err=%v, want failed", poisonStatus, err)
	}
	var poisonReserved int64
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, execPool.ID).Scan(&poisonReserved); err != nil || poisonReserved != poisonBaselineReserved {
		t.Fatalf("reserved_bytes after poison create failure = %d, want %d (err=%v)", poisonReserved, poisonBaselineReserved, err)
	}
	if _, _, err := catalogStore.QueueVMAction(ctx, adminIdentity, vmProjectID, poisonVM.ID, "delete", "poison-delete-error-vm"); err != nil {
		t.Fatalf("queue poison error VM delete: %v", err)
	}
	poisonDeleteTask, poisonDeleteClaimed, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !poisonDeleteClaimed || poisonDeleteTask.Action != "delete" || poisonDeleteTask.VMID != poisonVM.ID {
		t.Fatalf("claim poison error VM delete = %#v ok=%t err=%v", poisonDeleteTask, poisonDeleteClaimed, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, host.ID, renewedFingerprint[:], poisonDeleteTask.JobID, poisonDeleteTask.FencingToken); err != nil {
		t.Fatalf("complete poison error VM delete: %v", err)
	}

	// A create job pinned to an unreachable host is reclaimed by an eligible host without double reservation.
	reclaimVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, vmProjectID, catalog.VMCreateSpec{
		Name: "reclaim-dead-host-vm", TemplateID: vmTemplateID, OfferingID: vmOfferingID, IdempotencyKey: "reclaim-dead-host-vm",
	})
	if err != nil {
		t.Fatalf("create reclaim VM fixture: %v", err)
	}
	reclaimInitialTask, reclaimInitialClaimed, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !reclaimInitialClaimed || reclaimInitialTask.Action != "create" || reclaimInitialTask.VMID != reclaimVM.ID {
		t.Fatalf("claim reclaim initial create = %#v ok=%t err=%v", reclaimInitialTask, reclaimInitialClaimed, err)
	}
	reclaimDiskID := reclaimInitialTask.DiskID
	if err := catalogStore.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], reclaimInitialTask.JobID, reclaimInitialTask.FencingToken, errors.New("simulated host loss"), 0); err != nil {
		t.Fatalf("requeue reclaim create: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET state='unreachable' WHERE id=$1`, host.ID); err != nil {
		t.Fatal("mark reclaim source host unreachable:", err)
	}
	reclaimTask, reclaimClaimed, err := catalogStore.ClaimHostVMTask(ctx, migHost.ID, migHostFP[:], time.Minute)
	if err != nil || !reclaimClaimed || reclaimTask.Action != "create" || reclaimTask.VMID != reclaimVM.ID ||
		reclaimTask.DiskID != reclaimDiskID || reclaimTask.DiskHostID != migHost.ID || reclaimTask.StoragePoolID != execPool.ID {
		t.Fatalf("reclaim create on healthy host = %#v ok=%t err=%v", reclaimTask, reclaimClaimed, err)
	}
	var reclaimReserved int64
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, execPool.ID).Scan(&reclaimReserved); err != nil {
		t.Fatal(err)
	}
	if want := poisonBaselineReserved + reclaimVM.RootDiskBytes; reclaimReserved != want {
		t.Fatalf("reserved_bytes after reclaim = %d, want %d", reclaimReserved, want)
	}
	var reclaimVMHost, reclaimIntentHost, reclaimIntentPool string
	if err := pool.QueryRow(ctx, `SELECT host_id::text FROM latticeve.virtual_machines WHERE id=$1`, reclaimVM.ID).Scan(&reclaimVMHost); err != nil || reclaimVMHost != migHost.ID {
		t.Fatalf("reclaimed VM host = %q err=%v, want %q", reclaimVMHost, err, migHost.ID)
	}
	if err := pool.QueryRow(ctx, `SELECT host_id::text, storage_pool_id::text FROM latticeve.vm_root_disk_intents WHERE vm_id=$1`, reclaimVM.ID).Scan(&reclaimIntentHost, &reclaimIntentPool); err != nil || reclaimIntentHost != migHost.ID || reclaimIntentPool != execPool.ID {
		t.Fatalf("reclaimed intent host/pool = %q/%q err=%v", reclaimIntentHost, reclaimIntentPool, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, migHost.ID, migHostFP[:], reclaimTask.JobID, reclaimTask.FencingToken); err != nil {
		t.Fatalf("complete reclaimed create: %v", err)
	}
	if _, _, err := catalogStore.QueueVMAction(ctx, adminIdentity, vmProjectID, reclaimVM.ID, "delete", "reclaim-delete"); err != nil {
		t.Fatalf("queue reclaimed VM cleanup: %v", err)
	}
	reclaimDeleteTask, reclaimDeleteClaimed, err := catalogStore.ClaimHostVMTask(ctx, migHost.ID, migHostFP[:], time.Minute)
	if err != nil || !reclaimDeleteClaimed || reclaimDeleteTask.Action != "delete" || reclaimDeleteTask.VMID != reclaimVM.ID {
		t.Fatalf("claim reclaimed VM cleanup = %#v ok=%t err=%v", reclaimDeleteTask, reclaimDeleteClaimed, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, migHost.ID, migHostFP[:], reclaimDeleteTask.JobID, reclaimDeleteTask.FencingToken); err != nil {
		t.Fatalf("complete reclaimed VM cleanup: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, execPool.ID).Scan(&reclaimReserved); err != nil || reclaimReserved != poisonBaselineReserved {
		t.Fatalf("reserved_bytes after reclaimed VM delete = %d, want %d (err=%v)", reclaimReserved, poisonBaselineReserved, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET state='enabled' WHERE id=$1`, host.ID); err != nil {
		t.Fatal("restore reclaim source host after first scenario:", err)
	}

	// Reclaiming to a different pool releases the failed host reservation atomically.
	altPool, err := catalogStore.CreateStoragePool(ctx, catalog.StoragePoolSpec{ZoneID: zone.ID, Name: "reclaim-alt-pool", Backend: "directory", CapacityBytes: 32 << 30})
	if err != nil {
		t.Fatalf("create reclaim alt pool: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.storage_pools SET state='enabled' WHERE id=$1`, altPool.ID); err != nil {
		t.Fatal("enable reclaim alt pool:", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.host_storage_pools (host_id, storage_pool_id, local_path, capacity_bytes, available_bytes, state)
		VALUES ($1, $2, '/var/lib/latticeve/pools/reclaim-alt', $3, $4, 'enabled')`, migHost.ID, altPool.ID, int64(32<<30), int64(24<<30)); err != nil {
		t.Fatal("mount reclaim alt pool on target host:", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.host_storage_pools SET state='disabled' WHERE host_id=$1 AND storage_pool_id=$2`, migHost.ID, execPool.ID); err != nil {
		t.Fatal("disable target host shared pool fixture:", err)
	}
	reclaimMoveVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, vmProjectID, catalog.VMCreateSpec{
		Name: "reclaim-move-pool-vm", TemplateID: vmTemplateID, OfferingID: vmOfferingID, IdempotencyKey: "reclaim-move-pool-vm",
	})
	if err != nil {
		t.Fatalf("create reclaim move VM fixture: %v", err)
	}
	reclaimMoveInitial, reclaimMoveInitialClaimed, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute)
	if err != nil || !reclaimMoveInitialClaimed || reclaimMoveInitial.Action != "create" || reclaimMoveInitial.VMID != reclaimMoveVM.ID {
		t.Fatalf("claim reclaim move initial create = %#v ok=%t err=%v", reclaimMoveInitial, reclaimMoveInitialClaimed, err)
	}
	if err := catalogStore.FailHostVMTask(ctx, host.ID, renewedFingerprint[:], reclaimMoveInitial.JobID, reclaimMoveInitial.FencingToken, errors.New("simulated host loss"), 0); err != nil {
		t.Fatalf("requeue reclaim move create: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET state='unreachable' WHERE id=$1`, host.ID); err != nil {
		t.Fatal("mark reclaim move source host unreachable:", err)
	}
	reclaimMoveTask, reclaimMoveClaimed, err := catalogStore.ClaimHostVMTask(ctx, migHost.ID, migHostFP[:], time.Minute)
	if err != nil || !reclaimMoveClaimed || reclaimMoveTask.Action != "create" || reclaimMoveTask.VMID != reclaimMoveVM.ID ||
		reclaimMoveTask.StoragePoolID != altPool.ID || reclaimMoveTask.DiskID != reclaimMoveInitial.DiskID {
		t.Fatalf("reclaim create moved to alt pool = %#v ok=%t err=%v", reclaimMoveTask, reclaimMoveClaimed, err)
	}
	var reclaimMoveOldReserved, reclaimMoveNewReserved int64
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, execPool.ID).Scan(&reclaimMoveOldReserved); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, altPool.ID).Scan(&reclaimMoveNewReserved); err != nil {
		t.Fatal(err)
	}
	if reclaimMoveOldReserved != poisonBaselineReserved || reclaimMoveNewReserved != reclaimMoveVM.RootDiskBytes {
		t.Fatalf("reserved_bytes after pool move old=%d want=%d new=%d want=%d", reclaimMoveOldReserved, poisonBaselineReserved, reclaimMoveNewReserved, reclaimMoveVM.RootDiskBytes)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, migHost.ID, migHostFP[:], reclaimMoveTask.JobID, reclaimMoveTask.FencingToken); err != nil {
		t.Fatalf("complete moved reclaim create: %v", err)
	}
	if _, _, err := catalogStore.QueueVMAction(ctx, adminIdentity, vmProjectID, reclaimMoveVM.ID, "delete", "reclaim-move-delete"); err != nil {
		t.Fatalf("queue moved reclaim cleanup: %v", err)
	}
	reclaimMoveDelete, reclaimMoveDeleteClaimed, err := catalogStore.ClaimHostVMTask(ctx, migHost.ID, migHostFP[:], time.Minute)
	if err != nil || !reclaimMoveDeleteClaimed || reclaimMoveDelete.Action != "delete" || reclaimMoveDelete.VMID != reclaimMoveVM.ID {
		t.Fatalf("claim moved reclaim cleanup = %#v ok=%t err=%v", reclaimMoveDelete, reclaimMoveDeleteClaimed, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, migHost.ID, migHostFP[:], reclaimMoveDelete.JobID, reclaimMoveDelete.FencingToken); err != nil {
		t.Fatalf("complete moved reclaim cleanup: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT reserved_bytes FROM latticeve.storage_pools WHERE id=$1`, altPool.ID).Scan(&reclaimMoveNewReserved); err != nil || reclaimMoveNewReserved != 0 {
		t.Fatalf("alt pool reserved_bytes after cleanup = %d err=%v, want 0", reclaimMoveNewReserved, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.host_storage_pools SET state='enabled' WHERE host_id=$1 AND storage_pool_id=$2`, migHost.ID, execPool.ID); err != nil {
		t.Fatal("restore target host shared pool fixture:", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.vm_root_disk_intents WHERE vm_id=$1`, reclaimMoveVM.ID); err != nil {
		t.Fatal("remove reclaim move intent fixture:", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.virtual_machines WHERE id=$1`, reclaimMoveVM.ID); err != nil {
		t.Fatal("remove reclaim move VM fixture:", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.host_storage_pools WHERE host_id=$1 AND storage_pool_id=$2`, migHost.ID, altPool.ID); err != nil {
		t.Fatal("remove reclaim alt pool mount:", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.storage_pools WHERE id=$1`, altPool.ID); err != nil {
		t.Fatal("remove reclaim alt pool:", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET state='enabled' WHERE id=$1`, host.ID); err != nil {
		t.Fatal("restore reclaim source host:", err)
	}

	// Verify OIDC single-use state and revocable browser sessions.
	stateHash := sha256.Sum256([]byte("oidc-state-secret"))
	if err := catalogStore.SaveOIDCState(ctx, stateHash[:], authn.OIDCState{
		ProviderName: "corp", Issuer: issuer, Nonce: "nonce-value-12345678",
		CodeVerifier: "verifier-value-12345678901234567890123456789012345",
		RedirectPath: "/projects", ExpiresAt: time.Now().Add(10 * time.Minute),
	}); err != nil {
		t.Fatal("SaveOIDCState:", err)
	}
	consumed, err := catalogStore.ConsumeOIDCState(ctx, stateHash[:])
	if err != nil || consumed.ProviderName != "corp" || consumed.RedirectPath != "/projects" {
		t.Fatalf("ConsumeOIDCState = %#v err=%v", consumed, err)
	}
	if _, err := catalogStore.ConsumeOIDCState(ctx, stateHash[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("replayed ConsumeOIDCState err = %v, want ErrNotFound", err)
	}

	// Filling a provider's pending-state cap must evict the oldest entries instead
	// of globally blocking new login attempts.
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.oidc_auth_states
		(state_hash, provider_name, issuer, nonce, code_verifier, redirect_path, expires_at, created_at)
		SELECT decode(lpad(to_hex(g), 64, '0'), 'hex'), 'flood', $1, 'nonce-value-12345678',
			'verifier-value-12345678901234567890123456789012345', '/',
			clock_timestamp() + interval '10 minutes', clock_timestamp() - (g * interval '1 millisecond')
		FROM generate_series(1, $2) g`, issuer, maxOIDCStatesPerProvider); err != nil {
		t.Fatalf("seed OIDC state flood: %v", err)
	}
	floodStateHash := sha256.Sum256([]byte("oidc-flood-latest"))
	if err := catalogStore.SaveOIDCState(ctx, floodStateHash[:], authn.OIDCState{
		ProviderName: "flood", Issuer: issuer, Nonce: "nonce-value-87654321",
		CodeVerifier: "verifier-value-98765432109876543210987654321098765",
		RedirectPath: "/", ExpiresAt: time.Now().Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("SaveOIDCState at provider cap: %v", err)
	}
	var floodCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.oidc_auth_states
		WHERE provider_name = 'flood' AND consumed_at IS NULL AND expires_at > clock_timestamp()`).Scan(&floodCount); err != nil || floodCount > maxOIDCStatesPerProvider {
		t.Fatalf("OIDC pending state count = %d err=%v, want <= %d", floodCount, err, maxOIDCStatesPerProvider)
	}
	var floodPresent bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.oidc_auth_states WHERE state_hash = $1)`, floodStateHash[:]).Scan(&floodPresent); err != nil || !floodPresent {
		t.Fatalf("new OIDC state missing after eviction: present=%t err=%v", floodPresent, err)
	}

	sessHash := sha256.Sum256([]byte("session-token-secret"))
	if err := catalogStore.CreateBrowserSession(ctx, sessHash[:], authn.BrowserSession{
		Issuer: issuer, Subject: "browser-user", PrincipalType: "user",
		CSRFToken: "csrf-token-12345678901234567890123456", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal("CreateBrowserSession:", err)
	}
	gotSess, err := catalogStore.GetBrowserSession(ctx, sessHash[:])
	if err != nil || gotSess.Subject != "browser-user" {
		t.Fatalf("GetBrowserSession = %#v err=%v", gotSess, err)
	}
	if err := catalogStore.RevokeBrowserSession(ctx, sessHash[:]); err != nil {
		t.Fatal("RevokeBrowserSession:", err)
	}
	if _, err := catalogStore.GetBrowserSession(ctx, sessHash[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("revoked GetBrowserSession err = %v, want ErrNotFound", err)
	}

	disabledPrincipalID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.principals (id, issuer, subject, principal_type, state)
		VALUES ($1, $2, 'disabled-session-user', 'user', 'disabled')`, disabledPrincipalID, issuer); err != nil {
		t.Fatalf("create disabled principal: %v", err)
	}
	disabledSessHash := sha256.Sum256([]byte("disabled-session-token"))
	if err := catalogStore.CreateBrowserSession(ctx, disabledSessHash[:], authn.BrowserSession{
		Issuer: issuer, Subject: "disabled-session-user", PrincipalType: "user",
		CSRFToken: "csrf-token-disabled-123456789012345", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateBrowserSession disabled: %v", err)
	}
	if _, err := catalogStore.GetBrowserSession(ctx, disabledSessHash[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("disabled principal session err = %v, want ErrNotFound", err)
	}
	if _, _, err := catalogStore.CreateAPIKey(ctx, catalog.Principal{Issuer: issuer, Subject: "disabled-session-user", Type: "user"}, catalog.APIKeySpec{Name: "blocked"}); !errors.Is(err, catalog.ErrForbidden) {
		t.Fatalf("CreateAPIKey disabled err = %v, want ErrForbidden", err)
	}
	disabledKey := "lve_ak_disabled_session_key"
	disabledKeyHash := sha256.Sum256([]byte(disabledKey))
	disabledKeyID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.api_keys (id, name, key_prefix, secret_hash, issuer, subject, principal_type)
		VALUES ($1, 'disabled-key', 'lve_ak_disabled', $2, $3, 'disabled-session-user', 'user')`, disabledKeyID, disabledKeyHash[:], issuer); err != nil {
		t.Fatalf("insert disabled API key: %v", err)
	}
	if _, err := catalogStore.AuthenticateAPIKey(ctx, disabledKey); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("disabled API key auth err = %v, want ErrNotFound", err)
	}

	// Verify OVN reconciliation store queries and generation advancement.
	ovnNets, err := catalogStore.ListNetworksToReconcile(ctx)
	if err != nil || len(ovnNets) == 0 {
		t.Fatalf("ListNetworksToReconcile = %d err=%v", len(ovnNets), err)
	}
	for _, n := range ovnNets {
		if err := catalogStore.MarkNetworkReconciled(ctx, n.ID, n.Generation, false); err != nil {
			t.Fatal(err)
		}
	}
	ovnPorts, err := catalogStore.ListPortsToReconcile(ctx)
	if err != nil || len(ovnPorts) == 0 {
		t.Fatalf("ListPortsToReconcile = %d err=%v", len(ovnPorts), err)
	}
	for _, p := range ovnPorts {
		if err := catalogStore.MarkPortReconciled(ctx, p.ID, p.Generation, false); err != nil {
			t.Fatal(err)
		}
	}
	ovnSGs, err := catalogStore.ListSecurityGroupsToReconcile(ctx)
	if err != nil || len(ovnSGs) == 0 {
		t.Fatalf("ListSecurityGroupsToReconcile = %d err=%v", len(ovnSGs), err)
	}
	for _, sg := range ovnSGs {
		if err := catalogStore.MarkSecurityGroupReconciled(ctx, sg.ID, sg.Generation, false); err != nil {
			t.Fatal(err)
		}
	}

	// Verify OVN DHCP/RA reconciliation state and IPv6/dual-stack VM port auto-allocation.
	dualOffer, err := catalogStore.CreateNetworkOffering(ctx, catalog.NetworkOfferingSpec{
		Name: "dual-dhcp-ra", Topology: "routed",
		IPv4Enabled: true, IPv6Enabled: true,
		DHCP4Enabled: true, DHCP6Enabled: true, RAEnabled: true,
	})
	if err != nil {
		t.Fatal("CreateNetworkOffering dual-dhcp-ra:", err)
	}
	dualVPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: projectID, ZoneID: zone.ID, Name: "dual-dhcp-vpc", CIDR: "10.91.0.0/16",
	})
	if err != nil {
		t.Fatal("CreateVPC dual-dhcp-vpc:", err)
	}
	dualNetID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	dualNet, err := networkStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: dualNetID, ProjectID: projectID, ZoneID: zone.ID, OfferingID: dualOffer.ID, VPCID: dualVPC.ID,
		Name: "dual-dhcp-net", IPv4CIDR: "10.91.0.0/24", IPv4Gateway: "10.91.0.1",
		IPv6Prefix: "2001:db8:91::/64", IPv6Gateway: "2001:db8:91::1",
	})
	if err != nil {
		t.Fatal("CreateNetwork dual-dhcp-net:", err)
	}
	dualVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, projectID, catalog.VMCreateSpec{
		Name: "dual-vm", TemplateID: vmTemplateID, OfferingID: vmOfferingID,
		NetworkID: dualNet.ID, IdempotencyKey: "dual-vm-key-1",
	})
	if err != nil {
		t.Fatal("CreateVM dual-vm:", err)
	}
	var dualNetCfg string
	if err := pool.QueryRow(ctx, `SELECT cloud_init_network_config FROM latticeve.virtual_machines WHERE id = $1`, dualVM.ID).Scan(&dualNetCfg); err != nil {
		t.Fatal("query dual-vm cloud_init_network_config:", err)
	}
	if !strings.Contains(dualNetCfg, "10.91.0.2/24") ||
		!strings.Contains(dualNetCfg, "2001:db8:91::2/64") ||
		!strings.Contains(dualNetCfg, "via: 2001:db8:91::1") {
		t.Fatalf("unexpected dual-stack CloudInitNetworkConfig: %s", dualNetCfg)
	}

	slaacOffer, err := catalogStore.CreateNetworkOffering(ctx, catalog.NetworkOfferingSpec{
		Name: "v6-slaac-only", Topology: "routed",
		IPv4Enabled: false, IPv6Enabled: true,
		DHCP4Enabled: false, DHCP6Enabled: false, RAEnabled: true,
	})
	if err != nil {
		t.Fatal("CreateNetworkOffering v6-slaac-only:", err)
	}
	slaacNetID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	slaacNet, err := networkStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: slaacNetID, ProjectID: projectID, ZoneID: zone.ID, OfferingID: slaacOffer.ID, VPCID: dualVPC.ID,
		Name: "slaac-net", IPv6Prefix: "2001:db8:92::/64", IPv6Gateway: "2001:db8:92::1",
	})
	if err != nil {
		t.Fatal("CreateNetwork slaac-net:", err)
	}
	slaacVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, projectID, catalog.VMCreateSpec{
		Name: "slaac-vm", TemplateID: vmTemplateID, OfferingID: vmOfferingID,
		NetworkID: slaacNet.ID, IdempotencyKey: "slaac-vm-key-1",
	})
	if err != nil {
		t.Fatal("CreateVM slaac-vm:", err)
	}
	var slaacNetCfg string
	if err := pool.QueryRow(ctx, `SELECT cloud_init_network_config FROM latticeve.virtual_machines WHERE id = $1`, slaacVM.ID).Scan(&slaacNetCfg); err != nil {
		t.Fatal("query slaac-vm cloud_init_network_config:", err)
	}
	var slaacPortID, slaacMAC string
	if err := pool.QueryRow(ctx, `SELECT id::text, mac_address::text FROM latticeve.network_ports WHERE owner_type = 'vm' AND owner_id = $1`, slaacVM.ID).
		Scan(&slaacPortID, &slaacMAC); err != nil {
		t.Fatal("query slaac port:", err)
	}
	wantEUI, err := ovn.EUI64IPv6("2001:db8:92::/64", slaacMAC)
	if err != nil {
		t.Fatal("EUI64IPv6:", err)
	}
	if !strings.Contains(slaacNetCfg, wantEUI+"/64") {
		t.Fatalf("SLAAC VM CloudInitNetworkConfig missing EUI-64 %s: %s", wantEUI, slaacNetCfg)
	}

	ovnNets2, err := catalogStore.ListNetworksToReconcile(ctx)
	if err != nil {
		t.Fatal("ListNetworksToReconcile(2):", err)
	}
	var sawDualNet, sawSLAACNet bool
	for _, n := range ovnNets2 {
		if n.ID == dualNet.ID {
			sawDualNet = true
			if !n.DHCP4Enabled || !n.DHCP6Enabled || !n.RAEnabled {
				t.Fatalf("dualNet OVN flags = (%v,%v,%v), want all true", n.DHCP4Enabled, n.DHCP6Enabled, n.RAEnabled)
			}
		}
		if n.ID == slaacNet.ID {
			sawSLAACNet = true
			if n.DHCP4Enabled || n.DHCP6Enabled || !n.RAEnabled {
				t.Fatalf("slaacNet OVN flags = (%v,%v,%v), want (false,false,true)", n.DHCP4Enabled, n.DHCP6Enabled, n.RAEnabled)
			}
		}
	}
	if !sawDualNet || !sawSLAACNet {
		t.Fatalf("missing new networks in ListNetworksToReconcile: dual=%v slaac=%v", sawDualNet, sawSLAACNet)
	}
	ovnPorts2, err := catalogStore.ListPortsToReconcile(ctx)
	if err != nil {
		t.Fatal("ListPortsToReconcile(2):", err)
	}
	var sawSLAACPort bool
	for _, p := range ovnPorts2 {
		if p.ID == slaacPortID {
			sawSLAACPort = true
			if p.DHCP4Enabled || p.DHCP6Enabled || !p.RAEnabled || p.IPv6Prefix != "2001:db8:92::/64" {
				t.Fatalf("slaacPort OVN fields = %#v", p)
			}
		}
	}
	if !sawSLAACPort {
		t.Fatalf("missing slaac port %s in ListPortsToReconcile", slaacPortID)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded', updated_at = clock_timestamp() WHERE resource_id IN ($1, $2)`, dualVM.ID, slaacVM.ID); err != nil {
		t.Fatal("complete dual/slaac VM jobs:", err)
	}

	// Verify controller leader election leases.
	tokA, okA, err := catalogStore.AcquireOrRenewLease(ctx, "controller-loops", "ctrl-a", 10*time.Second)
	if err != nil || !okA || tokA != 1 {
		t.Fatalf("ctrl-a lease = (%d, %t, %v)", tokA, okA, err)
	}
	if _, okB, err := catalogStore.AcquireOrRenewLease(ctx, "controller-loops", "ctrl-b", 10*time.Second); err != nil || okB {
		t.Fatalf("ctrl-b acquired active lease: ok=%t err=%v", okB, err)
	}
	if err := catalogStore.ReleaseLease(ctx, "controller-loops", "ctrl-a"); err != nil {
		t.Fatal(err)
	}
	tokB, okB, err := catalogStore.AcquireOrRenewLease(ctx, "controller-loops", "ctrl-b", 10*time.Second)
	if err != nil || !okB || tokB != tokA+1 {
		t.Fatalf("ctrl-b takeover after release = (%d, %t, %v), want token %d", tokB, okB, err, tokA+1)
	}

	// Verify in-place host-agent CA rotation lifecycle.
	if err := SyncActiveHostAgentCA(ctx, pool, []byte("-----BEGIN CERTIFICATE-----\nACTIVE\n-----END CERTIFICATE-----\n"), agentCAFingerprint[:], time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal("SyncActiveHostAgentCA:", err)
	}
	newCAFP := sha256.Sum256([]byte("new-ca-der"))
	if _, err := catalogStore.StageAgentCA(ctx, []byte("-----BEGIN CERTIFICATE-----\nSTAGED\n-----END CERTIFICATE-----\n"), newCAFP[:], time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal("StageAgentCA:", err)
	}
	bundle, err := catalogStore.TrustedAgentCABundle(ctx)
	if err != nil || !strings.Contains(bundle.BundlePEM, "ACTIVE") || !strings.Contains(bundle.BundlePEM, "STAGED") {
		t.Fatalf("TrustedAgentCABundle = %#v err=%v", bundle, err)
	}
	if _, err := catalogStore.PromoteAgentCA(ctx, newCAFP[:]); err != nil {
		t.Fatal("PromoteAgentCA:", err)
	}
	// Renew the host certificate under the newly promoted active CA before
	// retiring the old CA so we verify retirement revokes only old-CA certs.
	postRotationFP := sha256.Sum256([]byte("post-ca-rotation-host-cert"))
	if err := catalogStore.RegisterRenewedHostCertificate(ctx, host.ID, renewedFingerprint[:], postRotationFP[:], "serial-post-rot", time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal("RegisterRenewedHostCertificate under new CA:", err)
	}
	if _, err := catalogStore.RetireAgentCA(ctx, newCAFP[:]); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("retiring active CA err = %v, want ErrConflict", err)
	}
	if retired, err := catalogStore.RetireAgentCA(ctx, agentCAFingerprint[:]); err != nil || retired.State != "retired" {
		t.Fatalf("RetireAgentCA = %#v err=%v", retired, err)
	}
	if err := catalogStore.VerifyHostCertificate(ctx, host.ID, renewedFingerprint[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("old-CA host cert should be revoked on CA retirement, got err=%v", err)
	}
	if err := catalogStore.VerifyHostCertificate(ctx, host.ID, postRotationFP[:]); err != nil {
		t.Fatalf("new-CA host cert should remain valid after old CA retirement, got err=%v", err)
	}
	renewedFingerprint = postRotationFP

	// Verify official K3s image catalog upsert and automatic template resolution.
	officialSpec := func(version, name, artifact string) catalog.OfficialK3sTemplateSpec {
		return catalog.OfficialK3sTemplateSpec{
			Name:               name,
			ImageRef:           "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/k3s-" + strings.ReplaceAll(version, "+", "-") + "/" + artifact,
			OSType:             "almalinux-10-k3s",
			Format:             "firecracker_ext4",
			MinimumCPUs:        2,
			MinimumMemoryBytes: 1 << 30,
			SourceURL:          "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/k3s-" + strings.ReplaceAll(version, "+", "-") + "/" + artifact,
			SourceSHA256:       strings.Repeat("a", 64),
			K3sVersion:         version,
			KernelVersion:      "6.1.155",
			KernelURL:          "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/kernel-v6.1.155/vmlinux-6.1.155-k8s",
			KernelSHA256:       strings.Repeat("b", 64),
			CiliumVersion:      "1.20.6",
		}
	}
	officialRawDigest := sha256.Sum256([]byte("official k3s rootfs fixture"))
	const officialRawBytes = 16 << 20
	makeOfficialReady := func(tpl catalog.Template) catalog.Template {
		t.Helper()
		if err := catalogStore.RecordVerifiedRawTemplate(ctx, tpl.ID, officialRawBytes, officialRawDigest, tpl.SourceURL, tpl.SourceSHA256); err != nil {
			t.Fatalf("record official template %s ready: %v", tpl.Name, err)
		}
		return tpl
	}
	official134, err := catalogStore.UpsertOfficialK3sTemplate(ctx, officialSpec("v1.31.4+k3s1", "official-k3s-v1.31.4", "almalinux10-k3s-v1.31.4-k3s1-amd64.ext4"))
	if err != nil || !official134.OfficialK3s || official134.State != "preparing" || official134.Architecture != "amd64" {
		t.Fatalf("UpsertOfficialK3sTemplate v1.31.4 = %#v err=%v", official134, err)
	}
	official134 = makeOfficialReady(official134)
	// Same K3s version can coexist for arm64 alongside amd64.
	armSpec134 := officialSpec("v1.31.4+k3s1", "official-k3s-v1.31.4-arm64", "almalinux10-k3s-v1.31.4-k3s1-arm64.ext4")
	armSpec134.Architecture = "arm64"
	armSpec134.OSType = "linux"
	official134Arm, err := catalogStore.UpsertOfficialK3sTemplate(ctx, armSpec134)
	if err != nil || !official134Arm.OfficialK3s || official134Arm.Architecture != "arm64" || official134Arm.ID == official134.ID {
		t.Fatalf("UpsertOfficialK3sTemplate arm64 v1.31.4 = %#v err=%v", official134Arm, err)
	}
	official134Arm = makeOfficialReady(official134Arm)
	// Verify an arm64 VM is NOT claimed by an amd64 host.
	armVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, projectID, catalog.VMCreateSpec{
		Name:           "arm64-sched-test",
		TemplateID:     official134Arm.ID,
		OfferingID:     vmOfferingID,
		IdempotencyKey: "arm64-sched-test-1",
	})
	if err != nil {
		t.Fatalf("CreateVM arm64: %v", err)
	}
	if claimedTask, ok, err := catalogStore.ClaimHostVMTask(ctx, host.ID, renewedFingerprint[:], time.Minute); err != nil {
		t.Fatalf("ClaimHostVMTask amd64 host for arm64 VM: %v", err)
	} else if ok && claimedTask.VMID == armVM.ID {
		t.Fatalf("amd64 host unexpectedly claimed arm64 VM %s", armVM.ID)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.jobs WHERE resource_id = $1`, armVM.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.virtual_machines WHERE id = $1`, armVM.ID); err != nil {
		t.Fatal(err)
	}
	official134Again, err := catalogStore.UpsertOfficialK3sTemplate(ctx, officialSpec("v1.31.4+k3s1", "official-k3s-v1.31.4", "almalinux10-k3s-v1.31.4-k3s1-amd64.ext4"))
	if err != nil || official134Again.State != "ready" || official134Again.RawSizeBytes != officialRawBytes || official134Again.ID != official134.ID {
		t.Fatalf("idempotent official upsert = %#v err=%v", official134Again, err)
	}
	official135, err := catalogStore.UpsertOfficialK3sTemplate(ctx, officialSpec("v1.31.5+k3s1", "official-k3s-v1.31.5", "almalinux10-k3s-v1.31.5-k3s1-amd64.ext4"))
	if err != nil {
		t.Fatalf("UpsertOfficialK3sTemplate v1.31.5: %v", err)
	}
	official135 = makeOfficialReady(official135)
	official136, err := catalogStore.UpsertOfficialK3sTemplate(ctx, officialSpec("v1.31.6+k3s1", "official-k3s-v1.31.6", "almalinux10-k3s-v1.31.6-k3s1-amd64.ext4"))
	if err != nil {
		t.Fatalf("UpsertOfficialK3sTemplate v1.31.6: %v", err)
	}
	official136 = makeOfficialReady(official136)
	if _, err := pool.Exec(ctx, `UPDATE latticeve.templates SET state = 'error', import_error = 'download failed' WHERE id = $1`, official136.ID); err != nil {
		t.Fatal(err)
	}
	official136Retry, err := catalogStore.UpsertOfficialK3sTemplate(ctx, officialSpec("v1.31.6+k3s1", "official-k3s-v1.31.6", "almalinux10-k3s-v1.31.6-k3s1-amd64.ext4"))
	if err != nil || official136Retry.State != "preparing" || official136Retry.RawSizeBytes != 0 {
		t.Fatalf("failed official import retry = %#v err=%v", official136Retry, err)
	}
	official136 = makeOfficialReady(official136Retry)
	official136Spec := officialSpec("v1.31.6+k3s1", "official-k3s-v1.31.6", "almalinux10-k3s-v1.31.6-k3s1-amd64.ext4")
	official136Spec.SourceURL = "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/k3s-v1.31.6-k3s1/almalinux10-k3s-v1.31.6-k3s1-amd64-v2.ext4"
	official136Spec.ImageRef = official136Spec.SourceURL
	official136Spec.SourceSHA256 = strings.Repeat("c", 64)
	official136Updated, err := catalogStore.UpsertOfficialK3sTemplate(ctx, official136Spec)
	if err != nil || official136Updated.State != "preparing" || official136Updated.RawSizeBytes != 0 || official136Updated.ID != official136.ID {
		t.Fatalf("updated official Source reset = %#v err=%v", official136Updated, err)
	}
	official136 = makeOfficialReady(official136Updated)
	// Missing official images are rejected on create.
	if _, _, err := catalogStore.CreateK3sCluster(ctx, adminIdentity, catalog.K3sClusterCreateSpec{
		ProjectID:              projectID,
		NetworkID:              networkID,
		Name:                   "k3s-missing-image",
		K3sVersion:             "v1.31.9+k3s1",
		ControlPlaneOfferingID: vmOfferingID,
		WorkerOfferingID:       vmOfferingID,
		ControlPlaneCount:      1,
	}); !errors.Is(err, catalog.ErrK3sImageUnavailable) {
		t.Fatalf("CreateK3sCluster missing official image err = %v, want ErrK3sImageUnavailable", err)
	}
	if _, _, err := catalogStore.CreateK3sCluster(ctx, adminIdentity, catalog.K3sClusterCreateSpec{
		ProjectID:              projectID,
		NetworkID:              networkID,
		Name:                   "k3s-template-mismatch",
		K3sVersion:             "v1.31.4+k3s1",
		TemplateID:             official135.ID,
		ControlPlaneOfferingID: vmOfferingID,
		WorkerOfferingID:       vmOfferingID,
		ControlPlaneCount:      1,
	}); !errors.Is(err, catalog.ErrTemplateVersionMismatch) {
		t.Fatalf("CreateK3sCluster mismatched official template err = %v, want ErrTemplateVersionMismatch", err)
	}

	// Verify k3s cluster creation, node provisioning, scaling, and deletion.
	cluster, joinTok, err := catalogStore.CreateK3sCluster(ctx, adminIdentity, catalog.K3sClusterCreateSpec{
		ProjectID:              projectID,
		NetworkID:              networkID,
		Name:                   "k3s-dev",
		K3sVersion:             "v1.31.4+k3s1",
		ControlPlaneOfferingID: vmOfferingID,
		WorkerOfferingID:       vmOfferingID,
		ControlPlaneCount:      1,
		WorkerCount:            1,
	})
	if err != nil || joinTok == "" || cluster.State != "creating" || cluster.TemplateID != official134.ID || cluster.Runtime != "firecracker" {
		t.Fatalf("CreateK3sCluster = %#v token=%t err=%v", cluster, joinTok != "", err)
	}
	sNode, err := catalogStore.ProvisionK3sNode(ctx, cluster.ID, "server", 0)
	if err != nil || sNode.NodeIP == "" || sNode.VMID == "" {
		t.Fatalf("ProvisionK3sNode server = %#v err=%v", sNode, err)
	}
	aNode, err := catalogStore.ProvisionK3sNode(ctx, cluster.ID, "agent", 0)
	if err != nil || aNode.NodeIP == "" || aNode.VMID == "" {
		t.Fatalf("ProvisionK3sNode agent = %#v err=%v", aNode, err)
	}
	vmsWithK3s, err := catalogStore.ListVMs(ctx, projectID)
	if err != nil {
		t.Fatalf("ListVMs with k3s nodes: %v", err)
	}
	var sawServer, sawAgent bool
	for _, v := range vmsWithK3s {
		switch v.ID {
		case sNode.VMID:
			sawServer = true
			if v.K3sClusterID != cluster.ID || v.K3sClusterName != "k3s-dev" {
				t.Fatalf("server VM k3s ownership = (%q, %q), want (%q, %q)", v.K3sClusterID, v.K3sClusterName, cluster.ID, "k3s-dev")
			}
		case aNode.VMID:
			sawAgent = true
			if v.K3sClusterID != cluster.ID || v.K3sClusterName != "k3s-dev" {
				t.Fatalf("agent VM k3s ownership = (%q, %q), want (%q, %q)", v.K3sClusterID, v.K3sClusterName, cluster.ID, "k3s-dev")
			}
		default:
			if v.K3sClusterID != "" || v.K3sClusterName != "" {
				t.Fatalf("non-k3s VM %s unexpectedly had k3s ownership (%q, %q)", v.ID, v.K3sClusterID, v.K3sClusterName)
			}
		}
	}
	if !sawServer || !sawAgent {
		t.Fatalf("ListVMs missing k3s node VMs: sawServer=%t sawAgent=%t", sawServer, sawAgent)
	}
	upgraded, err := catalogStore.ScaleOrUpgradeK3sCluster(ctx, adminIdentity, projectID, cluster.ID, catalog.K3sClusterScaleSpec{K3sVersion: "v1.31.5+k3s1"})
	if err != nil || upgraded.TemplateID != official135.ID || upgraded.State != "upgrading" {
		t.Fatalf("ScaleOrUpgradeK3sCluster = %#v err=%v", upgraded, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_clusters SET state = 'ready', auto_upgrade_enabled = true WHERE id = $1`, cluster.ID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.ApplyK3sAutoUpgrade(ctx, cluster.ID, "v1.31.4+k3s1", "v1.31.5+k3s1", "channel patch"); err != nil {
		t.Fatalf("ApplyK3sAutoUpgrade stale expectedVersion: %v", err)
	}
	var autoVer, autoState, autoTemplate string
	if err := pool.QueryRow(ctx, `SELECT k3s_version, state, template_id::text FROM latticeve.k3s_clusters WHERE id = $1`, cluster.ID).Scan(&autoVer, &autoState, &autoTemplate); err != nil {
		t.Fatal(err)
	}
	if autoVer != "v1.31.5+k3s1" || autoState != "ready" || autoTemplate != official135.ID {
		t.Fatalf("stale ApplyK3sAutoUpgrade mutated cluster: ver=%s state=%s template=%s", autoVer, autoState, autoTemplate)
	}
	if err := catalogStore.ApplyK3sAutoUpgrade(ctx, cluster.ID, "v1.31.5+k3s1", "v1.31.7+k3s1", "channel patch"); err != nil {
		t.Fatalf("ApplyK3sAutoUpgrade without target image: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT k3s_version, state, template_id::text FROM latticeve.k3s_clusters WHERE id = $1`, cluster.ID).Scan(&autoVer, &autoState, &autoTemplate); err != nil {
		t.Fatal(err)
	}
	if autoVer != "v1.31.5+k3s1" || autoState != "ready" || autoTemplate != official135.ID {
		t.Fatalf("ApplyK3sAutoUpgrade without target image mutated cluster: ver=%s state=%s template=%s", autoVer, autoState, autoTemplate)
	}
	if err := catalogStore.ApplyK3sAutoUpgrade(ctx, cluster.ID, "v1.31.5+k3s1", "v1.31.6+k3s1", "channel patch"); err != nil {
		t.Fatalf("ApplyK3sAutoUpgrade matching expectedVersion: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT k3s_version, state, template_id::text FROM latticeve.k3s_clusters WHERE id = $1`, cluster.ID).Scan(&autoVer, &autoState, &autoTemplate); err != nil {
		t.Fatal(err)
	}
	if autoVer != "v1.31.6+k3s1" || autoState != "upgrading" || autoTemplate != official136.ID {
		t.Fatalf("ApplyK3sAutoUpgrade = (%s, %s, %s), want (v1.31.6+k3s1, upgrading, %s)", autoVer, autoState, autoTemplate, official136.ID)
	}

	// Verify K3s Day-2 OVN LoadBalancer sync (shared VIP across ports + standalone network reconciliation + prune)
	// and etcd snapshot lifecycle.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_clusters SET state = 'ready' WHERE id = $1`, cluster.ID); err != nil {
		t.Fatal(err)
	}
	lbHTTP, err := catalogStore.SyncK3sClusterLoadBalancerPort(ctx, cluster.ID, "default", "web", "http", "tcp", 80, []catalog.LoadBalancerBackend{{IP: "10.0.0.20", Port: 30080}})
	if err != nil {
		t.Fatalf("SyncK3sClusterLoadBalancerPort http: %v", err)
	}
	lbHTTPS, err := catalogStore.SyncK3sClusterLoadBalancerPort(ctx, cluster.ID, "default", "web", "https", "tcp", 443, []catalog.LoadBalancerBackend{{IP: "10.0.0.20", Port: 30443}})
	if err != nil {
		t.Fatalf("SyncK3sClusterLoadBalancerPort https: %v", err)
	}
	if lbHTTP.VIP == "" || lbHTTP.VIP != lbHTTPS.VIP {
		t.Fatalf("multi-port K3s LB VIP mismatch: http=%q https=%q", lbHTTP.VIP, lbHTTPS.VIP)
	}
	lbUpdated, err := catalogStore.SyncK3sClusterLoadBalancerPort(ctx, cluster.ID, "default", "web", "http", "tcp", 80, []catalog.LoadBalancerBackend{{IP: "10.0.0.21", Port: 30080}})
	if err != nil || lbUpdated.DesiredGeneration != lbHTTP.DesiredGeneration+1 {
		t.Fatalf("SyncK3sClusterLoadBalancerPort backend update: gen=%d want %d err=%v", lbUpdated.DesiredGeneration, lbHTTP.DesiredGeneration+1, err)
	}
	ovnLBs, err := catalogStore.ListLoadBalancersToReconcile(ctx)
	if err != nil || len(ovnLBs) == 0 {
		t.Fatalf("ListLoadBalancersToReconcile: len=%d err=%v", len(ovnLBs), err)
	}
	if err := catalogStore.PruneK3sClusterLoadBalancers(ctx, cluster.ID, []string{lbHTTP.ID}); err != nil {
		t.Fatalf("PruneK3sClusterLoadBalancers: %v", err)
	}
	remainingLBs, err := catalogStore.ListK3sLoadBalancers(ctx, projectID, cluster.ID)
	if err != nil || len(remainingLBs) != 1 || remainingLBs[0].ID != lbHTTP.ID {
		t.Fatalf("ListK3sLoadBalancers after prune = %#v, err=%v", remainingLBs, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'stopped', host_id = $2, storage_pool_id = $3, root_disk_id = coalesce(root_disk_id, gen_random_uuid()) WHERE id = $1`, sNode.VMID, host.ID, execPool.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded' WHERE status IN ('queued','running')`); err != nil {
		t.Fatal(err)
	}
	etcdSnap, err := catalogStore.CreateK3sEtcdSnapshot(ctx, adminIdentity, projectID, cluster.ID, catalog.K3sEtcdSnapshotCreateSpec{
		Name:        "pre-day2",
		Description: "integration test snapshot",
	})
	if err != nil {
		t.Fatalf("CreateK3sEtcdSnapshot: %v", err)
	}
	completeStorageTask("vm_snapshot_create")
	etcdList, err := catalogStore.ListK3sEtcdSnapshots(ctx, projectID, cluster.ID)
	if err != nil || len(etcdList) != 1 || etcdList[0].ID != etcdSnap.ID || etcdList[0].State != "ready" {
		t.Fatalf("ListK3sEtcdSnapshots = %#v, err=%v", etcdList, err)
	}
	if err := catalogStore.DeleteK3sEtcdSnapshot(ctx, adminIdentity, projectID, cluster.ID, etcdSnap.ID); err != nil {
		t.Fatalf("DeleteK3sEtcdSnapshot: %v", err)
	}
	completeStorageTask("vm_snapshot_delete")

	if _, err := catalogStore.DeleteK3sCluster(ctx, adminIdentity, projectID, cluster.ID); err != nil {
		t.Fatalf("DeleteK3sCluster: %v", err)
	}

	// Verify non-official libvirt clusters can upgrade without explicit template_id,
	// while custom non-official Firecracker clusters require explicit template_id.
	lvCluster, _, err := catalogStore.CreateK3sCluster(ctx, adminIdentity, catalog.K3sClusterCreateSpec{
		ProjectID:              projectID,
		NetworkID:              networkID,
		Name:                   "k3s-libvirt-upgrade",
		K3sVersion:             "v1.31.4+k3s1",
		TemplateID:             vmTemplateID,
		ControlPlaneOfferingID: vmOfferingID,
		WorkerOfferingID:       vmOfferingID,
		ControlPlaneCount:      1,
	})
	if err != nil {
		t.Fatalf("CreateK3sCluster libvirt: %v", err)
	}
	lvUpgraded, err := catalogStore.ScaleOrUpgradeK3sCluster(ctx, adminIdentity, projectID, lvCluster.ID, catalog.K3sClusterScaleSpec{K3sVersion: "v1.31.5+k3s1"})
	if err != nil || lvUpgraded.TemplateID != vmTemplateID || lvUpgraded.State != "upgrading" {
		t.Fatalf("ScaleOrUpgradeK3sCluster libvirt = %#v err=%v", lvUpgraded, err)
	}
	if _, err := catalogStore.DeleteK3sCluster(ctx, adminIdentity, projectID, lvCluster.ID); err != nil {
		t.Fatalf("DeleteK3sCluster libvirt: %v", err)
	}

	customFCTplID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.templates
		(id, project_id, name, image_ref, os_type, format, minimum_cpus, minimum_memory_bytes, state)
		VALUES ($1, $2, 'k3s-custom-fc-tpl', 'custom-fc-image', 'linux', 'firecracker_ext4', 1, 536870912, 'ready')`,
		customFCTplID, projectID); err != nil {
		t.Fatal(err)
	}
	customFCCluster, _, err := catalogStore.CreateK3sCluster(ctx, adminIdentity, catalog.K3sClusterCreateSpec{
		ProjectID:              projectID,
		NetworkID:              networkID,
		Name:                   "k3s-custom-fc",
		K3sVersion:             "v1.31.4+k3s1",
		TemplateID:             customFCTplID,
		ControlPlaneOfferingID: vmOfferingID,
		WorkerOfferingID:       vmOfferingID,
		ControlPlaneCount:      1,
	})
	if err != nil {
		t.Fatalf("CreateK3sCluster custom fc: %v", err)
	}
	if _, err := catalogStore.ScaleOrUpgradeK3sCluster(ctx, adminIdentity, projectID, customFCCluster.ID, catalog.K3sClusterScaleSpec{K3sVersion: "v1.31.5+k3s1"}); !errors.Is(err, catalog.ErrK3sImageUnavailable) {
		t.Fatalf("ScaleOrUpgradeK3sCluster custom fc err = %v, want ErrK3sImageUnavailable", err)
	}
	if _, err := catalogStore.DeleteK3sCluster(ctx, adminIdentity, projectID, customFCCluster.ID); err != nil {
		t.Fatalf("DeleteK3sCluster custom fc: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.k3s_clusters WHERE id IN ($1, $2)`, lvCluster.ID, customFCCluster.ID); err != nil {
		t.Fatal(err)
	}

	// Verify deleting a running VM and an error VM with observed_generation > 0,
	// plus deleting a K3s node whose VM failed after initial creation.
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.jobs WHERE resource_id = $1`, aNode.VMID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running', observed_generation = desired_generation WHERE id = $1`, aNode.VMID); err != nil {
		t.Fatal(err)
	}
	if runningDel, _, err := vmCatalog.QueueVMAction(ctx, adminIdentity, projectID, aNode.VMID, "delete", "vm-delete-running"); err != nil || runningDel.State != "deleting" {
		t.Fatalf("delete running VM: %#v err=%v", runningDel, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.jobs WHERE resource_id = $1`, sNode.VMID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'error', observed_generation = 1, desired_generation = 2, host_id = $2 WHERE id = $1`, sNode.VMID, host.ID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.DeleteK3sNode(ctx, sNode.ID); err != nil {
		t.Fatalf("DeleteK3sNode on error VM: %v", err)
	}
	var sNodeState, sVMState string
	if err := pool.QueryRow(ctx, `SELECT n.state, vm.state FROM latticeve.k3s_nodes n JOIN latticeve.virtual_machines vm ON vm.id = n.vm_id WHERE n.id = $1`, sNode.ID).Scan(&sNodeState, &sVMState); err != nil {
		t.Fatal(err)
	}
	if sNodeState != "deleting" || sVMState != "deleting" {
		t.Fatalf("DeleteK3sNode state=(%s, %s), want (deleting, deleting)", sNodeState, sVMState)
	}
	if err := catalogStore.SyncK3sClusterState(ctx, cluster.ID); err != nil {
		t.Fatalf("SyncK3sClusterState while deleting: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.k3s_nodes WHERE id = $1`, sNode.ID).Scan(&sNodeState); err != nil {
		t.Fatal(err)
	}
	if sNodeState != "deleting" {
		t.Fatalf("SyncK3sClusterState flipped deleting node to %q", sNodeState)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id = $1`, sNode.VMID).Scan(&sVMState); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.jobs WHERE resource_id = $1`, sNode.VMID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'error', observed_generation = 1, desired_generation = 2, host_id = $2 WHERE id = $1`, sNode.VMID, host.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.jobs WHERE resource_id = $1`, sNode.VMID); err != nil {
		t.Fatal(err)
	}
	if errDel, _, err := vmCatalog.QueueVMAction(ctx, adminIdentity, projectID, sNode.VMID, "delete", "vm-delete-error-observed"); err != nil || errDel.State != "deleting" {
		t.Fatalf("delete error VM with observed_generation > 0: %#v err=%v", errDel, err)
	}

	// Verify 1-hour deleted visibility window on ListVMs and ListK3sClusters.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'deleted', observed_generation = desired_generation, updated_at = clock_timestamp() WHERE id = $1`, aNode.VMID); err != nil {
		t.Fatal(err)
	}
	recentVMs, err := vmCatalog.ListVMs(ctx, projectID)
	if err != nil {
		t.Fatalf("ListVMs recent deleted: %v", err)
	}
	foundRecentVM := false
	for _, item := range recentVMs {
		if item.ID == aNode.VMID {
			foundRecentVM = true
			break
		}
	}
	if !foundRecentVM {
		t.Fatalf("expected recently deleted VM %s within 1h window", aNode.VMID)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET updated_at = clock_timestamp() - interval '2 hours' WHERE id = $1`, aNode.VMID); err != nil {
		t.Fatal(err)
	}
	agedVMs, err := vmCatalog.ListVMs(ctx, projectID)
	if err != nil {
		t.Fatalf("ListVMs aged deleted: %v", err)
	}
	for _, item := range agedVMs {
		if item.ID == aNode.VMID {
			t.Fatalf("expected aged deleted VM %s (>1h) to be hidden by default", aNode.VMID)
		}
	}
	allVMs, err := vmCatalog.ListVMs(catalog.WithIncludeDeleted(ctx, true), projectID)
	if err != nil {
		t.Fatalf("ListVMs include_deleted: %v", err)
	}
	foundAllVM := false
	for _, item := range allVMs {
		if item.ID == aNode.VMID {
			foundAllVM = true
			break
		}
	}
	if !foundAllVM {
		t.Fatalf("expected deleted VM %s when IncludeDeleted is set", aNode.VMID)
	}

	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_clusters SET state = 'deleted', updated_at = clock_timestamp() WHERE id = $1`, cluster.ID); err != nil {
		t.Fatal(err)
	}
	recentClusters, err := catalogStore.ListK3sClusters(ctx, projectID)
	if err != nil {
		t.Fatalf("ListK3sClusters recent deleted: %v", err)
	}
	if len(recentClusters) == 0 || recentClusters[0].ID != cluster.ID {
		t.Fatalf("expected recently deleted K3s cluster %s within 1h window, got %#v", cluster.ID, recentClusters)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_clusters SET updated_at = clock_timestamp() - interval '2 hours' WHERE id = $1`, cluster.ID); err != nil {
		t.Fatal(err)
	}
	agedClusters, err := catalogStore.ListK3sClusters(ctx, projectID)
	if err != nil {
		t.Fatalf("ListK3sClusters aged deleted: %v", err)
	}
	if len(agedClusters) != 0 {
		t.Fatalf("expected aged deleted K3s cluster to be hidden, got %#v", agedClusters)
	}
	allClusters, err := catalogStore.ListK3sClusters(catalog.WithIncludeDeleted(ctx, true), projectID)
	if err != nil {
		t.Fatalf("ListK3sClusters include_deleted: %v", err)
	}
	if len(allClusters) == 0 {
		t.Fatal("expected deleted K3s cluster when IncludeDeleted is set")
	}

	// Verify SMTP settings persistence, secret encryption/preservation/clearing.
	defSMTP, err := catalogStore.GetSMTPSettings(ctx)
	if err != nil || defSMTP.Enabled || defSMTP.Port != 587 || defSMTP.TLSMode != "starttls" {
		t.Fatalf("GetSMTPSettings default = %#v err=%v", defSMTP, err)
	}
	pw := "smtp-secret-pw"
	savedSMTP, err := catalogStore.UpsertSMTPSettings(ctx, catalog.SMTPSettingsUpdateSpec{
		Enabled:          true,
		Host:             "smtp.example.com",
		Port:             587,
		TLSMode:          "starttls",
		Username:         "mailer",
		Password:         &pw,
		FromAddress:      "noreply@example.com",
		FromName:         "LatticeVE",
		NotifyInvites:    true,
		NotifyAlerts:     true,
		AlertRecipients:  []string{"ops@example.com", "OPS@example.com"},
		MinAlertSeverity: "warning",
	})
	if err != nil || !savedSMTP.HasPassword || len(savedSMTP.AlertRecipients) != 1 {
		t.Fatalf("UpsertSMTPSettings = %#v err=%v", savedSMTP, err)
	}
	preservedSMTP, err := catalogStore.UpsertSMTPSettings(ctx, catalog.SMTPSettingsUpdateSpec{
		Enabled:          true,
		Host:             "smtp.example.com",
		Port:             587,
		TLSMode:          "starttls",
		Username:         "mailer",
		Password:         nil,
		FromAddress:      "noreply@example.com",
		FromName:         "LatticeVE",
		NotifyInvites:    true,
		NotifyAlerts:     true,
		AlertRecipients:  []string{"ops@example.com"},
		MinAlertSeverity: "critical",
	})
	if err != nil || !preservedSMTP.HasPassword {
		t.Fatalf("UpsertSMTPSettings preserve password = %#v err=%v", preservedSMTP, err)
	}
	loadedSMTP, err := catalogStore.LoadSMTPConfig(ctx)
	if err != nil || loadedSMTP.Password != "smtp-secret-pw" || loadedSMTP.MinAlertSeverity != "critical" {
		t.Fatalf("LoadSMTPConfig = %#v err=%v", loadedSMTP, err)
	}
	emptyPW := ""
	clearedSMTP, err := catalogStore.UpsertSMTPSettings(ctx, catalog.SMTPSettingsUpdateSpec{
		Enabled:          false,
		Host:             "smtp.example.com",
		Port:             587,
		TLSMode:          "starttls",
		Username:         "mailer",
		Password:         &emptyPW,
		FromAddress:      "noreply@example.com",
		FromName:         "LatticeVE",
		NotifyInvites:    true,
		NotifyAlerts:     true,
		AlertRecipients:  []string{},
		MinAlertSeverity: "warning",
	})
	if err != nil || clearedSMTP.HasPassword {
		t.Fatalf("UpsertSMTPSettings clear password = %#v err=%v", clearedSMTP, err)
	}

	// Verify ListHostAssignedVMIDs, failoverDelay gating, and ReportK3sClusterHealth.
	assignedIDs, err := catalogStore.ListHostAssignedVMIDs(ctx, host.ID)
	if err != nil {
		t.Fatalf("ListHostAssignedVMIDs: %v", err)
	}
	_ = assignedIDs

	// Restore cluster to ready with api_endpoint + kubeconfig for health reporting test.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_clusters
		SET state = 'ready', api_endpoint = 'https://192.0.2.50:6443', kubeconfig_yaml = 'apiVersion: v1'
		WHERE id = $1`, cluster.ID); err != nil {
		t.Fatal(err)
	}
	healthList, err := catalogStore.ListK3sClustersForHealthCheck(ctx)
	if err != nil || len(healthList) == 0 {
		t.Fatalf("ListK3sClustersForHealthCheck = %#v err=%v", healthList, err)
	}
	var alertEmitted int
	catalogStore.SetOnAlert(func(catalog.Alert) { alertEmitted++ })
	if err := catalogStore.ReportK3sClusterHealth(ctx, cluster.ID, false, "etcd timeout"); err != nil {
		t.Fatalf("ReportK3sClusterHealth unhealthy: %v", err)
	}
	var degradedState string
	var openAlerts int
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.k3s_clusters WHERE id = $1`, cluster.ID).Scan(&degradedState); err != nil || degradedState != "degraded" {
		t.Fatalf("cluster state after unhealthy = %q err=%v", degradedState, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.alerts WHERE category='k3s' AND resource_id=$1 AND state='open'`, cluster.ID).Scan(&openAlerts); err != nil || openAlerts != 1 || alertEmitted != 1 {
		t.Fatalf("open k3s alerts=%d emitted=%d err=%v", openAlerts, alertEmitted, err)
	}
	if err := catalogStore.ReportK3sClusterHealth(ctx, cluster.ID, true, ""); err != nil {
		t.Fatalf("ReportK3sClusterHealth healthy: %v", err)
	}
	healthNodes, err := catalogStore.ListK3sNodes(ctx, cluster.ProjectID, cluster.ID)
	if err != nil || len(healthNodes) == 0 {
		t.Fatalf("ListK3sNodes for health reporting: %#v err=%v", healthNodes, err)
	}
	targetNodeID := healthNodes[0].ID
	if err := catalogStore.ReportK3sNodeHealth(ctx, cluster.ID, []k3s.NodeHealthUpdate{
		{NodeID: targetNodeID, HealthState: "unreachable", HealthReason: "Kubernetes API server /readyz check failed"},
	}); err != nil {
		t.Fatalf("ReportK3sNodeHealth: %v", err)
	}
	healthNodes, err = catalogStore.ListK3sNodes(ctx, cluster.ProjectID, cluster.ID)
	if err != nil {
		t.Fatalf("ListK3sNodes after ReportK3sNodeHealth: %v", err)
	}
	var checkedNode *catalog.K3sNode
	for i := range healthNodes {
		if healthNodes[i].ID == targetNodeID {
			checkedNode = &healthNodes[i]
			break
		}
	}
	if checkedNode == nil || checkedNode.HealthState != "unreachable" || checkedNode.HealthReason != "Kubernetes API server /readyz check failed" || checkedNode.HealthCheckedAt == nil {
		t.Fatalf("persisted node health mismatch: %#v", checkedNode)
	}

	// Track 4 Observability & Alerting: MetricsSnapshot, AlertWebhooks, and EnsureOpenAlert deduplication.
	metricsSnap, err := catalogStore.CollectMetricsSnapshot(ctx)
	if err != nil || len(metricsSnap.HostsByState) == 0 {
		t.Fatalf("CollectMetricsSnapshot: %#v err=%v", metricsSnap, err)
	}
	wh, err := catalogStore.CreateAlertWebhook(ctx, catalog.AlertWebhookSpec{
		Name:        "it-webhook",
		URL:         "https://hooks.example.test/latticeve",
		Secret:      "wh-secret-123",
		MinSeverity: "warning",
		Categories:  []string{"host", "quota", "k3s"},
	})
	if err != nil || !wh.HasSecret {
		t.Fatalf("CreateAlertWebhook: %#v err=%v", wh, err)
	}
	enabledWH, err := catalogStore.LoadEnabledAlertWebhooks(ctx)
	if err != nil || len(enabledWH) != 1 || enabledWH[0].Secret != "wh-secret-123" {
		t.Fatalf("LoadEnabledAlertWebhooks: %#v err=%v", enabledWH, err)
	}
	if err := catalogStore.RecordAlertWebhookDelivery(ctx, wh.ID, 202, ""); err != nil {
		t.Fatalf("RecordAlertWebhookDelivery: %v", err)
	}
	if err := catalogStore.DeleteAlertWebhook(ctx, wh.ID); err != nil {
		t.Fatalf("DeleteAlertWebhook: %v", err)
	}
	_, created1, err := catalogStore.EnsureOpenAlert(ctx, catalog.AlertSpec{
		Severity: "warning", Category: "quota", Title: "Quota high", Message: "88%",
		ResourceType: "project_quota", ResourceID: "p1:vcpus",
	})
	if err != nil || !created1 {
		t.Fatalf("EnsureOpenAlert #1: created=%t err=%v", created1, err)
	}
	_, created2, err := catalogStore.EnsureOpenAlert(ctx, catalog.AlertSpec{
		Severity: "warning", Category: "quota", Title: "Quota high", Message: "88%",
		ResourceType: "project_quota", ResourceID: "p1:vcpus",
	})
	if err != nil || created2 {
		t.Fatalf("EnsureOpenAlert #2 deduplication failed: created=%t err=%v", created2, err)
	}
	if err := catalogStore.ResolveAlertsByKey(ctx, "quota", "project_quota", "p1:vcpus"); err != nil {
		t.Fatalf("ResolveAlertsByKey: %v", err)
	}
	type ensureResult struct {
		created bool
		err     error
	}
	ensureResults := make(chan ensureResult, 8)
	for range cap(ensureResults) {
		go func() {
			_, created, err := catalogStore.EnsureOpenAlert(ctx, catalog.AlertSpec{
				Severity: "warning", Category: "quota", Title: "Quota race", Message: "race",
				ResourceType: "project_quota", ResourceID: "race:vcpus",
			})
			ensureResults <- ensureResult{created: created, err: err}
		}()
	}
	createdTotal := 0
	for range cap(ensureResults) {
		result := <-ensureResults
		if result.err != nil {
			t.Fatalf("concurrent EnsureOpenAlert: %v", result.err)
		}
		if result.created {
			createdTotal++
		}
	}
	var raceOpen int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.alerts
		WHERE category = 'quota' AND resource_type = 'project_quota' AND resource_id = 'race:vcpus' AND state = 'open'`).Scan(&raceOpen); err != nil || createdTotal != 1 || raceOpen != 1 {
		t.Fatalf("EnsureOpenAlert race created=%d open=%d err=%v", createdTotal, raceOpen, err)
	}
	if err := catalogStore.ResolveAlertsByKey(ctx, "quota", "project_quota", "race:vcpus"); err != nil {
		t.Fatalf("ResolveAlertsByKey race: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.k3s_clusters WHERE id = $1`, cluster.ID).Scan(&degradedState); err != nil || degradedState != "ready" {
		t.Fatalf("cluster state after recovery = %q err=%v", degradedState, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.alerts WHERE category='k3s' AND resource_id=$1 AND state='open'`, cluster.ID).Scan(&openAlerts); err != nil || openAlerts != 0 {
		t.Fatalf("expected k3s alert resolved, open=%d err=%v", openAlerts, err)
	}

	// Verify default failoverDelay is 5m, then lower it for the 45s vs 2m failover gating check.
	if got := catalogStore.FailoverDelay(); got != 5*time.Minute {
		t.Fatalf("default FailoverDelay() = %s, want 5m", got)
	}
	catalogStore.SetFailoverDelay(90 * time.Second)
	catalogStore.SetHostUnreachableAfter(30 * time.Second)
	defer func() {
		catalogStore.SetFailoverDelay(5 * time.Minute)
		catalogStore.SetHostUnreachableAfter(3 * time.Minute)
	}()

	// Verify failoverDelay prevents premature failover when host is only 45s stale (< 90s configured).
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.hosts (id, zone_id, name, management_address, state, cpus, memory_bytes, architecture, kvm_available, libvirt_version, agent_version, last_heartbeat_at)
		VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', $1, 'ha-old', '192.0.2.81', 'enabled', 4, 8589934592, 'amd64', true, '10.0.0', '0.1.0', clock_timestamp() - interval '45 seconds'),
		       ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', $1, 'ha-new', '192.0.2.82', 'enabled', 4, 8589934592, 'amd64', true, '10.0.0', '0.1.0', clock_timestamp())
		ON CONFLICT DO NOTHING`, zone.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.host_storage_pools (host_id, storage_pool_id, local_path, capacity_bytes, available_bytes, state)
		VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', $1, '/pool', 1000000, 900000, 'enabled'),
		       ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', $1, '/pool', 1000000, 900000, 'enabled')
		ON CONFLICT DO NOTHING`, execPool.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.storage_pools SET shared = true, state = 'enabled' WHERE id = $1`, execPool.ID); err != nil {
		t.Fatal(err)
	}
	haVMID := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines (id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, host_id, storage_pool_id, state)
		VALUES ($1, $2, 'ha-delay-vm', $3, $4, 1, 536870912, 1073741824, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', $5, 'running')`,
		haVMID, projectID, vmTemplateID, vmOfferingID, execPool.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.MarkStaleHostsUnreachable(ctx, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	var haHostID string
	if err := pool.QueryRow(ctx, `SELECT host_id::text FROM latticeve.virtual_machines WHERE id = $1`, haVMID).Scan(&haHostID); err != nil {
		t.Fatal(err)
	}
	if haHostID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" {
		t.Fatalf("VM failed over prematurely before failoverDelay: host_id=%s", haHostID)
	}
	// Verify ListHostFencibleVMIDs returns shared-storage VM with enabled peer, and skips local-storage VMs.
	localPool, err := catalogStore.CreateStoragePool(ctx, catalog.StoragePoolSpec{
		ZoneID: zone.ID, Name: "ha-local-pool", Backend: "directory", Shared: false, CapacityBytes: 100 << 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	localVMID := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines (id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, host_id, storage_pool_id, state)
		VALUES ($1, $2, 'local-only-vm', $3, $4, 1, 536870912, 1073741824, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', $5, 'running')`,
		localVMID, projectID, vmTemplateID, vmOfferingID, localPool.ID); err != nil {
		t.Fatal(err)
	}
	fencible, err := catalogStore.ListHostFencibleVMIDs(ctx, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("ListHostFencibleVMIDs: %v", err)
	}
	if len(fencible) != 1 || fencible[0] != haVMID {
		t.Fatalf("ListHostFencibleVMIDs = %v, want [%s]", fencible, haVMID)
	}
	// Verify heartbeat reconciliation of running VMs: unreported, grace window, active job, and stopped transition.
	reconFP := sha256.Sum256([]byte("recon-host-cert"))
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.host_agent_certificates (fingerprint, host_id, serial_number, not_after, issuer_ca_fingerprint)
		VALUES (
			$1,
			'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
			'recon-serial',
			clock_timestamp() + interval '1 day',
			COALESCE(
				(SELECT fingerprint FROM latticeve.installation_ca_certificates WHERE state = 'active' LIMIT 1),
				(SELECT host_agent_ca_fingerprint FROM latticeve.installation_identity WHERE singleton = true)
			)
		)
		ON CONFLICT DO NOTHING`, reconFP[:]); err != nil {
		t.Fatal(err)
	}
	reconAbsentVM := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	reconPresentVM := "ffffffff-ffff-4fff-8fff-ffffffffffff"
	reconJobVM := "12121212-1212-4121-8121-121212121212"
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines (id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, host_id, storage_pool_id, state, updated_at)
		VALUES ($1, $4, 'recon-absent', $5, $6, 1, 536870912, 1073741824, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', $7, 'running', clock_timestamp()),
		       ($2, $4, 'recon-present', $5, $6, 1, 536870912, 1073741824, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', $7, 'running', clock_timestamp() - interval '1 minute'),
		       ($3, $4, 'recon-active-job', $5, $6, 1, 536870912, 1073741824, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', $7, 'running', clock_timestamp() - interval '1 minute')`,
		reconAbsentVM, reconPresentVM, reconJobVM, projectID, vmTemplateID, vmOfferingID, execPool.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.jobs (id, project_id, resource_type, resource_id, action, idempotency_key, request, status, lease_owner, lease_until)
		VALUES ('34343434-3434-4343-8343-343434343434', $1, 'vm', $2, 'start', 'recon-active-job-key', '{}'::jsonb, 'running', 'test-worker', clock_timestamp() + interval '1 minute')`,
		projectID, reconJobVM); err != nil {
		t.Fatal(err)
	}
	reconBaseHB := catalog.HostHeartbeat{
		AgentVersion: "0.4.0", Architecture: "amd64", CPUs: 4, MemoryBytes: 8589934592,
		KVMAvailable: true, LibvirtVersion: "10.0.0",
	}
	// 1) Unreported running_vm_ids leaves absent VM running.
	if _, err := catalogStore.RecordHostHeartbeat(ctx, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", reconFP[:], reconBaseHB); err != nil {
		t.Fatal(err)
	}
	// 2) Reported inside 20s grace window still leaves absent VM running.
	reconHB := reconBaseHB
	reconHB.RunningVMIDsReported = true
	reconHB.RunningVMIDs = []string{reconPresentVM}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", reconFP[:], reconHB); err != nil {
		t.Fatal(err)
	}
	var absentState, presentState, jobState string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id = $1`, reconAbsentVM).Scan(&absentState); err != nil || absentState != "running" {
		t.Fatalf("absent VM within grace window state = %q err=%v, want running", absentState, err)
	}
	// 3) Past grace window: absent VM transitions to stopped; present VM and active-job VM remain running.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET updated_at = clock_timestamp() - interval '1 minute' WHERE id = $1`, reconAbsentVM); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.RecordHostHeartbeat(ctx, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", reconFP[:], reconHB); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id = $1`, reconAbsentVM).Scan(&absentState); err != nil || absentState != "stopped" {
		t.Fatalf("absent VM past grace window state = %q err=%v, want stopped", absentState, err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id = $1`, reconPresentVM).Scan(&presentState); err != nil || presentState != "running" {
		t.Fatalf("present VM state = %q err=%v, want running", presentState, err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id = $1`, reconJobVM).Scan(&jobState); err != nil || jobState != "running" {
		t.Fatalf("active-job VM state = %q err=%v, want running", jobState, err)
	}
	// Clean up reconciliation test VMs so they don't affect later assertions.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded', lease_owner = NULL, lease_until = NULL WHERE id = '34343434-3434-4343-8343-343434343434'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.virtual_machines WHERE id IN ($1, $2, $3, $4)`, localVMID, reconAbsentVM, reconPresentVM, reconJobVM); err != nil {
		t.Fatal(err)
	}

	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts SET last_heartbeat_at = clock_timestamp() - interval '2 minutes' WHERE id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'`); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.MarkStaleHostsUnreachable(ctx, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT host_id::text FROM latticeve.virtual_machines WHERE id = $1`, haVMID).Scan(&haHostID); err != nil {
		t.Fatal(err)
	}
	if haHostID == "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" {
		t.Fatalf("VM did not fail over after failoverDelay elapsed: host_id=%s", haHostID)
	}

	// Verify Instance Groups, Affinity Groups (host_anti_affinity / host_affinity), and AutoScale Groups + Reconciler.
	cgProject, err := catalogStore.CreateProject(ctx, accountID, "cg-integration-proj", nil)
	if err != nil {
		t.Fatalf("CreateProject cg-integration-proj: %v", err)
	}
	cgPool, err := catalogStore.CreateStoragePool(ctx, catalog.StoragePoolSpec{
		ZoneID: zone.ID, Name: "cg-shared-pool", Backend: "directory", Shared: true, CapacityBytes: 100 << 30,
	})
	if err != nil {
		t.Fatalf("CreateStoragePool cg-shared-pool: %v", err)
	}
	cgHostA, _, cgTokA, err := catalogStore.CreateHostAndEnrollment(ctx, catalog.HostSpec{
		ZoneID: zone.ID, Name: "cg-host-a", ManagementAddress: "192.0.2.91",
	})
	if err != nil {
		t.Fatalf("CreateHostAndEnrollment cg-host-a: %v", err)
	}
	cgHostB, _, cgTokB, err := catalogStore.CreateHostAndEnrollment(ctx, catalog.HostSpec{
		ZoneID: zone.ID, Name: "cg-host-b", ManagementAddress: "192.0.2.92",
	})
	if err != nil {
		t.Fatalf("CreateHostAndEnrollment cg-host-b: %v", err)
	}
	fpA := sha256.Sum256([]byte("cg-host-a-cert"))
	fpB := sha256.Sum256([]byte("cg-host-b-cert"))
	for _, h := range []struct {
		id  string
		tok string
		fp  []byte
		ser string
	}{
		{cgHostA.ID, cgTokA, fpA[:], "cga1"},
		{cgHostB.ID, cgTokB, fpB[:], "cgb1"},
	} {
		if err := catalogStore.ConsumeHostEnrollment(ctx, h.tok, h.id, h.fp, h.ser, time.Now().Add(24*time.Hour)); err != nil {
			t.Fatalf("ConsumeHostEnrollment %s: %v", h.id, err)
		}
		hb := catalog.HostHeartbeat{
			AgentVersion: "0.1.4", Architecture: "amd64", CPUs: 8, MemoryBytes: 32 << 30,
			CPUPercent: 18.5, MemoryUsedBytes: 12 << 30, Load1m: 0.85,
			KVMAvailable: true, LibvirtVersion: "10.0.0",
			StoragePools: []catalog.HostStoragePoolReport{{
				PoolID: cgPool.ID, LocalPath: "/var/lib/latticeve/pools/cg",
				CapacityBytes: 100 << 30, AvailableBytes: 100 << 30, Reachable: true,
			}},
		}
		recHost, err := catalogStore.RecordHostHeartbeat(ctx, h.id, h.fp, hb)
		if err != nil {
			t.Fatalf("RecordHostHeartbeat %s: %v", h.id, err)
		}
		if recHost.CPUPercent != 18.5 || recHost.MemoryUsedBytes != 12<<30 || recHost.Load1m != 0.85 {
			t.Fatalf("RecordHostHeartbeat metrics = %#v", recHost)
		}
	}

	// Instance Group CRUD + membership + cross-project rejection.
	ig, err := catalogStore.CreateInstanceGroup(ctx, catalog.InstanceGroupSpec{ProjectID: cgProject.ID, Name: "web-tier", Description: "e2e ig"})
	if err != nil {
		t.Fatalf("CreateInstanceGroup: %v", err)
	}
	if _, err := catalogStore.CreateInstanceGroup(ctx, catalog.InstanceGroupSpec{ProjectID: cgProject.ID, Name: "web-tier"}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("duplicate CreateInstanceGroup = %v, want ErrConflict", err)
	}
	cgVM1, _, err := catalogStore.CreateVM(ctx, adminIdentity, cgProject.ID, catalog.VMCreateSpec{
		Name: "cg-vm-1", TemplateID: vmTemplateID, OfferingID: vmOfferingID, StoragePoolID: cgPool.ID, IdempotencyKey: "cg-vm-1-create",
	})
	if err != nil {
		t.Fatalf("CreateVM cg-vm-1: %v", err)
	}
	if err := catalogStore.AddInstanceGroupVM(ctx, cgProject.ID, ig.ID, cgVM1.ID); err != nil {
		t.Fatalf("AddInstanceGroupVM: %v", err)
	}
	if err := catalogStore.AddInstanceGroupVM(ctx, projectID, ig.ID, cgVM1.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("cross-project AddInstanceGroupVM = %v, want ErrNotFound", err)
	}
	if igList, err := catalogStore.ListInstanceGroups(ctx, cgProject.ID); err != nil || len(igList) != 1 || len(igList[0].VMIDs) != 1 || igList[0].VMIDs[0] != cgVM1.ID {
		t.Fatalf("ListInstanceGroups = %#v err=%v", igList, err)
	}
	if err := catalogStore.RemoveInstanceGroupVM(ctx, cgProject.ID, ig.ID, cgVM1.ID); err != nil {
		t.Fatalf("RemoveInstanceGroupVM: %v", err)
	}
	if igList, err := catalogStore.ListInstanceGroups(ctx, cgProject.ID); err != nil || len(igList) != 1 || len(igList[0].VMIDs) != 0 {
		t.Fatalf("ListInstanceGroups after remove = %#v err=%v", igList, err)
	}
	if err := catalogStore.DeleteInstanceGroup(ctx, cgProject.ID, ig.ID); err != nil {
		t.Fatalf("DeleteInstanceGroup: %v", err)
	}

	// Claim cg-vm-1 onto cgHostA and mark it running on cgHostA for affinity placement tests.
	task1, claimed1, err := catalogStore.ClaimHostVMTask(ctx, cgHostA.ID, fpA[:], time.Minute)
	if err != nil || !claimed1 || task1.VMID != cgVM1.ID {
		t.Fatalf("ClaimHostVMTask cgHostA vm1 = (%#v, %t, %v)", task1, claimed1, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, cgHostA.ID, fpA[:], task1.JobID, task1.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask vm1: %v", err)
	}

	// Affinity Group: host_anti_affinity prevents cgHostA from claiming cg-vm-2, forcing placement onto cgHostB.
	antiAG, err := catalogStore.CreateAffinityGroup(ctx, catalog.AffinityGroupSpec{ProjectID: cgProject.ID, Name: "spread-ag", Type: "host_anti_affinity"})
	if err != nil {
		t.Fatalf("CreateAffinityGroup anti: %v", err)
	}
	cgVM2, _, err := catalogStore.CreateVM(ctx, adminIdentity, cgProject.ID, catalog.VMCreateSpec{
		Name: "cg-vm-2", TemplateID: vmTemplateID, OfferingID: vmOfferingID, StoragePoolID: cgPool.ID, IdempotencyKey: "cg-vm-2-create",
	})
	if err != nil {
		t.Fatalf("CreateVM cg-vm-2: %v", err)
	}
	if err := catalogStore.AddAffinityGroupVM(ctx, cgProject.ID, antiAG.ID, cgVM1.ID); err != nil {
		t.Fatalf("AddAffinityGroupVM vm1: %v", err)
	}
	if err := catalogStore.AddAffinityGroupVM(ctx, cgProject.ID, antiAG.ID, cgVM2.ID); err != nil {
		t.Fatalf("AddAffinityGroupVM vm2: %v", err)
	}
	if _, claimedA, err := catalogStore.ClaimHostVMTask(ctx, cgHostA.ID, fpA[:], time.Minute); err != nil || claimedA {
		t.Fatalf("host_anti_affinity allowed cgHostA to claim peer vm2: claimed=%t err=%v", claimedA, err)
	}
	task2, claimedB, err := catalogStore.ClaimHostVMTask(ctx, cgHostB.ID, fpB[:], time.Minute)
	if err != nil || !claimedB || task2.VMID != cgVM2.ID {
		t.Fatalf("ClaimHostVMTask cgHostB vm2 = (%#v, %t, %v)", task2, claimedB, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, cgHostB.ID, fpB[:], task2.JobID, task2.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask vm2: %v", err)
	}

	// Affinity Group: host_affinity prevents cgHostB from claiming cg-vm-3, forcing placement onto cgHostA.
	affAG, err := catalogStore.CreateAffinityGroup(ctx, catalog.AffinityGroupSpec{ProjectID: cgProject.ID, Name: "co-locate-ag", Type: "host_affinity"})
	if err != nil {
		t.Fatalf("CreateAffinityGroup aff: %v", err)
	}
	cgVM3, _, err := catalogStore.CreateVM(ctx, adminIdentity, cgProject.ID, catalog.VMCreateSpec{
		Name: "cg-vm-3", TemplateID: vmTemplateID, OfferingID: vmOfferingID, StoragePoolID: cgPool.ID, IdempotencyKey: "cg-vm-3-create",
	})
	if err != nil {
		t.Fatalf("CreateVM cg-vm-3: %v", err)
	}
	if err := catalogStore.AddAffinityGroupVM(ctx, cgProject.ID, affAG.ID, cgVM1.ID); err != nil {
		t.Fatalf("AddAffinityGroupVM aff vm1: %v", err)
	}
	if err := catalogStore.AddAffinityGroupVM(ctx, cgProject.ID, affAG.ID, cgVM3.ID); err != nil {
		t.Fatalf("AddAffinityGroupVM aff vm3: %v", err)
	}
	if _, claimedB, err := catalogStore.ClaimHostVMTask(ctx, cgHostB.ID, fpB[:], time.Minute); err != nil || claimedB {
		t.Fatalf("host_affinity allowed cgHostB to claim peer vm3: claimed=%t err=%v", claimedB, err)
	}
	task3, claimedA, err := catalogStore.ClaimHostVMTask(ctx, cgHostA.ID, fpA[:], time.Minute)
	if err != nil || !claimedA || task3.VMID != cgVM3.ID {
		t.Fatalf("ClaimHostVMTask cgHostA vm3 = (%#v, %t, %v)", task3, claimedA, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, cgHostA.ID, fpA[:], task3.JobID, task3.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask vm3: %v", err)
	}
	if err := catalogStore.RemoveAffinityGroupVM(ctx, cgProject.ID, antiAG.ID, cgVM2.ID); err != nil {
		t.Fatalf("RemoveAffinityGroupVM: %v", err)
	}
	if err := catalogStore.DeleteAffinityGroup(ctx, cgProject.ID, antiAG.ID); err != nil {
		t.Fatalf("DeleteAffinityGroup anti: %v", err)
	}
	if err := catalogStore.DeleteAffinityGroup(ctx, cgProject.ID, affAG.ID); err != nil {
		t.Fatalf("DeleteAffinityGroup aff: %v", err)
	}

	// AutoScale Group + Reconciler integration against PostgreSQL.
	if _, err := catalogStore.CreateAutoScaleGroup(ctx, catalog.AutoScaleGroupSpec{
		ProjectID: cgProject.ID, Name: "cross-tenant-asg", TemplateID: vmTemplateID, OfferingID: vmOfferingID, NetworkID: networkID,
	}); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("cross-tenant CreateAutoScaleGroup = %v, want ErrNotFound", err)
	}
	asg, err := catalogStore.CreateAutoScaleGroup(ctx, catalog.AutoScaleGroupSpec{
		ProjectID: cgProject.ID, Name: "cg-asg", TemplateID: vmTemplateID, OfferingID: vmOfferingID,
		StoragePoolID: cgPool.ID, MinMembers: 1, MaxMembers: 2, DesiredMembers: 1,
		CooldownSeconds: 1, ScaleUpCPUPercent: 80, ScaleDownCPUPercent: 25,
	})
	if err != nil {
		t.Fatalf("CreateAutoScaleGroup: %v", err)
	}
	asReconciler, err := autoscale.NewReconciler(catalogStore)
	if err != nil {
		t.Fatalf("autoscale.NewReconciler: %v", err)
	}
	if err := asReconciler.ReconcileOnce(ctx); err != nil {
		t.Fatalf("autoscale ReconcileOnce initial: %v", err)
	}
	asgList, err := catalogStore.ListAutoScaleGroups(ctx, cgProject.ID)
	if err != nil || len(asgList) != 1 || asgList[0].CurrentMembers != 1 || len(asgList[0].VMIDs) != 1 {
		t.Fatalf("ListAutoScaleGroups after initial reconcile = %#v err=%v", asgList, err)
	}
	asgVM1 := asgList[0].VMIDs[0]
	// Simulate host completion of the initial create/start lifecycle and
	// verify the autoscale start request enters provisioning before completion.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'stopped', host_id = $2, observed_generation = desired_generation WHERE id = $1`, asgVM1, cgHostA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded' WHERE resource_id = $1 AND action = 'create' AND status = 'queued'`, asgVM1); err != nil {
		t.Fatal(err)
	}
	if err := asReconciler.ReconcileOnce(ctx); err != nil {
		t.Fatalf("autoscale ReconcileOnce start: %v", err)
	}
	var asgStartState string
	if err := pool.QueryRow(ctx, `SELECT state FROM latticeve.virtual_machines WHERE id = $1`, asgVM1).Scan(&asgStartState); err != nil || asgStartState != "provisioning" {
		t.Fatalf("autoscale start member state = %q err=%v, want provisioning", asgStartState, err)
	}
	var startJobs int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.jobs WHERE resource_id = $1 AND action = 'start' AND status = 'queued'`, asgVM1).Scan(&startJobs); err != nil || startJobs != 1 {
		t.Fatalf("queued autoscale start jobs = %d want 1 (err=%v)", startJobs, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running', observed_generation = desired_generation WHERE id = $1`, asgVM1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded' WHERE resource_id = $1 AND action = 'start' AND status = 'queued'`, asgVM1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.vm_metrics (vm_id, host_id, cpu_percent, memory_used_bytes, observed_at)
		VALUES ($1, $2, 92.5, 536870912, clock_timestamp())
		ON CONFLICT (vm_id) DO UPDATE SET host_id = EXCLUDED.host_id, cpu_percent = EXCLUDED.cpu_percent, observed_at = EXCLUDED.observed_at`, asgVM1, cgHostA.ID); err != nil {
		t.Fatal(err)
	}
	if err := asReconciler.ReconcileOnce(ctx); err != nil {
		t.Fatalf("autoscale ReconcileOnce scale-up: %v", err)
	}
	asgList, err = catalogStore.ListAutoScaleGroups(ctx, cgProject.ID)
	if err != nil || len(asgList) != 1 || asgList[0].DesiredMembers != 2 || asgList[0].CurrentMembers != 2 || asgList[0].LastScaleAction != "scale_up" {
		t.Fatalf("ListAutoScaleGroups after scale-up = %#v err=%v", asgList, err)
	}
	zero := 0
	if _, err := catalogStore.ScaleAutoScaleGroup(ctx, cgProject.ID, asg.ID, catalog.AutoScaleUpdateSpec{MinMembers: &zero, DesiredMembers: &zero}); err != nil {
		t.Fatalf("ScaleAutoScaleGroup to 0: %v", err)
	}
	for _, vid := range asgList[0].VMIDs {
		if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running', host_id = $2, observed_generation = desired_generation WHERE id = $1`, vid, cgHostA.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded' WHERE resource_id = $1 AND status IN ('queued','running')`, vid); err != nil {
			t.Fatal(err)
		}
	}
	if err := asReconciler.ReconcileOnce(ctx); err != nil {
		t.Fatalf("autoscale ReconcileOnce scale-down: %v", err)
	}
	var deleteJobs int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.jobs WHERE project_id = $1 AND resource_type = 'vm' AND action = 'delete' AND status = 'queued'`, cgProject.ID).Scan(&deleteJobs); err != nil || deleteJobs != 2 {
		t.Fatalf("queued autoscale delete jobs = %d, want 2 (err=%v)", deleteJobs, err)
	}
	if err := catalogStore.DeleteAutoScaleGroup(ctx, cgProject.ID, asg.ID); err != nil {
		t.Fatalf("DeleteAutoScaleGroup: %v", err)
	}
	for i := 0; i < 2; i++ {
		dt, ok, err := catalogStore.ClaimHostVMTask(ctx, cgHostA.ID, fpA[:], time.Minute)
		if err != nil || !ok || dt.Action != "delete" {
			t.Fatalf("ClaimHostVMTask cg-asg cleanup %d = (%#v, %t, %v)", i, dt, ok, err)
		}
		if err := catalogStore.CompleteHostVMTask(ctx, cgHostA.ID, fpA[:], dt.JobID, dt.FencingToken); err != nil {
			t.Fatalf("CompleteHostVMTask cg-asg cleanup %d: %v", i, err)
		}
	}

	testRemainingFeaturesPostgres(t, ctx, pool, catalogStore, portStore, adminIdentity, issuer, zone.ID, cgProject.ID, cgPool.ID, cgHostA.ID, fpA[:], providerRecord.ID, vmTemplateID, vmOfferingID, rawDigest)
}

func testRemainingFeaturesPostgres(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	catalogStore *Catalog,
	portStore *networking.Store,
	adminIdentity catalog.Principal,
	issuer, zoneID, projID, poolID, hostID string,
	hostFP []byte,
	providerNetID, vmTemplateID, vmOfferingID string,
	rawDigest [32]byte,
) {
	t.Helper()

	// 1. Standalone CreateVM Firecracker runtime inference from template format.
	fcTplID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.templates
		(id, project_id, name, image_ref, os_type, format, minimum_cpus, minimum_memory_bytes, state)
		VALUES ($1, $2, 'fc-ext4-tpl', 'fc-ext4-image', 'linux', 'firecracker_ext4', 1, 536870912, 'preparing')`,
		fcTplID, projID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.RecordVerifiedRawTemplate(ctx, fcTplID, 512, rawDigest, "", ""); err != nil {
		t.Fatalf("RecordVerifiedRawTemplate fc-ext4: %v", err)
	}
	fcVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, projID, catalog.VMCreateSpec{
		Name: "fc-standalone-vm", TemplateID: fcTplID, OfferingID: vmOfferingID, StoragePoolID: poolID, IdempotencyKey: "fc-standalone-create",
	})
	if err != nil || fcVM.Runtime != "firecracker" {
		t.Fatalf("CreateVM firecracker runtime = %q (vm=%#v, err=%v), want firecracker", fcVM.Runtime, fcVM, err)
	}
	fcTask, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
	if err != nil || !ok || fcTask.VMID != fcVM.ID {
		t.Fatalf("ClaimHostVMTask fc-standalone-vm = (%#v, %t, %v)", fcTask, ok, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, fcTask.JobID, fcTask.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask fc-standalone-vm: %v", err)
	}

	// 2. AutoScale CPU-driven scale_down and cooldown gating.
	asg2, err := catalogStore.CreateAutoScaleGroup(ctx, catalog.AutoScaleGroupSpec{
		ProjectID: projID, Name: "cg-asg-down", TemplateID: vmTemplateID, OfferingID: vmOfferingID,
		StoragePoolID: poolID, MinMembers: 1, MaxMembers: 2, DesiredMembers: 2,
		CooldownSeconds: 300, ScaleUpCPUPercent: 80, ScaleDownCPUPercent: 25,
	})
	if err != nil {
		t.Fatalf("CreateAutoScaleGroup scale_down: %v", err)
	}
	asRec, err := autoscale.NewReconciler(catalogStore)
	if err != nil {
		t.Fatal(err)
	}
	if err := asRec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce provision 2: %v", err)
	}
	asg2List, err := catalogStore.ListAutoScaleGroups(ctx, projID)
	if err != nil || len(asg2List) != 1 || asg2List[0].CurrentMembers != 2 {
		t.Fatalf("ListAutoScaleGroups scale_down init = %#v err=%v", asg2List, err)
	}
	for _, vid := range asg2List[0].VMIDs {
		if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running', host_id = $2, observed_generation = desired_generation WHERE id = $1`, vid, hostID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded' WHERE resource_id = $1 AND status IN ('queued','running')`, vid); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO latticeve.vm_metrics (vm_id, host_id, cpu_percent, memory_used_bytes, observed_at)
			VALUES ($1, $2, 5.0, 268435456, clock_timestamp())
			ON CONFLICT (vm_id) DO UPDATE SET host_id = EXCLUDED.host_id, cpu_percent = EXCLUDED.cpu_percent, observed_at = EXCLUDED.observed_at`, vid, hostID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.autoscale_groups SET last_scaled_at = clock_timestamp() WHERE id = $1`, asg2.ID); err != nil {
		t.Fatal(err)
	}
	// Within cooldown: must NOT scale down.
	if err := asRec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce within cooldown: %v", err)
	}
	if list, err := catalogStore.ListAutoScaleGroups(ctx, projID); err != nil || list[0].DesiredMembers != 2 {
		t.Fatalf("cooldown failed to suppress scale_down: %#v err=%v", list, err)
	}
	// Past cooldown: must scale_down to 1 and queue 1 delete job.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.autoscale_groups SET last_scaled_at = clock_timestamp() - interval '10 minutes' WHERE id = $1`, asg2.ID); err != nil {
		t.Fatal(err)
	}
	if err := asRec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce past cooldown: %v", err)
	}
	asg2List, err = catalogStore.ListAutoScaleGroups(ctx, projID)
	if err != nil || asg2List[0].DesiredMembers != 1 || asg2List[0].LastScaleAction != "scale_down" {
		t.Fatalf("expected scale_down to 1, got %#v err=%v", asg2List, err)
	}
	delTask1, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
	if err != nil || !ok || delTask1.Action != "delete" {
		t.Fatalf("ClaimHostVMTask scale_down delete = (%#v, %t, %v)", delTask1, ok, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, delTask1.JobID, delTask1.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask scale_down delete: %v", err)
	}
	asg2List, err = catalogStore.ListAutoScaleGroups(ctx, projID)
	if err != nil || asg2List[0].CurrentMembers != 1 {
		t.Fatalf("expected CurrentMembers=1 after delete completion, got %#v err=%v", asg2List, err)
	}
	zeroVal := 0
	if _, err := catalogStore.ScaleAutoScaleGroup(ctx, projID, asg2.ID, catalog.AutoScaleUpdateSpec{MinMembers: &zeroVal, DesiredMembers: &zeroVal}); err != nil {
		t.Fatalf("ScaleAutoScaleGroup scale_down cleanup to 0: %v", err)
	}
	if err := asRec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce scale_down cleanup: %v", err)
	}
	delTask2, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
	if err != nil || !ok || delTask2.Action != "delete" {
		t.Fatalf("ClaimHostVMTask scale_down cleanup delete = (%#v, %t, %v)", delTask2, ok, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, delTask2.JobID, delTask2.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask scale_down cleanup delete: %v", err)
	}
	if err := catalogStore.DeleteAutoScaleGroup(ctx, projID, asg2.ID); err != nil {
		t.Fatalf("DeleteAutoScaleGroup scale_down: %v", err)
	}

	// 3. VPCs, Routes, Peerings, Load Balancers, Security Groups, Floating IPs, Port Forwarding, VPN, BGP, Usage.
	vpcA, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{ProjectID: projID, ZoneID: zoneID, Name: "vpc-a", CIDR: "10.200.0.0/16"})
	if err != nil {
		t.Fatalf("CreateVPC vpc-a: %v", err)
	}
	vpcB, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{ProjectID: projID, ZoneID: zoneID, Name: "vpc-b", CIDR: "10.201.0.0/16"})
	if err != nil {
		t.Fatalf("CreateVPC vpc-b: %v", err)
	}
	route, err := catalogStore.AddVPCRoute(ctx, catalog.VPCRouteSpec{ProjectID: projID, VPCID: vpcA.ID, DestinationCIDR: "10.250.0.0/16", NextHop: "10.200.0.254"})
	if err != nil {
		t.Fatalf("AddVPCRoute: %v", err)
	}
	if detail, err := catalogStore.GetVPC(ctx, projID, vpcA.ID); err != nil || len(detail.Routes) != 1 || detail.Routes[0].ID != route.ID {
		t.Fatalf("GetVPC routes = %#v err=%v", detail, err)
	}
	if err := catalogStore.DeleteVPCRoute(ctx, projID, vpcA.ID, route.ID); err != nil {
		t.Fatalf("DeleteVPCRoute: %v", err)
	}
	peering, err := catalogStore.CreateVPCPeering(ctx, catalog.VPCPeeringSpec{ProjectID: projID, ZoneID: zoneID, Name: "peer-ab", VPCAID: vpcA.ID, VPCBID: vpcB.ID})
	if err != nil {
		t.Fatalf("CreateVPCPeering: %v", err)
	}
	if peers, err := catalogStore.ListVPCPeerings(ctx, projID); err != nil || len(peers) != 1 {
		t.Fatalf("ListVPCPeerings = %#v err=%v", peers, err)
	}
	if _, err := catalogStore.DeleteVPCPeering(ctx, projID, peering.ID); err != nil {
		t.Fatalf("DeleteVPCPeering: %v", err)
	}
	if _, err := catalogStore.CreateLoadBalancer(ctx, catalog.LoadBalancerSpec{ProjectID: projID, VPCID: vpcA.ID, Name: "bad-lb", VIP: "0.0.0.0", Protocol: "tcp", VIPPort: 80}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("invalid VIP LoadBalancer = %v, want ErrInvalidSpecification", err)
	}
	lb, err := catalogStore.CreateLoadBalancer(ctx, catalog.LoadBalancerSpec{
		ProjectID: projID, VPCID: vpcA.ID, Name: "web-lb", VIP: "10.200.0.10", Protocol: "tcp", VIPPort: 80,
		Backends: []catalog.LoadBalancerBackend{{IP: "10.200.1.10", Port: 8080}},
	})
	if err != nil {
		t.Fatalf("CreateLoadBalancer: %v", err)
	}
	if updatedLB, err := catalogStore.UpdateLoadBalancerBackends(ctx, projID, lb.ID, []catalog.LoadBalancerBackend{{IP: "10.200.1.11", Port: 8080}}); err != nil || len(updatedLB.Backends) != 1 || updatedLB.Backends[0].IP != "10.200.1.11" {
		t.Fatalf("UpdateLoadBalancerBackends = %#v err=%v", updatedLB, err)
	}
	if _, err := catalogStore.DeleteLoadBalancer(ctx, projID, lb.ID); err != nil {
		t.Fatalf("DeleteLoadBalancer: %v", err)
	}

	netID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.provider_networks SET state = 'enabled' WHERE id = $1`, providerNetID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.networks (id, project_id, zone_id, offering_id, external_provider_network_id, name, ipv4_cidr, ipv4_gateway, state)
		VALUES ($1, $2, $3, (SELECT id FROM latticeve.network_offerings LIMIT 1), $4, 'cg-net', '10.200.1.0/24', '10.200.1.1', 'ready')`, netID, projID, zoneID, providerNetID); err != nil {
		t.Fatal(err)
	}
	portID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{ID: portID, ProjectID: projID, NetworkID: netID, OwnerType: "vm", OwnerID: fcVM.ID, MAC: "02:00:00:00:40:01"}); err != nil {
		t.Fatalf("CreatePort cg-net: %v", err)
	}
	if _, err := portStore.AllocateAddress(ctx, portID, "10.200.1.10", "private"); err != nil {
		t.Fatalf("AllocateAddress cg-net: %v", err)
	}
	sg, err := catalogStore.CreateSecurityGroup(ctx, catalog.SecurityGroupSpec{ProjectID: projID, Name: "web-sg", Description: "allow web"})
	if err != nil {
		t.Fatalf("CreateSecurityGroup: %v", err)
	}
	p80 := 80
	if _, err := catalogStore.AddSecurityGroupRule(ctx, catalog.SecurityGroupRuleSpec{
		ProjectID: projID, SecurityGroupID: sg.ID, Direction: "ingress", Priority: 100, Action: "allow", Protocol: "icmp", RemoteCIDR: "::/0",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("mismatched icmp/IPv6 rule = %v, want ErrInvalidSpecification", err)
	}
	rule, err := catalogStore.AddSecurityGroupRule(ctx, catalog.SecurityGroupRuleSpec{
		ProjectID: projID, SecurityGroupID: sg.ID, Direction: "ingress", Priority: 100, Action: "allow", Protocol: "tcp", RemoteCIDR: "0.0.0.0/0", PortStart: &p80, PortEnd: &p80,
	})
	if err != nil {
		t.Fatalf("AddSecurityGroupRule: %v", err)
	}
	if err := catalogStore.AttachPortSecurityGroup(ctx, projID, portID, sg.ID); err != nil {
		t.Fatalf("AttachPortSecurityGroup: %v", err)
	}
	if gotSG, err := catalogStore.GetSecurityGroup(ctx, projID, sg.ID); err != nil || len(gotSG.Rules) != 1 || len(gotSG.PortIDs) != 1 {
		t.Fatalf("GetSecurityGroup = %#v err=%v", gotSG, err)
	}
	if err := catalogStore.DetachPortSecurityGroup(ctx, projID, portID, sg.ID); err != nil {
		t.Fatalf("DetachPortSecurityGroup: %v", err)
	}
	if err := catalogStore.DeleteSecurityGroupRule(ctx, projID, sg.ID, rule.ID); err != nil {
		t.Fatalf("DeleteSecurityGroupRule: %v", err)
	}
	if _, err := catalogStore.DeleteSecurityGroup(ctx, projID, sg.ID); err != nil {
		t.Fatalf("DeleteSecurityGroup: %v", err)
	}

	if _, err := pool.Exec(ctx, `UPDATE latticeve.provider_networks SET state = 'enabled' WHERE id = $1`, providerNetID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.project_quotas (project_id, resource, hard_limit)
		VALUES ($1, 'public_ipv4', 10)
		ON CONFLICT (project_id, resource) DO UPDATE SET hard_limit = EXCLUDED.hard_limit`, projID); err != nil {
		t.Fatal(err)
	}
	fip, err := catalogStore.CreateFloatingIP(ctx, catalog.FloatingIPCreateSpec{
		ProjectID: projID, ZoneID: zoneID, ProviderNetworkID: providerNetID, Address: "203.0.113.55",
	})
	if err != nil {
		t.Fatalf("CreateFloatingIP: %v", err)
	}
	if _, err := catalogStore.CreateFloatingIP(ctx, catalog.FloatingIPCreateSpec{
		ProjectID: projID, ZoneID: zoneID, ProviderNetworkID: providerNetID, Address: "203.0.113.55",
	}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("duplicate FloatingIP = %v, want ErrConflict", err)
	}
	if _, err := catalogStore.AssociateFloatingIP(ctx, projID, fip.ID, portID); err != nil {
		t.Fatalf("AssociateFloatingIP: %v", err)
	}
	pf, err := catalogStore.CreatePortForwardingRule(ctx, catalog.PortForwardingRuleSpec{
		ProjectID: projID, FloatingIPID: fip.ID, Name: "http-pf", Protocol: "tcp", PublicPort: 80, TargetIP: "10.200.1.10", PrivatePort: 8080,
	})
	if err != nil {
		t.Fatalf("CreatePortForwardingRule: %v", err)
	}
	if pfList, err := catalogStore.ListPortForwardingRules(ctx, projID); err != nil || len(pfList) != 1 {
		t.Fatalf("ListPortForwardingRules = %#v err=%v", pfList, err)
	}
	if err := catalogStore.DeletePortForwardingRule(ctx, projID, pf.ID); err != nil {
		t.Fatalf("DeletePortForwardingRule: %v", err)
	}
	if _, err := catalogStore.DisassociateFloatingIP(ctx, projID, fip.ID); err != nil {
		t.Fatalf("DisassociateFloatingIP: %v", err)
	}
	if _, err := catalogStore.DeleteFloatingIP(ctx, projID, fip.ID); err != nil {
		t.Fatalf("DeleteFloatingIP: %v", err)
	}

	// Explicit zero public_ipv4 quota must deny every public IPv4 allocation path,
	// and concurrent allocations on distinct provider networks must serialize on
	// the project quota lock.
	var quotaAccountID string
	if err := pool.QueryRow(ctx, `SELECT account_id::text FROM latticeve.projects WHERE id = $1`, projID).Scan(&quotaAccountID); err != nil {
		t.Fatalf("lookup quota test account: %v", err)
	}
	quotaProject, err := catalogStore.CreateProject(ctx, quotaAccountID, "public-ipv4-quota-project", map[string]int64{"public_ipv4": 0})
	if err != nil {
		t.Fatalf("create public_ipv4 quota project: %v", err)
	}
	if _, err := catalogStore.CreateFloatingIP(ctx, catalog.FloatingIPCreateSpec{
		ProjectID: quotaProject.ID, ZoneID: zoneID, ProviderNetworkID: providerNetID,
	}); !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("zero public_ipv4 CreateFloatingIP error = %v, want ErrQuotaExceeded", err)
	}
	if _, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: quotaProject.ID, ZoneID: zoneID, Name: "quota-vpc", CIDR: "10.240.0.0/16", ExternalProviderNetworkID: providerNetID,
	}); !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("zero public_ipv4 CreateVPC external SNAT error = %v, want ErrQuotaExceeded", err)
	}
	var quotaOfferingID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM latticeve.network_offerings WHERE topology = 'routed' AND ipv4_enabled = true ORDER BY created_at, id LIMIT 1`).Scan(&quotaOfferingID); err != nil {
		t.Fatalf("lookup routed network offering: %v", err)
	}
	quotaNetID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: quotaNetID, ProjectID: quotaProject.ID, ZoneID: zoneID, OfferingID: quotaOfferingID,
		Name: "quota-ext-net", IPv4CIDR: "10.241.0.0/24", IPv4Gateway: "10.241.0.1",
		ExternalProviderNetworkID: providerNetID,
	}); !errors.Is(err, networking.ErrInvalidSpecification) {
		t.Fatalf("CreateNetwork external SNAT error = %v, want ErrInvalidSpecification", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.project_quotas SET hard_limit = 1 WHERE project_id = $1 AND resource = 'public_ipv4'`, quotaProject.ID); err != nil {
		t.Fatalf("set public_ipv4 quota to 1: %v", err)
	}
	providerB, err := catalogStore.CreateProviderNetwork(ctx, catalog.ProviderNetworkSpec{
		ZoneID: zoneID, Name: "quota-uplink-b", PhysicalNetwork: "uplink-quota", VLANID: 44, MTU: 1450,
		IPv4CIDR: "198.18.0.0/24", IPv4Gateway: "198.18.0.1", IPv4AllocationStart: "198.18.0.10", IPv4AllocationEnd: "198.18.0.100",
	})
	if err != nil {
		t.Fatalf("create second provider network: %v", err)
	}
	if _, err := catalogStore.SetProviderNetworkState(ctx, zoneID, providerB.ID, "enabled"); err != nil {
		t.Fatalf("enable second provider network: %v", err)
	}
	quotaResults := make(chan error, 2)
	for _, prov := range []string{providerNetID, providerB.ID} {
		prov := prov
		go func() {
			_, err := catalogStore.CreateFloatingIP(ctx, catalog.FloatingIPCreateSpec{
				ProjectID: quotaProject.ID, ZoneID: zoneID, ProviderNetworkID: prov,
			})
			quotaResults <- err
		}()
	}
	var quotaSuccesses, quotaExceeded int
	for range 2 {
		err := <-quotaResults
		switch {
		case err == nil:
			quotaSuccesses++
		case errors.Is(err, catalog.ErrQuotaExceeded):
			quotaExceeded++
		default:
			t.Fatalf("concurrent public_ipv4 CreateFloatingIP: %v", err)
		}
	}
	if quotaSuccesses != 1 || quotaExceeded != 1 {
		t.Fatalf("concurrent public_ipv4 quota: successes=%d exceeded=%d", quotaSuccesses, quotaExceeded)
	}

	providerPool, err := catalogStore.CreateProviderNetwork(ctx, catalog.ProviderNetworkSpec{
		ZoneID: zoneID, Name: "pool-edit-uplink", PhysicalNetwork: "uplink-pool-edit", VLANID: 45, MTU: 1450,
		IPv4CIDR: "198.19.0.0/24", IPv4Gateway: "198.19.0.1", IPv4AllocationStart: "198.19.0.10", IPv4AllocationEnd: "198.19.0.50",
	})
	if err != nil {
		t.Fatalf("create provider network for pool edit: %v", err)
	}
	if _, err := catalogStore.SetProviderNetworkState(ctx, zoneID, providerPool.ID, "enabled"); err != nil {
		t.Fatalf("enable provider network for pool edit: %v", err)
	}
	poolFIP, err := catalogStore.CreateFloatingIP(ctx, catalog.FloatingIPCreateSpec{
		ProjectID: projID, ZoneID: zoneID, ProviderNetworkID: providerPool.ID,
	})
	if err != nil || poolFIP.Address != "198.19.0.10" {
		t.Fatalf("CreateFloatingIP for pool edit = %#v err=%v", poolFIP, err)
	}
	if updated, err := catalogStore.UpdateProviderNetworkAllocationRange(ctx, zoneID, providerPool.ID, "198.19.0.5", "198.19.0.200"); err != nil || updated.IPv4AllocationStart != "198.19.0.5" || updated.IPv4AllocationEnd != "198.19.0.200" {
		t.Fatalf("expand allocation range = %#v err=%v", updated, err)
	}
	if _, err := catalogStore.UpdateProviderNetworkAllocationRange(ctx, zoneID, providerPool.ID, "198.19.0.1", "198.19.0.50"); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("gateway inside range err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.UpdateProviderNetworkAllocationRange(ctx, zoneID, providerPool.ID, "198.20.0.10", "198.20.0.50"); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("outside CIDR err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.UpdateProviderNetworkAllocationRange(ctx, zoneID, providerPool.ID, "198.19.0.20", "198.19.0.200"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("exclude active FIP err = %v, want ErrConflict", err)
	}
	if updated, err := catalogStore.UpdateProviderNetworkAllocationRange(ctx, zoneID, providerPool.ID, "198.19.0.10", "198.19.0.15"); err != nil || updated.IPv4AllocationStart != "198.19.0.10" || updated.IPv4AllocationEnd != "198.19.0.15" {
		t.Fatalf("shrink keeping active FIP = %#v err=%v", updated, err)
	}
	if _, err := catalogStore.DeleteFloatingIP(ctx, projID, poolFIP.ID); err != nil {
		t.Fatalf("DeleteFloatingIP for pool edit: %v", err)
	}
	if _, err := catalogStore.UpdateProviderNetworkAllocationRange(ctx, zoneID, providerPool.ID, "198.19.0.100", "198.19.0.150"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("move range while FIP is still deleting err = %v, want ErrConflict", err)
	}
	if err := catalogStore.MarkFloatingIPReconciled(ctx, poolFIP.ID, poolFIP.DesiredGeneration+1, true); err != nil {
		t.Fatalf("MarkFloatingIPReconciled deleted: %v", err)
	}
	if updated, err := catalogStore.UpdateProviderNetworkAllocationRange(ctx, zoneID, providerPool.ID, "198.19.0.100", "198.19.0.150"); err != nil || updated.IPv4AllocationStart != "198.19.0.100" || updated.IPv4AllocationEnd != "198.19.0.150" {
		t.Fatalf("move range after deleting FIP = %#v err=%v", updated, err)
	}

	vpn, err := catalogStore.CreateVPNTunnel(ctx, catalog.VPNTunnelSpec{
		ProjectID: projID, VPCID: vpcA.ID, Name: "branch-vpn", Protocol: "ipsec", PeerGatewayIP: "198.51.100.1", PeerCIDR: "10.240.0.0/16", PreSharedKey: "super-secret-psk",
	})
	if err != nil || !vpn.HasPSK {
		t.Fatalf("CreateVPNTunnel = %#v err=%v", vpn, err)
	}
	if vpns, err := catalogStore.ListVPNTunnels(ctx, projID); err != nil || len(vpns) != 1 {
		t.Fatalf("ListVPNTunnels = %#v err=%v", vpns, err)
	}
	if err := catalogStore.DeleteVPNTunnel(ctx, projID, vpn.ID); err != nil {
		t.Fatalf("DeleteVPNTunnel: %v", err)
	}

	bgp, err := catalogStore.CreateBGPPeer(ctx, catalog.BGPPeerSpec{
		ProjectID: projID, VPCID: vpcA.ID, Name: "core-bgp", LocalASN: 65001, PeerASN: 65002, PeerIP: "10.200.0.253", HoldTimeSeconds: 90,
	})
	if err != nil || !bgp.AdvertiseSubnets {
		t.Fatalf("CreateBGPPeer = %#v err=%v", bgp, err)
	}
	if bgps, err := catalogStore.ListBGPPeers(ctx, projID); err != nil || len(bgps) != 1 {
		t.Fatalf("ListBGPPeers = %#v err=%v", bgps, err)
	}
	if err := catalogStore.DeleteBGPPeer(ctx, projID, bgp.ID); err != nil {
		t.Fatalf("DeleteBGPPeer: %v", err)
	}

	if usage, err := catalogStore.CaptureUsageSnapshot(ctx, projID); err != nil || len(usage) == 0 {
		t.Fatalf("CaptureUsageSnapshot = %#v err=%v", usage, err)
	}
	if usageList, err := catalogStore.ListUsageRecords(ctx, projID); err != nil || len(usageList) == 0 {
		t.Fatalf("ListUsageRecords = %#v err=%v", usageList, err)
	}
	if _, err := catalogStore.DeleteVPC(ctx, projID, vpcA.ID); err != nil {
		t.Fatalf("DeleteVPC vpc-a: %v", err)
	}
	if _, err := catalogStore.DeleteVPC(ctx, projID, vpcB.ID); err != nil {
		t.Fatalf("DeleteVPC vpc-b: %v", err)
	}

	// 4. Template URL import lifecycle.
	impTplID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.templates
		(id, project_id, name, image_ref, os_type, format, minimum_cpus, minimum_memory_bytes, state)
		VALUES ($1, $2, 'url-import-tpl', 'https://images.example.com/os.raw', 'linux', 'raw', 1, 536870912, 'preparing')`,
		impTplID, projID); err != nil {
		t.Fatal(err)
	}
	impTpl, err := catalogStore.SetTemplateImportSource(ctx, projID, impTplID, "https://images.example.com/os.raw", "")
	if err != nil || impTpl.State != "preparing" || !impTpl.Importing {
		t.Fatalf("SetTemplateImportSource = %#v err=%v", impTpl, err)
	}
	if pending, err := catalogStore.ListPendingTemplateImports(ctx); err != nil || len(pending) == 0 {
		t.Fatalf("ListPendingTemplateImports = %#v err=%v", pending, err)
	}
	if err := catalogStore.RecordVerifiedRawTemplate(ctx, impTplID, 512, rawDigest, "https://images.example.com/other.raw", ""); err != catalog.ErrInvalidState {
		t.Fatalf("RecordVerifiedRawTemplate with stale source = %v, want ErrInvalidState", err)
	}
	if err := catalogStore.RecordTemplateImportError(ctx, impTplID, impTpl.SourceURL, impTpl.SourceSHA256, "transient 503"); err != nil {
		t.Fatalf("RecordTemplateImportError: %v", err)
	}
	impTpl, err = catalogStore.SetTemplateImportSource(ctx, projID, impTplID, "https://images.example.com/os.raw", "")
	if err != nil {
		t.Fatalf("SetTemplateImportSource retry: %v", err)
	}
	if err := catalogStore.RecordVerifiedRawTemplate(ctx, impTplID, 512, rawDigest, impTpl.SourceURL, impTpl.SourceSHA256); err != nil {
		t.Fatalf("RecordVerifiedRawTemplate import: %v", err)
	}
	projectTemplates, err := catalogStore.ListProjectTemplates(ctx, projID)
	if err != nil {
		t.Fatalf("ListProjectTemplates after import: %v", err)
	}
	for _, tpl := range projectTemplates {
		if tpl.ID == impTplID {
			if tpl.State != "ready" || tpl.Importing {
				t.Fatalf("verified template = %#v, want ready and not importing", tpl)
			}
			break
		}
	}

	// 5. ISOs (legacy + Secondary Storage + ISO boot + custom root_disk_bytes + CreateTemplateFromVM), SSH keys, and Invites.
	iso, err := catalogStore.CreateISO(ctx, catalog.ISOSpec{ProjectID: projID, Name: "ubuntu-live", URL: "https://images.example.com/ubuntu.iso", OSType: "linux", SizeBytes: 1024})
	if err != nil || !iso.Bootable {
		t.Fatalf("CreateISO = %#v err=%v", iso, err)
	}
	// Firecracker VMs reject CD-ROM ISO attachment.
	if _, err := catalogStore.AttachISO(ctx, projID, iso.ID, fcVM.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("AttachISO on firecracker VM = %v, want ErrConflict", err)
	}

	// Secondary Storage ISO upload, ISO-boot KVM VM with custom root_disk_bytes, eject ISO, and CreateTemplateFromVM.
	secISO, err := catalogStore.CreateISO(ctx, catalog.ISOSpec{
		ProjectID: projID, Name: "win-installer", OSType: "windows", Architecture: "amd64", UploadPending: true,
	})
	if err != nil || secISO.State != "preparing" || secISO.Stored {
		t.Fatalf("CreateISO upload_pending = %#v err=%v", secISO, err)
	}
	if err := catalogStore.RecordVerifiedISO(ctx, secISO.ID, 4096, rawDigest, "https://images.example.com/other.iso", ""); err != catalog.ErrInvalidState {
		t.Fatalf("RecordVerifiedISO with stale source = %v, want ErrInvalidState", err)
	}
	if err := catalogStore.RecordVerifiedISO(ctx, secISO.ID, 4096, rawDigest, "", ""); err != nil {
		t.Fatalf("RecordVerifiedISO: %v", err)
	}
	const customRootDisk = int64(2) << 30
	const dataDiskSize = int64(2) << 30
	isoVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, projID, catalog.VMCreateSpec{
		Name: "iso-install-vm", ISOID: secISO.ID, OfferingID: vmOfferingID, RootDiskBytes: customRootDisk,
		DataDisks:     []catalog.VMDataDiskSpec{{SizeBytes: dataDiskSize, Format: "qcow2"}},
		StoragePoolID: poolID, IdempotencyKey: "iso-install-vm-create",
	})
	if err != nil {
		t.Fatalf("CreateVM from ISO with custom root disk: %v", err)
	}
	if isoVM.Runtime != "libvirt" || isoVM.ISOID != secISO.ID || isoVM.TemplateID != "" || isoVM.RootDiskBytes != customRootDisk {
		t.Fatalf("isoVM = %#v, want libvirt iso_id=%s empty template_id root_disk=%d", isoVM, secISO.ID, customRootDisk)
	}
	if isos, err := catalogStore.ListISOs(ctx, projID); err != nil {
		t.Fatalf("ListISOs after ISO VM create: %v", err)
	} else {
		attached := false
		for _, item := range isos {
			if item.ID == secISO.ID && item.AttachedVMID == isoVM.ID {
				attached = true
			}
		}
		if !attached {
			t.Fatalf("created ISO VM did not mark ISO attached: %#v", isos)
		}
	}
	if _, err := catalogStore.DetachVMISO(ctx, projID, isoVM.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DetachVMISO while VM is queued = %v, want ErrConflict", err)
	}
	// Claim isoVM's create job (draining any earlier queued jobs on hostID) to verify
	// BootISOID, empty TemplateID, custom RootDiskBytes, and real root_disk_id creation.
	var claimedISOCreate bool
	for i := 0; i < 16; i++ {
		claim, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
		if err != nil {
			t.Fatalf("ClaimHostVMTask(isoVM create): %v", err)
		}
		if !ok {
			break
		}
		if claim.VMID == isoVM.ID && claim.Action == "create" {
			if claim.BootISOID != secISO.ID || claim.TemplateID != "" || claim.RootDiskBytes != customRootDisk {
				t.Fatalf("isoVM create task = %#v, want boot_iso_id=%s empty template_id root_disk=%d", claim, secISO.ID, customRootDisk)
			}
			if len(claim.DataVolumes) != 1 || claim.DataVolumes[0].DeviceName != "vdb" || claim.DataVolumes[0].SizeBytes != dataDiskSize || claim.DataVolumes[0].Format != "qcow2" || claim.DataVolumes[0].StoragePoolID != poolID {
				t.Fatalf("isoVM DataVolumes = %#v, want 1 vdb 2GiB qcow2 on pool %s", claim.DataVolumes, poolID)
			}
			if err := catalogStore.HostCanDownloadISO(ctx, hostID, hostFP, secISO.ID); err != nil {
				t.Fatalf("HostCanDownloadISO: %v", err)
			}
			claimedISOCreate = true
		}
		if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, claim.JobID, claim.FencingToken); err != nil {
			t.Fatalf("CompleteHostVMTask(drain %s/%s): %v", claim.Action, claim.JobID, err)
		}
		if claimedISOCreate {
			break
		}
	}
	if !claimedISOCreate {
		t.Fatalf("did not claim create task for isoVM %s", isoVM.ID)
	}
	if err := catalogStore.DeleteISO(ctx, projID, secISO.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteISO while referenced by VM iso_id = %v, want ErrConflict", err)
	}
	if _, err := catalogStore.DetachVMISO(ctx, projID, isoVM.ID); err != nil {
		t.Fatalf("DetachVMISO: %v", err)
	}
	// Stored ISO attachment updates both the ISO and VM records atomically.
	if _, err := catalogStore.AttachISO(ctx, projID, secISO.ID, isoVM.ID); err != nil {
		t.Fatalf("AttachISO on libvirt VM: %v", err)
	}
	if err := catalogStore.DeleteISO(ctx, projID, secISO.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteISO while attached = %v, want ErrConflict", err)
	}
	if _, err := catalogStore.DetachISO(ctx, projID, secISO.ID); err != nil {
		t.Fatalf("DetachISO: %v", err)
	}
	// Legacy URL-only ISOs cannot be mounted as a CD-ROM.
	if _, err := catalogStore.AttachISO(ctx, projID, iso.ID, isoVM.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("AttachISO legacy URL-only ISO = %v, want ErrConflict", err)
	}
	if err := catalogStore.DeleteISO(ctx, projID, iso.ID); err != nil {
		t.Fatalf("DeleteISO legacy URL-only ISO: %v", err)
	}
	if _, err := catalogStore.CreateTemplateFromVM(ctx, adminIdentity, catalog.CreateTemplateFromVMSpec{
		ProjectID: projID, VMID: isoVM.ID, Name: "wrong-arch", OSType: "windows", Architecture: "arm64",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("CreateTemplateFromVM with mismatched architecture = %v, want ErrInvalidSpecification", err)
	}
	// Export the stopped isoVM into a reusable template.
	exportedTpl, err := catalogStore.CreateTemplateFromVM(ctx, adminIdentity, catalog.CreateTemplateFromVMSpec{
		ProjectID: projID, VMID: isoVM.ID, Name: "win-golden", OSType: "windows", Architecture: "amd64",
		MinimumCPUs: 2, MinimumMemoryBytes: 1 << 30,
	})
	if err != nil || exportedTpl.State != "preparing" || exportedTpl.SourceVMID != isoVM.ID || !exportedTpl.Importing {
		t.Fatalf("CreateTemplateFromVM = %#v err=%v", exportedTpl, err)
	}
	stTask, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
	if err != nil || !ok || stTask.Action != "vm_export_template" || stTask.Storage == nil || stTask.Storage.TemplateID != exportedTpl.ID {
		t.Fatalf("ClaimHostVMTask vm_export_template = (%#v, %t, %v)", stTask, ok, err)
	}
	if err := catalogStore.HostCanUploadExportTemplate(ctx, hostID, hostFP, stTask.JobID, stTask.FencingToken, exportedTpl.ID); err != nil {
		t.Fatalf("HostCanUploadExportTemplate: %v", err)
	}
	if err := catalogStore.RecordVerifiedRawTemplate(ctx, exportedTpl.ID, 4096, rawDigest, "", ""); err != nil {
		t.Fatalf("RecordVerifiedRawTemplate exported: %v", err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, stTask.JobID, stTask.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask vm_export_template: %v", err)
	}
	if err := catalogStore.DeleteISO(ctx, projID, secISO.ID); err != nil {
		t.Fatalf("DeleteISO after DetachVMISO: %v", err)
	}

	sshKey, _, err := catalogStore.CreateSSHKey(ctx, catalog.SSHKeySpec{
		ProjectID: projID, Name: "ops-key", PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@example.com",
	})
	if err != nil || sshKey.Fingerprint == "" {
		t.Fatalf("CreateSSHKey = %#v err=%v", sshKey, err)
	}
	if keys, err := catalogStore.ListSSHKeys(ctx, projID); err != nil || len(keys) != 1 {
		t.Fatalf("ListSSHKeys = %#v err=%v", keys, err)
	}
	sshVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, projID, catalog.VMCreateSpec{
		Name: "ssh-injected-vm", TemplateID: vmTemplateID, OfferingID: vmOfferingID, StoragePoolID: poolID,
		SSHKeyIDs: []string{sshKey.ID}, IdempotencyKey: "ssh-injected-vm",
	})
	if err != nil {
		t.Fatalf("CreateVM with SSHKeyIDs: %v", err)
	}
	var cloudInit string
	var cloudInitEncrypted bool
	if err := pool.QueryRow(ctx, `SELECT cloud_init_user_data, cloud_init_encrypted FROM latticeve.virtual_machines WHERE id = $1`, sshVM.ID).Scan(&cloudInit, &cloudInitEncrypted); err != nil {
		t.Fatalf("query sshVM cloud_init_user_data: %v", err)
	}
	if !cloudInitEncrypted || strings.Contains(cloudInit, "ops@example.com") {
		t.Fatalf("expected encrypted cloud_init_user_data without plaintext, enc=%v val=%q", cloudInitEncrypted, cloudInit)
	}
	decryptedCloudInit, err := decryptScopedText("k3s_vm_bootstrap", "virtual_machines:cloud_init_user_data:"+sshVM.ID, cloudInit, true)
	if err != nil || !strings.Contains(decryptedCloudInit, "ops@example.com") {
		t.Fatalf("decrypted cloud_init_user_data missing injected SSH key: %q err=%v", decryptedCloudInit, err)
	}
	if err := catalogStore.DeleteSSHKey(ctx, projID, sshKey.ID); err != nil {
		t.Fatalf("DeleteSSHKey: %v", err)
	}

	inv, rawInvTok, err := catalogStore.CreateInvite(ctx, adminIdentity, catalog.InviteSpec{
		Scope: "project", ScopeID: projID, Email: "new-dev@example.com", Role: "project_reader", ExpiresInHours: 24,
	})
	if err != nil || rawInvTok == "" {
		t.Fatalf("CreateInvite = %#v tok=%t err=%v", inv, rawInvTok != "", err)
	}
	if invs, err := catalogStore.ListInvites(ctx, "project", projID); err != nil || len(invs) != 1 {
		t.Fatalf("ListInvites = %#v err=%v", invs, err)
	}
	invitee := catalog.Principal{Issuer: issuer, Subject: "new-dev-user", Type: "user"}
	accepted, member, err := catalogStore.AcceptInvite(ctx, invitee, rawInvTok)
	if err != nil || accepted.State != "accepted" || member.Role != "project_reader" {
		t.Fatalf("AcceptInvite = (%#v, %#v, %v)", accepted, member, err)
	}
	inv2, _, err := catalogStore.CreateInvite(ctx, adminIdentity, catalog.InviteSpec{
		Scope: "project", ScopeID: projID, Email: "revoked-dev@example.com", Role: "project_reader",
	})
	if err != nil {
		t.Fatalf("CreateInvite 2: %v", err)
	}
	if err := catalogStore.RevokeInvite(ctx, "project", projID, inv2.ID); err != nil {
		t.Fatalf("RevokeInvite: %v", err)
	}
	disabledInvitePrincipalID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.principals (id, issuer, subject, principal_type, state)
		VALUES ($1, $2, 'disabled-invite-user', 'user', 'disabled')`, disabledInvitePrincipalID, issuer); err != nil {
		t.Fatalf("create disabled invite principal: %v", err)
	}
	_, disabledInviteToken, err := catalogStore.CreateInvite(ctx, adminIdentity, catalog.InviteSpec{
		Scope: "project", ScopeID: projID, Email: "disabled-dev@example.com", Role: "project_reader",
	})
	if err != nil {
		t.Fatalf("CreateInvite disabled: %v", err)
	}
	if _, _, err := catalogStore.AcceptInvite(ctx, catalog.Principal{Issuer: issuer, Subject: "disabled-invite-user", Type: "user"}, disabledInviteToken); !errors.Is(err, catalog.ErrForbidden) {
		t.Fatalf("disabled AcceptInvite err = %v, want ErrForbidden", err)
	}

	// Verify deleting a VM automatically detaches any attached data volumes so they are not orphaned.
	orphanVM, _, err := catalogStore.CreateVM(ctx, adminIdentity, projID, catalog.VMCreateSpec{
		Name: "orphan-vol-check", TemplateID: vmTemplateID, OfferingID: vmOfferingID, StoragePoolID: poolID,
		IdempotencyKey: "orphan-vol-check-create",
	})
	if err != nil {
		t.Fatalf("CreateVM(orphan-vol-check): %v", err)
	}
	for {
		createClaim, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
		if err != nil || !ok {
			t.Fatalf("ClaimHostVMTask(orphan-vol-check create): vmHost=%s host=%s ok=%t err=%v", orphanVM.HostID, hostID, ok, err)
		}
		if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, createClaim.JobID, createClaim.FencingToken); err != nil {
			t.Fatalf("CompleteHostVMTask(orphan-vol-check create): %v", err)
		}
		if createClaim.VMID == orphanVM.ID && createClaim.Action == "create" {
			break
		}
	}
	attachedVol, err := catalogStore.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: projID, ZoneID: zoneID, StoragePoolID: poolID, Name: "orphan-check-vol", SizeBytes: 1 << 30, Format: "raw",
	})
	if err != nil {
		t.Fatalf("CreateVolume(orphan-check-vol): %v", err)
	}
	if _, err := catalogStore.AttachVolume(ctx, projID, attachedVol.ID, orphanVM.ID, "vdb"); err != nil {
		t.Fatalf("AttachVolume(orphan-check-vol): %v (volState=%s vmState=%s vmHost=%s)", err, attachedVol.State, orphanVM.State, orphanVM.HostID)
	}
	if _, _, err := catalogStore.QueueVMAction(ctx, adminIdentity, projID, orphanVM.ID, "delete", "orphan-vol-check-delete"); err != nil {
		t.Fatalf("QueueVMAction(delete orphan-vol-check): %v", err)
	}
	for {
		delClaim, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
		if err != nil || !ok {
			t.Fatalf("ClaimHostVMTask(orphan-vol-check delete): ok=%t err=%v", ok, err)
		}
		if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, delClaim.JobID, delClaim.FencingToken); err != nil {
			t.Fatalf("CompleteHostVMTask(orphan-vol-check delete): %v", err)
		}
		if delClaim.VMID == orphanVM.ID && delClaim.Action == "delete" {
			break
		}
	}
	volsAfterDel, err := catalogStore.ListVolumes(ctx, projID)
	if err != nil {
		t.Fatalf("ListVolumes after VM delete: %v", err)
	}
	foundDetached := false
	for _, v := range volsAfterDel {
		if v.ID == attachedVol.ID {
			if v.State != "available" || v.AttachedVMID != "" {
				t.Fatalf("volume after VM delete = %#v, want available and detached", v)
			}
			foundDetached = true
		}
	}
	if !foundDetached {
		t.Fatalf("volume %s missing after VM delete", attachedVol.ID)
	}
	if err := catalogStore.DeleteVolume(ctx, projID, attachedVol.ID); err != nil {
		t.Fatalf("DeleteVolume after VM delete: %v", err)
	}
	if tag, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET host_id = $2 WHERE resource_id = $1 AND action = 'volume_delete' AND status = 'queued'`, attachedVol.ID, hostID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("expected 1 queued volume_delete job for %s, rows=%d err=%v", attachedVol.ID, tag.RowsAffected(), err)
	}
	delVolTask, ok, err := catalogStore.ClaimHostVMTask(ctx, hostID, hostFP, time.Minute)
	if err != nil || !ok || delVolTask.Action != "volume_delete" {
		t.Fatalf("ClaimHostVMTask(volume_delete) = (%#v, %t, %v)", delVolTask, ok, err)
	}
	if err := catalogStore.CompleteHostVMTask(ctx, hostID, hostFP, delVolTask.JobID, delVolTask.FencingToken); err != nil {
		t.Fatalf("CompleteHostVMTask(volume_delete): %v", err)
	}

	// Verify unreferenced templates can be deleted while referenced/mismatched
	// templates are rejected, allowing provider create-failure cleanup.
	unusedTemplate, err := catalogStore.CreateTemplate(ctx, catalog.TemplateSpec{
		Name: "template-delete-check", ImageRef: "local://unused", OSType: "linux", Format: "raw",
		MinimumCPUs: 1, MinimumMemoryBytes: 1 << 30,
	})
	if err != nil {
		t.Fatalf("CreateTemplate(template-delete-check): %v", err)
	}
	if err := catalogStore.DeleteTemplate(ctx, projID, unusedTemplate.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("DeleteTemplate project mismatch err = %v, want ErrNotFound", err)
	}
	if err := catalogStore.DeleteTemplate(ctx, "", unusedTemplate.ID); err != nil {
		t.Fatalf("DeleteTemplate unreferenced: %v", err)
	}
	if err := catalogStore.DeleteTemplate(ctx, "", unusedTemplate.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("DeleteTemplate repeat err = %v, want ErrNotFound", err)
	}
	if err := catalogStore.DeleteTemplate(ctx, "", vmTemplateID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteTemplate referenced err = %v, want ErrConflict", err)
	}

	// Verify rename and safe-delete guards for zones, projects, and VPCs.
	emptyZone, err := catalogStore.CreateZone(ctx, "rename-del-zone-a", "initial")
	if err != nil {
		t.Fatalf("CreateZone(rename-del-zone-a): %v", err)
	}
	otherZone, err := catalogStore.CreateZone(ctx, "rename-del-zone-b", "")
	if err != nil {
		t.Fatalf("CreateZone(rename-del-zone-b): %v", err)
	}
	if _, err := catalogStore.UpdateZone(ctx, emptyZone.ID, "rename-del-zone-b", "dup"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("UpdateZone duplicate err = %v, want ErrConflict", err)
	}
	updatedZone, err := catalogStore.UpdateZone(ctx, emptyZone.ID, "rename-del-zone-a2", "updated desc")
	if err != nil || updatedZone.Name != "rename-del-zone-a2" || updatedZone.Description != "updated desc" {
		t.Fatalf("UpdateZone = %#v err=%v", updatedZone, err)
	}
	if err := catalogStore.DeleteZone(ctx, zoneID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteZone with active resources err = %v, want ErrConflict", err)
	}
	if err := catalogStore.DeleteZone(ctx, otherZone.ID); err != nil {
		t.Fatalf("DeleteZone empty otherZone: %v", err)
	}

	var acctID string
	if err := pool.QueryRow(ctx, `SELECT account_id::text FROM latticeve.projects WHERE id = $1`, projID).Scan(&acctID); err != nil {
		t.Fatalf("lookup account_id for project test: %v", err)
	}
	emptyProj, err := catalogStore.CreateProject(ctx, acctID, "rename-del-proj-a", nil)
	if err != nil {
		t.Fatalf("CreateProject(rename-del-proj-a): %v", err)
	}
	otherProj, err := catalogStore.CreateProject(ctx, acctID, "rename-del-proj-b", nil)
	if err != nil {
		t.Fatalf("CreateProject(rename-del-proj-b): %v", err)
	}
	if _, err := catalogStore.UpdateProject(ctx, emptyProj.ID, "rename-del-proj-b"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("UpdateProject duplicate err = %v, want ErrConflict", err)
	}
	updatedProj, err := catalogStore.UpdateProject(ctx, emptyProj.ID, "rename-del-proj-a2")
	if err != nil || updatedProj.Name != "rename-del-proj-a2" {
		t.Fatalf("UpdateProject = %#v err=%v", updatedProj, err)
	}
	if err := catalogStore.DeleteProject(ctx, projID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteProject with active resources err = %v, want ErrConflict", err)
	}
	// VPC rename, duplicate conflict, and VPN/BGP delete guard inside emptyProj before deleting emptyProj.
	vpcOne, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: emptyProj.ID, ZoneID: emptyZone.ID, Name: "rd-vpc-1", CIDR: "10.220.0.0/16",
	})
	if err != nil {
		t.Fatalf("CreateVPC(rd-vpc-1): %v", err)
	}
	vpcTwo, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: emptyProj.ID, ZoneID: emptyZone.ID, Name: "rd-vpc-2", CIDR: "10.221.0.0/16",
	})
	if err != nil {
		t.Fatalf("CreateVPC(rd-vpc-2): %v", err)
	}
	if _, err := catalogStore.UpdateVPC(ctx, emptyProj.ID, vpcOne.ID, "rd-vpc-2"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("UpdateVPC duplicate err = %v, want ErrConflict", err)
	}
	renamedVPC, err := catalogStore.UpdateVPC(ctx, emptyProj.ID, vpcOne.ID, "rd-vpc-1-renamed")
	if err != nil || renamedVPC.Name != "rd-vpc-1-renamed" {
		t.Fatalf("UpdateVPC = %#v err=%v", renamedVPC, err)
	}
	// Project with active VPCs must reject deletion.
	if err := catalogStore.DeleteProject(ctx, emptyProj.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteProject with VPC err = %v, want ErrConflict", err)
	}
	// Zone with active VPC must reject deletion.
	if err := catalogStore.DeleteZone(ctx, emptyZone.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteZone with VPC err = %v, want ErrConflict", err)
	}
	// VPN tunnel referencing vpcOne must block DeleteVPC.
	rdVPN, err := catalogStore.CreateVPNTunnel(ctx, catalog.VPNTunnelSpec{
		ProjectID: emptyProj.ID, VPCID: vpcOne.ID, Name: "rd-vpn",
		PeerGatewayIP: "203.0.113.10", PeerCIDR: "10.250.0.0/16", PreSharedKey: "super-secret-psk-1234",
	})
	if err != nil {
		t.Fatalf("CreateVPNTunnel: %v", err)
	}
	if _, err := catalogStore.DeleteVPC(ctx, emptyProj.ID, vpcOne.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteVPC with VPN tunnel err = %v, want ErrConflict", err)
	}
	if err := catalogStore.DeleteVPNTunnel(ctx, emptyProj.ID, rdVPN.ID); err != nil {
		t.Fatalf("DeleteVPNTunnel: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.vpn_tunnels WHERE id = $1`, rdVPN.ID); err != nil {
		t.Fatalf("cleanup vpn_tunnels: %v", err)
	}
	// BGP peer referencing vpcTwo must block DeleteVPC.
	rdBGP, err := catalogStore.CreateBGPPeer(ctx, catalog.BGPPeerSpec{
		ProjectID: emptyProj.ID, VPCID: vpcTwo.ID, Name: "rd-bgp",
		LocalASN: 64512, PeerASN: 64513, PeerIP: "198.51.100.1",
	})
	if err != nil {
		t.Fatalf("CreateBGPPeer: %v", err)
	}
	if _, err := catalogStore.DeleteVPC(ctx, emptyProj.ID, vpcTwo.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteVPC with BGP peer err = %v, want ErrConflict", err)
	}
	if err := catalogStore.DeleteBGPPeer(ctx, emptyProj.ID, rdBGP.ID); err != nil {
		t.Fatalf("DeleteBGPPeer: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.bgp_peers WHERE id = $1`, rdBGP.ID); err != nil {
		t.Fatalf("cleanup bgp_peers: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.vpcs WHERE project_id = $1`, emptyProj.ID); err != nil {
		t.Fatalf("cleanup vpcs: %v", err)
	}
	if err := catalogStore.DeleteProject(ctx, otherProj.ID); err != nil {
		t.Fatalf("DeleteProject empty otherProj: %v", err)
	}
	if err := catalogStore.DeleteProject(ctx, emptyProj.ID); err != nil {
		t.Fatalf("DeleteProject emptyProj after cleanup: %v", err)
	}
	if err := catalogStore.DeleteZone(ctx, emptyZone.ID); err != nil {
		t.Fatalf("DeleteZone emptyZone after cleanup: %v", err)
	}

	// Wave 1 hardening invariants: VPC route next-hop validation, LB VIP vs subnet GW/IPAM,
	// port deletion with associated FIP + port-forwarding rule, and honest VPN/BGP states.
	w1Zone, err := catalogStore.CreateZone(ctx, "wave1-zone", "")
	if err != nil {
		t.Fatalf("CreateZone wave1: %v", err)
	}
	w1Proj, err := catalogStore.CreateProject(ctx, acctID, "wave1-proj", nil)
	if err != nil {
		t.Fatalf("CreateProject wave1: %v", err)
	}
	w1Prov, err := catalogStore.CreateProviderNetwork(ctx, catalog.ProviderNetworkSpec{
		ZoneID: w1Zone.ID, Name: "w1-ext", PhysicalNetwork: "physw1", MTU: 1500,
		IPv4CIDR: "198.18.10.0/24", IPv4Gateway: "198.18.10.1",
		IPv4AllocationStart: "198.18.10.10", IPv4AllocationEnd: "198.18.10.20",
	})
	if err != nil {
		t.Fatalf("CreateProviderNetwork w1: %v", err)
	}
	if _, err := catalogStore.SetProviderNetworkState(ctx, w1Zone.ID, w1Prov.ID, "enabled"); err != nil {
		t.Fatalf("SetProviderNetworkState w1: %v", err)
	}
	w1VPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: w1Proj.ID, ZoneID: w1Zone.ID, Name: "w1-vpc", CIDR: "10.220.0.0/16",
		ExternalProviderNetworkID: w1Prov.ID,
	})
	if err != nil {
		t.Fatalf("CreateVPC w1: %v", err)
	}
	if _, err := catalogStore.AddVPCRoute(ctx, catalog.VPCRouteSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, DestinationCIDR: "172.30.0.0/16", NextHop: "169.254.1.2",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("AddVPCRoute link-local next_hop err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.AddVPCRoute(ctx, catalog.VPCRouteSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, DestinationCIDR: "172.30.0.0/16", NextHop: "198.51.100.99",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("AddVPCRoute foreign next_hop err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.AddVPCRoute(ctx, catalog.VPCRouteSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, DestinationCIDR: "172.30.0.0/16", NextHop: "10.220.1.254",
	}); err != nil {
		t.Fatalf("AddVPCRoute in-VPC next_hop err = %v", err)
	}
	w1Off, err := catalogStore.CreateNetworkOffering(ctx, catalog.NetworkOfferingSpec{
		Name: "w1-routed", Topology: "routed", IPv4Enabled: true, DHCP4Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateNetworkOffering w1: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.network_offerings SET state = 'enabled' WHERE id = $1`, w1Off.ID); err != nil {
		t.Fatalf("enable network offering w1: %v", err)
	}
	w1NetID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	w1Net, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: w1NetID, ProjectID: w1Proj.ID, ZoneID: w1Zone.ID, OfferingID: w1Off.ID, VPCID: w1VPC.ID,
		Name: "w1-sub", IPv4CIDR: "10.220.1.0/24", IPv4Gateway: "10.220.1.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork w1: %v", err)
	}
	// LB VIP must reject subnet gateway.
	if _, err := catalogStore.CreateLoadBalancer(ctx, catalog.LoadBalancerSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, Name: "w1-lb-gw", VIP: "10.220.1.1", Protocol: "tcp", VIPPort: 80,
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("CreateLoadBalancer at subnet GW err = %v, want ErrInvalidSpecification", err)
	}
	w1PortID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	w1OwnerID, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, state, cpus, memory_bytes, root_disk_bytes)
		VALUES ($1, $2, 'w1-vm-1', $3, $4, 'libvirt', 'stopped', 1, 1073741824, 10737418240)`,
		w1OwnerID, w1Proj.ID, vmTemplateID, vmOfferingID); err != nil {
		t.Fatalf("insert w1-vm-1: %v", err)
	}
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{
		ID: w1PortID, ProjectID: w1Proj.ID, NetworkID: w1Net.ID, OwnerType: "vm", OwnerID: w1OwnerID, MAC: "02:aa:bb:cc:dd:01",
	}); err != nil {
		t.Fatalf("CreatePort w1: %v", err)
	}
	if _, err := portStore.AllocateAddress(ctx, w1PortID, "10.220.1.10", "private"); err != nil {
		t.Fatalf("AllocateAddress w1: %v", err)
	}
	// LB VIP must reject already-allocated VM IP.
	if _, err := catalogStore.CreateLoadBalancer(ctx, catalog.LoadBalancerSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, Name: "w1-lb-dup", VIP: "10.220.1.10", Protocol: "tcp", VIPPort: 80,
	}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("CreateLoadBalancer at allocated IP err = %v, want ErrConflict", err)
	}
	// VPC LB VIP must block private IP allocation on the subnet.
	if _, err := catalogStore.CreateLoadBalancer(ctx, catalog.LoadBalancerSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, Name: "w1-lb-ok", VIP: "10.220.1.50", Protocol: "tcp", VIPPort: 443,
	}); err != nil {
		t.Fatalf("CreateLoadBalancer valid: %v", err)
	}
	w1Port2ID, _ := newUUID()
	w1Owner2ID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, state, cpus, memory_bytes, root_disk_bytes)
		VALUES ($1, $2, 'w1-vm-2', $3, $4, 'libvirt', 'stopped', 1, 1073741824, 10737418240)`,
		w1Owner2ID, w1Proj.ID, vmTemplateID, vmOfferingID); err != nil {
		t.Fatalf("insert w1-vm-2: %v", err)
	}
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{
		ID: w1Port2ID, ProjectID: w1Proj.ID, NetworkID: w1Net.ID, OwnerType: "vm", OwnerID: w1Owner2ID, MAC: "02:aa:bb:cc:dd:02",
	}); err != nil {
		t.Fatalf("CreatePort w1 2: %v", err)
	}
	if _, err := portStore.AllocateAddress(ctx, w1Port2ID, "10.220.1.50", "private"); !errors.Is(err, networking.ErrAddressInUse) {
		t.Fatalf("AllocateAddress at VPC LB VIP err = %v, want ErrAddressInUse", err)
	}
	// Port forwarding validates target_ip ownership and starts pending; deleting associated port disassociates FIP cleanly.
	w1FIP, err := catalogStore.CreateFloatingIP(ctx, catalog.FloatingIPCreateSpec{
		ProjectID: w1Proj.ID, ZoneID: w1Zone.ID, ProviderNetworkID: w1Prov.ID, PortID: w1PortID,
	})
	if err != nil {
		t.Fatalf("CreateFloatingIP w1: %v", err)
	}
	if _, err := catalogStore.CreatePortForwardingRule(ctx, catalog.PortForwardingRuleSpec{
		ProjectID: w1Proj.ID, FloatingIPID: w1FIP.ID, Name: "bad-target", Protocol: "tcp", PublicPort: 8080, TargetIP: "192.0.2.50", PrivatePort: 80,
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("CreatePortForwardingRule foreign target_ip err = %v, want ErrInvalidSpecification", err)
	}
	w1PF, err := catalogStore.CreatePortForwardingRule(ctx, catalog.PortForwardingRuleSpec{
		ProjectID: w1Proj.ID, FloatingIPID: w1FIP.ID, Name: "ok-target", Protocol: "tcp", PublicPort: 8080, TargetIP: "10.220.1.10", PrivatePort: 80,
	})
	if err != nil || w1PF.State != "pending" {
		t.Fatalf("CreatePortForwardingRule valid = %#v err=%v", w1PF, err)
	}
	if err := catalogStore.MarkPortForwardingRuleReconciled(ctx, w1PF.ID, 1, false); err != nil {
		t.Fatalf("MarkPortForwardingRuleReconciled: %v", err)
	}
	if err := portStore.MarkPortDeleting(ctx, w1PortID, "vm", w1OwnerID); err != nil {
		t.Fatalf("MarkPortDeleting w1: %v", err)
	}
	if err := catalogStore.MarkPortReconciled(ctx, w1PortID, 2, true); err != nil {
		t.Fatalf("MarkPortReconciled deleted with FIP+PF failed: %v", err)
	}
	var fipPortCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.floating_ips WHERE id = $1 AND port_id IS NULL AND state = 'pending'`, w1FIP.ID).Scan(&fipPortCount); err != nil || fipPortCount != 1 {
		t.Fatalf("expected FIP disassociated and pending after port delete, count=%d err=%v", fipPortCount, err)
	}
	var pfPendingCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.port_forwarding_rules WHERE id = $1 AND state = 'pending' AND observed_generation < desired_generation`, w1PF.ID).Scan(&pfPendingCount); err != nil || pfPendingCount != 1 {
		t.Fatalf("expected PF rule re-queued after FIP disassociation, count=%d err=%v", pfPendingCount, err)
	}
	// VPN/BGP start pending/disabled rather than falsely claiming ready/active.
	w1VPN, err := catalogStore.CreateVPNTunnel(ctx, catalog.VPNTunnelSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, Name: "w1-vpn",
		PeerGatewayIP: "203.0.113.42", PeerCIDR: "10.251.0.0/16", PreSharedKey: "secret-w1-psk",
	})
	if err != nil || w1VPN.State != "pending" {
		t.Fatalf("CreateVPNTunnel w1 = %#v err=%v", w1VPN, err)
	}
	w1BGP, err := catalogStore.CreateBGPPeer(ctx, catalog.BGPPeerSpec{
		ProjectID: w1Proj.ID, VPCID: w1VPC.ID, Name: "w1-bgp",
		LocalASN: 64512, PeerASN: 64513, PeerIP: "198.51.100.42",
	})
	if err != nil || w1BGP.State != "disabled" {
		t.Fatalf("CreateBGPPeer w1 = %#v err=%v", w1BGP, err)
	}

	// Wave 2 hardening invariants:
	// #9: retiring a CA revokes certificates issued by it.
	var oldCAFP, newCAFP, hostCertFP [32]byte
	oldCAFP[0], newCAFP[0], hostCertFP[0] = 0x71, 0x72, 0x73
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.installation_ca_certificates (fingerprint, certificate_pem, state, not_after)
		VALUES ($1, 'old-ca', 'retiring', now() + interval '1 day'), ($2, 'new-ca', 'active', now() + interval '1 day')
		ON CONFLICT (fingerprint) DO UPDATE SET state = EXCLUDED.state`, oldCAFP[:], newCAFP[:]); err != nil {
		// Replace any existing active CA row for this isolated test, then restore it.
		var prevActive []byte
		_ = pool.QueryRow(ctx, `SELECT fingerprint FROM latticeve.installation_ca_certificates WHERE state = 'active'`).Scan(&prevActive)
		if _, err := pool.Exec(ctx, `UPDATE latticeve.installation_ca_certificates SET state = 'retiring' WHERE state = 'active'`); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO latticeve.installation_ca_certificates (fingerprint, certificate_pem, state, not_after)
			VALUES ($1, 'old-ca', 'retiring', now() + interval '1 day'), ($2, 'new-ca', 'active', now() + interval '1 day')`, oldCAFP[:], newCAFP[:]); err != nil {
			t.Fatalf("insert wave2 test CAs: %v", err)
		}
		defer func() {
			_, _ = pool.Exec(ctx, `DELETE FROM latticeve.installation_ca_certificates WHERE fingerprint IN ($1, $2)`, oldCAFP[:], newCAFP[:])
			if len(prevActive) > 0 {
				_, _ = pool.Exec(ctx, `UPDATE latticeve.installation_ca_certificates SET state = 'active' WHERE fingerprint = $1`, prevActive)
			}
		}()
	} else {
		defer pool.Exec(ctx, `DELETE FROM latticeve.installation_ca_certificates WHERE fingerprint IN ($1, $2)`, oldCAFP[:], newCAFP[:])
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.host_agent_certificates (fingerprint, host_id, serial_number, not_after, issuer_ca_fingerprint)
		VALUES ($1, $2, 'w2-serial-73', now() + interval '1 day', $3)`, hostCertFP[:], hostID, oldCAFP[:]); err != nil {
		t.Fatalf("insert wave2 host cert: %v", err)
	}
	defer pool.Exec(ctx, `DELETE FROM latticeve.host_agent_certificates WHERE fingerprint = $1`, hostCertFP[:])
	if err := catalogStore.VerifyHostCertificate(ctx, hostID, hostCertFP[:]); err != nil {
		t.Fatalf("VerifyHostCertificate before CA retire err = %v", err)
	}
	if _, err := catalogStore.RetireAgentCA(ctx, oldCAFP[:]); err != nil {
		t.Fatalf("RetireAgentCA oldCAFP err = %v", err)
	}
	if err := catalogStore.VerifyHostCertificate(ctx, hostID, hostCertFP[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("VerifyHostCertificate after CA retire err = %v, want ErrNotFound", err)
	}

	// #10: CreateVM encrypts cloud_init_user_data and omits plaintext from jobs.request.
	t.Setenv("LATTICEVE_SECRET_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	secretUserData := "#cloud-config\npassword: super-secret-wave2-pw\n"
	w2VM, w2JobID, err := catalogStore.CreateVM(ctx, adminIdentity, w1Proj.ID, catalog.VMCreateSpec{
		Name: "w2-cloudinit-vm", TemplateID: vmTemplateID, OfferingID: vmOfferingID,
		CloudInitUserData: secretUserData, IdempotencyKey: "w2-cloudinit-key-1",
	})
	if err != nil {
		t.Fatalf("CreateVM w2 cloud-init: %v", err)
	}
	var storedUD string
	var isEnc bool
	if err := pool.QueryRow(ctx, `SELECT cloud_init_user_data, cloud_init_encrypted FROM latticeve.virtual_machines WHERE id = $1`, w2VM.ID).Scan(&storedUD, &isEnc); err != nil {
		t.Fatalf("query w2 vm cloud-init: %v", err)
	}
	if !isEnc || strings.Contains(storedUD, "super-secret-wave2-pw") {
		t.Fatalf("expected encrypted cloud_init_user_data without plaintext, enc=%v val=%q", isEnc, storedUD)
	}
	var jobReqText string
	if err := pool.QueryRow(ctx, `SELECT request::text FROM latticeve.jobs WHERE id = $1`, w2JobID).Scan(&jobReqText); err != nil {
		t.Fatalf("query w2 job request: %v", err)
	}
	if strings.Contains(jobReqText, "super-secret-wave2-pw") {
		t.Fatalf("jobs.request leaked plaintext cloud-init user data: %s", jobReqText)
	}

	// #11: AcceptInvite records authorization_audit and rejects disabled scope.
	w2InvProj, err := catalogStore.CreateProject(ctx, acctID, "w2-invite-proj", nil)
	if err != nil {
		t.Fatalf("CreateProject w2InvProj: %v", err)
	}
	_, w2InvTok, err := catalogStore.CreateInvite(ctx, adminIdentity, catalog.InviteSpec{
		Scope: "project", ScopeID: w2InvProj.ID, Email: "w2-invitee@example.com", Role: "project_reader",
	})
	if err != nil {
		t.Fatalf("CreateInvite w2: %v", err)
	}
	w2Invitee := catalog.Principal{Issuer: issuer, Subject: "w2-invitee-user", Type: "user"}
	if _, _, err := catalogStore.AcceptInvite(ctx, w2Invitee, w2InvTok); err != nil {
		t.Fatalf("AcceptInvite w2: %v", err)
	}
	var auditCnt int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.authorization_audit a
		JOIN latticeve.principals p ON p.id = a.target_id
		WHERE a.scope_type = 'project' AND a.scope_id = $1 AND p.subject = $2 AND a.action = 'grant' AND a.role = 'project_reader'`,
		w2InvProj.ID, w2Invitee.Subject).Scan(&auditCnt); err != nil || auditCnt != 1 {
		t.Fatalf("expected 1 authorization_audit row for AcceptInvite, got %d err=%v", auditCnt, err)
	}

	// #12: Deleting a project preserves events with project_id = NULL.
	w2EvProj, err := catalogStore.CreateProject(ctx, acctID, "w2-event-proj", nil)
	if err != nil {
		t.Fatalf("CreateProject w2EvProj: %v", err)
	}
	w2EvID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.events (id, project_id, actor_issuer, actor_subject, category, action, resource_type, resource_id, level, message)
		VALUES ($1, $2::uuid, $3, $4, 'iam', 'test', 'projects', $2::text, 'info', 'before delete')`,
		w2EvID, w2EvProj.ID, adminIdentity.Issuer, adminIdentity.Subject); err != nil {
		t.Fatalf("insert w2 event: %v", err)
	}
	if err := catalogStore.DeleteProject(ctx, w2EvProj.ID); err != nil {
		t.Fatalf("DeleteProject w2EvProj: %v", err)
	}
	var preservedNull bool
	if err := pool.QueryRow(ctx, `SELECT project_id IS NULL FROM latticeve.events WHERE id = $1`, w2EvID).Scan(&preservedNull); err != nil || !preservedNull {
		t.Fatalf("expected event preserved with project_id NULL after project delete, preservedNull=%v err=%v", preservedNull, err)
	}

	// #13: Unprovisioned principal cannot create API keys; provisioned principal is capped at 25.
	ghost := catalog.Principal{Issuer: issuer, Subject: "w2-ghost-no-principal", Type: "user"}
	if _, _, err := catalogStore.CreateAPIKey(ctx, ghost, catalog.APIKeySpec{Name: "ghost-key"}); !errors.Is(err, catalog.ErrForbidden) {
		t.Fatalf("unprovisioned CreateAPIKey err = %v, want ErrForbidden", err)
	}
	for i := 0; i < 25; i++ {
		if _, _, err := catalogStore.CreateAPIKey(ctx, w2Invitee, catalog.APIKeySpec{Name: fmt.Sprintf("k-%d", i)}); err != nil {
			t.Fatalf("CreateAPIKey %d err = %v", i, err)
		}
	}
	if _, _, err := catalogStore.CreateAPIKey(ctx, w2Invitee, catalog.APIKeySpec{Name: "k-25"}); !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("26th CreateAPIKey err = %v, want ErrQuotaExceeded", err)
	}

	// Wave 3 hardening invariants:
	// #18: Online volume resize reserves pending_size_bytes against storage_bytes quota.
	w3QuotaProj, err := catalogStore.CreateProject(ctx, acctID, "w3-storage-proj", map[string]int64{"storage_bytes": 16 << 30})
	if err != nil {
		t.Fatalf("CreateProject w3QuotaProj: %v", err)
	}
	w3Vol, err := catalogStore.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: w3QuotaProj.ID, ZoneID: zoneID, StoragePoolID: poolID, Name: "w3-resize-vol", SizeBytes: 2 << 30, Format: "raw",
	})
	if err != nil {
		t.Fatalf("CreateVolume w3Vol: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.volumes SET state = 'resizing', pending_size_bytes = $2 WHERE id = $1`, w3Vol.ID, int64(10<<30)); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: w3QuotaProj.ID, ZoneID: zoneID, StoragePoolID: poolID, Name: "w3-over-quota-vol", SizeBytes: 8 << 30, Format: "raw",
	}); !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("volume create ignoring pending_size_bytes err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.volumes SET state = 'available', pending_size_bytes = 0 WHERE id = $1`, w3Vol.ID); err != nil {
		t.Fatal(err)
	}

	// #20: AttachVolume rejects cross-zone volume for stopped VM.
	w3OtherZone, err := catalogStore.CreateZone(ctx, "w3-other-zone", "")
	if err != nil {
		t.Fatalf("CreateZone w3OtherZone: %v", err)
	}
	w3CrossVol, err := catalogStore.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID: w3QuotaProj.ID, ZoneID: w3OtherZone.ID, Name: "w3-cross-zone", SizeBytes: 1 << 30, Format: "raw",
	})
	if err != nil {
		t.Fatalf("CreateVolume w3CrossVol: %v", err)
	}
	w3VMID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, state, host_id, storage_pool_id, cpus, memory_bytes, root_disk_bytes)
		VALUES ($1, $2, 'w3-stopped-vm', $3, $4, 'libvirt', 'stopped', $5, $6, 1, 1073741824, 1073741824)`,
		w3VMID, w3QuotaProj.ID, vmTemplateID, vmOfferingID, hostID, poolID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.AttachVolume(ctx, w3QuotaProj.ID, w3CrossVol.ID, w3VMID, "vdb"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("AttachVolume cross-zone err = %v, want ErrConflict", err)
	}

	// #21: Project-private template/offerings do not permanently block DeleteProject.
	w3DelProj, err := catalogStore.CreateProject(ctx, acctID, "w3-del-proj", nil)
	if err != nil {
		t.Fatalf("CreateProject w3DelProj: %v", err)
	}
	w3Tpl, err := catalogStore.CreateProjectTemplate(ctx, catalog.TemplateSpec{
		ProjectID: w3DelProj.ID, Name: "w3-priv-tpl", ImageRef: "https://example.invalid/w3.raw", OSType: "linux", Format: "raw",
		MinimumCPUs: 1, MinimumMemoryBytes: 512 << 20,
	})
	if err != nil {
		t.Fatalf("CreateProjectTemplate w3Tpl: %v", err)
	}
	if _, err := catalogStore.CreateProjectVMOffering(ctx, catalog.VMOfferingSpec{
		ProjectID: w3DelProj.ID, Name: "w3-priv-vmoff", CPUs: 1, MemoryBytes: 1 << 30, RootDiskBytes: 10 << 30,
	}); err != nil {
		t.Fatalf("CreateProjectVMOffering: %v", err)
	}
	if _, err := catalogStore.CreateProjectNetworkOffering(ctx, catalog.NetworkOfferingSpec{
		ProjectID: w3DelProj.ID, Name: "w3-priv-netoff", Topology: "l2", IPv4Enabled: true,
	}); err != nil {
		t.Fatalf("CreateProjectNetworkOffering: %v", err)
	}
	w3SoftDelVMID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, state, cpus, memory_bytes, root_disk_bytes)
		VALUES ($1, $2, 'w3-soft-del-vm', $3, $4, 'libvirt', 'deleted', 1, 1073741824, 1073741824)`,
		w3SoftDelVMID, w3DelProj.ID, w3Tpl.ID, vmOfferingID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.DeleteTemplate(ctx, w3DelProj.ID, w3Tpl.ID); err != nil {
		t.Fatalf("DeleteTemplate with only soft-deleted VM err = %v", err)
	}
	if err := catalogStore.DeleteProject(ctx, w3DelProj.ID); err != nil {
		t.Fatalf("DeleteProject with project-private offerings err = %v", err)
	}

	// #23: EnsureOpenAlert escalates severity and fires onAlert callback.
	var escalatedAlerts []catalog.Alert
	prevOnAlert := catalogStore.onAlert
	catalogStore.SetOnAlert(func(a catalog.Alert) {
		escalatedAlerts = append(escalatedAlerts, a)
	})
	defer catalogStore.SetOnAlert(prevOnAlert)
	alertKey := "w3-quota-" + w3QuotaProj.ID
	if _, created, err := catalogStore.EnsureOpenAlert(ctx, catalog.AlertSpec{
		Severity: "warning", Category: "quota", Title: "Quota at 85%", Message: "85%", ResourceType: "project_quota", ResourceID: alertKey,
	}); err != nil || !created {
		t.Fatalf("EnsureOpenAlert warning = (created=%v, err=%v)", created, err)
	}
	if updated, escalated, err := catalogStore.EnsureOpenAlert(ctx, catalog.AlertSpec{
		Severity: "critical", Category: "quota", Title: "Quota at 96%", Message: "96%", ResourceType: "project_quota", ResourceID: alertKey,
	}); err != nil || !escalated || updated.Severity != "critical" {
		t.Fatalf("EnsureOpenAlert escalation = (%+v, escalated=%v, err=%v)", updated, escalated, err)
	}
	if len(escalatedAlerts) != 2 || escalatedAlerts[1].Severity != "critical" {
		t.Fatalf("expected onAlert fired for creation and escalation, got %+v", escalatedAlerts)
	}

	// #25: Calling ExecuteSnapshotPolicy on a non-due policy skips duplicate execution.
	w3Enabled := true
	w3Pol, err := catalogStore.CreateSnapshotPolicy(ctx, catalog.SnapshotPolicySpec{
		ProjectID: w3QuotaProj.ID, TargetType: "volume", TargetID: w3Vol.ID, Name: "w3-pol",
		IntervalMinutes: 60, RetentionCount: 3, Enabled: &w3Enabled,
	})
	if err != nil {
		t.Fatalf("CreateSnapshotPolicy w3Pol: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.snapshot_policies SET next_run_at = clock_timestamp() + interval '1 hour' WHERE id = $1`, w3Pol.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.ExecuteSnapshotPolicy(ctx, w3Pol.ID); err != nil {
		t.Fatalf("ExecuteSnapshotPolicy not-due err = %v", err)
	}
	var w3SnapCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.volume_snapshots WHERE policy_id = $1`, w3Pol.ID).Scan(&w3SnapCount); err != nil || w3SnapCount != 0 {
		t.Fatalf("non-due ExecuteSnapshotPolicy should not create snapshot, count=%d err=%v", w3SnapCount, err)
	}

	// #15: Updating OIDC issuer without override fields preserves overrides; explicit empty clears them.
	oidcP, err := catalogStore.CreateOIDCProvider(ctx, catalog.OIDCProviderSpec{
		Name: "w4-oidc", DisplayName: "W4 OIDC", Preset: "oidc",
		Issuer: "https://idp-a.example.com", ClientID: "cid", ClientSecret: "csecret",
		RedirectURL: "https://ctrl.example.com/auth/callback",
		AuthURL:     "https://idp-a.example.com/auth", AuthURLSet: true,
		TokenURL:    "https://idp-a.example.com/token", TokenURLSet: true,
		JWKSURL:     "https://idp-a.example.com/jwks", JWKSURLSet: true,
	})
	if err != nil {
		t.Fatalf("CreateOIDCProvider w4: %v", err)
	}
	oidcP2, err := catalogStore.UpdateOIDCProvider(ctx, oidcP.ID, catalog.OIDCProviderSpec{
		Issuer: "https://idp-b.example.com",
	})
	if err != nil || oidcP2.AuthURL != "https://idp-a.example.com/auth" || oidcP2.TokenURL != "https://idp-a.example.com/token" || oidcP2.JWKSURL != "https://idp-a.example.com/jwks" {
		t.Fatalf("issuer-only PATCH cleared overrides: %#v err=%v", oidcP2, err)
	}
	oidcP3, err := catalogStore.UpdateOIDCProvider(ctx, oidcP.ID, catalog.OIDCProviderSpec{
		AuthURL: "", AuthURLSet: true,
		TokenURL: "", TokenURLSet: true,
		JWKSURL: "", JWKSURLSet: true,
	})
	if err != nil || oidcP3.AuthURL != "" || oidcP3.TokenURL != "" || oidcP3.JWKSURL != "" {
		t.Fatalf("explicit clear OIDC overrides failed: %#v err=%v", oidcP3, err)
	}

	// Gateway-less L2 DHCPv4 subnet reserves OVN DHCPv4 fallback server_id (last usable IPv4).
	l2DHCPProj, err := catalogStore.CreateProject(ctx, acctID, "l2-dhcp-proj", nil)
	if err != nil {
		t.Fatalf("CreateProject l2DHCPProj: %v", err)
	}
	l2DHCPOff, err := catalogStore.CreateNetworkOffering(ctx, catalog.NetworkOfferingSpec{
		Name: "l2-dhcp-off", Topology: "l2", IPv4Enabled: true, DHCP4Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateNetworkOffering l2DHCPOff: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.network_offerings SET state = 'enabled' WHERE id = $1`, l2DHCPOff.ID); err != nil {
		t.Fatalf("enable l2DHCPOff: %v", err)
	}
	l2DHCPNetID, _ := newUUID()
	l2DHCPNet, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: l2DHCPNetID, ProjectID: l2DHCPProj.ID, ZoneID: w1Zone.ID, OfferingID: l2DHCPOff.ID,
		Name: "l2-dhcp-30", IPv4CIDR: "10.99.0.0/30",
	})
	if err != nil {
		t.Fatalf("CreateNetwork l2DHCPNet: %v", err)
	}
	l2Owner1, _ := newUUID()
	l2Owner2, _ := newUUID()
	for idx, ownerID := range []string{l2Owner1, l2Owner2} {
		if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
			(id, project_id, name, template_id, offering_id, runtime, state, cpus, memory_bytes, root_disk_bytes)
			VALUES ($1, $2, $3, $4, $5, 'libvirt', 'stopped', 1, 1073741824, 10737418240)`,
			ownerID, l2DHCPProj.ID, fmt.Sprintf("l2-dhcp-vm-%d", idx+1), vmTemplateID, vmOfferingID); err != nil {
			t.Fatalf("insert l2-dhcp-vm-%d: %v", idx+1, err)
		}
	}
	l2Port1, _ := newUUID()
	l2Port2, _ := newUUID()
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{
		ID: l2Port1, ProjectID: l2DHCPProj.ID, NetworkID: l2DHCPNet.ID, OwnerType: "vm", OwnerID: l2Owner1, MAC: "02:99:00:00:00:01",
	}); err != nil {
		t.Fatalf("CreatePort l2Port1: %v", err)
	}
	if _, err := portStore.CreatePort(ctx, networking.PortSpec{
		ID: l2Port2, ProjectID: l2DHCPProj.ID, NetworkID: l2DHCPNet.ID, OwnerType: "vm", OwnerID: l2Owner2, MAC: "02:99:00:00:00:02",
	}); err != nil {
		t.Fatalf("CreatePort l2Port2: %v", err)
	}
	if _, err := portStore.AllocateAddress(ctx, l2Port1, "10.99.0.2", "private"); !errors.Is(err, networking.ErrAddressReserved) {
		t.Fatalf("AllocateAddress at DHCPv4 server_id 10.99.0.2 err = %v, want ErrAddressReserved", err)
	}
	tx1, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	alloc1, err := allocateAutoPortIPsInTx(ctx, tx1, l2DHCPProj.ID, l2DHCPNet.ID, l2Port1, "02:99:00:00:00:01")
	if err != nil {
		tx1.Rollback(ctx)
		t.Fatalf("allocateAutoPortIPsInTx port1: %v", err)
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if alloc1.IPv4 != "10.99.0.1" {
		t.Fatalf("allocateAutoPortIPsInTx port1 got %q, want 10.99.0.1", alloc1.IPv4)
	}
	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allocateAutoPortIPsInTx(ctx, tx2, l2DHCPProj.ID, l2DHCPNet.ID, l2Port2, "02:99:00:00:00:02"); !errors.Is(err, catalog.ErrConflict) {
		tx2.Rollback(ctx)
		t.Fatalf("allocateAutoPortIPsInTx port2 err = %v, want ErrConflict (10.99.0.2 reserved)", err)
	}
	tx2.Rollback(ctx)

	// K3s LoadBalancer VIP allocator must also skip reserved DHCPv4 server_id 10.99.0.2.
	l2ClusterID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.k3s_clusters
		(id, project_id, network_id, name, k3s_version, template_id, control_plane_offering_id, worker_offering_id, control_plane_count, worker_count, join_token_hash, state)
		VALUES ($1, $2, $3, 'l2-dhcp-k3s', 'v1.32.2+k3s1', $4, $5, $5, 1, 0, decode(repeat('00', 32), 'hex'), 'ready')`,
		l2ClusterID, l2DHCPProj.ID, l2DHCPNet.ID, vmTemplateID, vmOfferingID); err != nil {
		t.Fatalf("insert l2-dhcp-k3s cluster: %v", err)
	}
	if _, err := catalogStore.SyncK3sClusterLoadBalancerPort(ctx, l2ClusterID, "default", "web", "http", "tcp", 80,
		[]catalog.LoadBalancerBackend{{IP: "10.99.0.1", Port: 30080}}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("SyncK3sClusterLoadBalancerPort err = %v, want ErrConflict (10.99.0.2 reserved)", err)
	}

	// --- Verification for partial-fix hardening round (#1, #2, #9, #10, #14, #18, #24) ---
	// #1: Default SG egress rules attached automatically, DeleteProject allows unused default SG,
	// and two projects cannot bind L2 networks to the same provider network.
	var defaultEgressRules int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.security_group_rules r
		JOIN latticeve.security_groups sg ON sg.id = r.security_group_id
		WHERE sg.project_id = $1 AND sg.name = 'default' AND r.direction = 'egress' AND r.action = 'allow'`,
		l2DHCPProj.ID).Scan(&defaultEgressRules); err != nil || defaultEgressRules != 2 {
		t.Fatalf("expected 2 default SG egress allow rules, got %d err=%v", defaultEgressRules, err)
	}
	onlyDefProj, err := catalogStore.CreateProject(ctx, acctID, "only-default-sg-proj", nil)
	if err != nil {
		t.Fatal(err)
	}
	defOnlySGID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.security_groups (id, project_id, name) VALUES ($1, $2, 'default')`, defOnlySGID, onlyDefProj.ID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.DeleteProject(ctx, onlyDefProj.ID); err != nil {
		t.Fatalf("DeleteProject with only unused default SG failed: %v", err)
	}
	l2SharedProjA, err := catalogStore.CreateProject(ctx, acctID, "l2-shared-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	l2SharedProjB, err := catalogStore.CreateProject(ctx, acctID, "l2-shared-b", nil)
	if err != nil {
		t.Fatal(err)
	}
	l2ProvNet, err := catalogStore.CreateProviderNetwork(ctx, catalog.ProviderNetworkSpec{
		ZoneID: w1Zone.ID, Name: "l2-prov-iso", PhysicalNetwork: "physl2iso", MTU: 1500,
		IPv4CIDR: "198.18.20.0/24", IPv4Gateway: "198.18.20.1",
		IPv4AllocationStart: "198.18.20.10", IPv4AllocationEnd: "198.18.20.20",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.SetProviderNetworkState(ctx, w1Zone.ID, l2ProvNet.ID, "enabled"); err != nil {
		t.Fatal(err)
	}
	l2BindA, _ := newUUID()
	if _, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: l2BindA, ProjectID: l2SharedProjA.ID, ZoneID: w1Zone.ID, OfferingID: l2DHCPOff.ID,
		Name: "l2-a", IPv4CIDR: "198.18.20.0/24", IPv4Gateway: "198.18.20.1", ProviderNetworkID: l2ProvNet.ID,
	}); err != nil {
		t.Fatalf("CreateNetwork l2BindA: %v", err)
	}
	l2BindB, _ := newUUID()
	if _, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: l2BindB, ProjectID: l2SharedProjB.ID, ZoneID: w1Zone.ID, OfferingID: l2DHCPOff.ID,
		Name: "l2-b", IPv4CIDR: "198.18.20.0/24", IPv4Gateway: "198.18.20.1", ProviderNetworkID: l2ProvNet.ID,
	}); !errors.Is(err, networking.ErrConflict) {
		t.Fatalf("cross-project provider L2 bind err = %v, want ErrConflict", err)
	}

	// #2: CreateVPC rejects link-local and provider-overlapping CIDRs; AddVPCRoute rejects provider-network IP next hop.
	if _, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: w1Proj.ID, ZoneID: w1Zone.ID, Name: "bad-ll-vpc", CIDR: "169.254.0.0/16",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("CreateVPC link-local err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: w1Proj.ID, ZoneID: w1Zone.ID, Name: "bad-prov-overlap-vpc", CIDR: "198.18.0.0/16",
	}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("CreateVPC overlapping provider CIDR err = %v, want ErrConflict", err)
	}

	// #9: Retired CA rejects NULL-issuer legacy host certificate.
	legacyHost, err := catalogStore.CreateHost(ctx, catalog.HostSpec{ZoneID: w1Zone.ID, Name: "legacy-ca-host", ManagementAddress: "10.0.1.55"})
	if err != nil {
		t.Fatal(err)
	}
	legacyFP := sha256.Sum256([]byte("legacy-null-issuer-cert"))
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.host_agent_certificates
		(host_id, fingerprint, serial_number, not_after, issuer_ca_fingerprint)
		VALUES ($1, $2, 'legacy01', clock_timestamp() + interval '1 day', NULL)`,
		legacyHost.ID, legacyFP[:]); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.VerifyHostCertificate(ctx, legacyHost.ID, legacyFP[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("VerifyHostCertificate NULL-issuer with retired CA present err = %v, want ErrNotFound", err)
	}

	// #10: MigratePlaintextCloudInit scrubs legacy VM rows and historical jobs.request.
	legVMID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, runtime, state, cpus, memory_bytes, root_disk_bytes, cloud_init_user_data, cloud_init_encrypted)
		VALUES ($1, $2, 'legacy-ci-vm', $3, $4, 'libvirt', 'stopped', 1, 1073741824, 10737418240, '#cloud-config\npassword: legacy-pw\n', false)`,
		legVMID, w1Proj.ID, vmTemplateID, vmOfferingID); err != nil {
		t.Fatal(err)
	}
	legJobID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.jobs
		(id, project_id, resource_type, resource_id, action, idempotency_key, request, status)
		VALUES ($1, $2, 'vm', $3, 'create', $4, '{"cloud_init_user_data":"secret-job-ci"}'::jsonb, 'succeeded')`,
		legJobID, w1Proj.ID, legVMID, "leg-ci-job-"+legJobID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.MigratePlaintextCloudInit(ctx); err != nil {
		t.Fatalf("MigratePlaintextCloudInit: %v", err)
	}
	var migUD string
	var migEnc bool
	if err := pool.QueryRow(ctx, `SELECT cloud_init_user_data, cloud_init_encrypted FROM latticeve.virtual_machines WHERE id = $1`, legVMID).Scan(&migUD, &migEnc); err != nil {
		t.Fatal(err)
	}
	if !migEnc || strings.Contains(migUD, "legacy-pw") {
		t.Fatalf("expected legacy VM cloud-init encrypted, enc=%t val=%q", migEnc, migUD)
	}
	var hasLegacyJobKey bool
	if err := pool.QueryRow(ctx, `SELECT request ? 'cloud_init_user_data' FROM latticeve.jobs WHERE id = $1`, legJobID).Scan(&hasLegacyJobKey); err != nil || hasLegacyJobKey {
		t.Fatalf("expected jobs.request cloud_init_user_data scrubbed, has=%t err=%v", hasLegacyJobKey, err)
	}

	// #14: WithIncludeDeleting exposes deleting rows while default context hides them.
	delVPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: l2SharedProjA.ID, ZoneID: w1Zone.ID, Name: "inc-del-vpc", CIDR: "10.223.0.0/16",
	})
	if err != nil {
		t.Fatal(err)
	}
	delNetID, _ := newUUID()
	if _, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: delNetID, ProjectID: l2SharedProjA.ID, ZoneID: w1Zone.ID, OfferingID: w1Off.ID, VPCID: delVPC.ID,
		Name: "inc-del-net", IPv4CIDR: "10.223.1.0/24", IPv4Gateway: "10.223.1.1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.networks SET state = 'deleting' WHERE id = $1`, delNetID); err != nil {
		t.Fatal(err)
	}
	hiddenNets, err := portStore.ListNetworks(ctx, l2SharedProjA.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range hiddenNets {
		if n.ID == delNetID {
			t.Fatalf("default ListNetworks unexpectedly returned deleting network %s", delNetID)
		}
	}
	visNets, err := portStore.ListNetworks(catalog.WithIncludeDeleting(ctx), l2SharedProjA.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundDelNet := false
	for _, n := range visNets {
		if n.ID == delNetID && n.State == "deleting" {
			foundDelNet = true
		}
	}
	if !foundDelNet {
		t.Fatalf("WithIncludeDeleting ListNetworks did not return deleting network %s", delNetID)
	}

	// #18: TemplateUploadLimit accounts for pending_size_bytes during online volume resize.
	resProj, err := catalogStore.CreateProject(ctx, acctID, "tpl-pending-resize-proj", map[string]int64{"storage_bytes": 10 << 30})
	if err != nil {
		t.Fatal(err)
	}
	resVolID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.volumes
		(id, project_id, zone_id, name, size_bytes, pending_size_bytes, format, state)
		VALUES ($1, $2, $3, 'resizing-vol', $4, $5, 'raw', 'resizing')`,
		resVolID, resProj.ID, w1Zone.ID, int64(2<<30), int64(7<<30)); err != nil {
		t.Fatal(err)
	}
	resTplID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.templates
		(id, project_id, name, image_ref, os_type, minimum_memory_bytes, format, state)
		VALUES ($1, $2, 'limit-check-tpl', 'local://limit-check', 'linux', 536870912, 'raw', 'preparing')`,
		resTplID, resProj.ID); err != nil {
		t.Fatal(err)
	}
	uploadLimit, err := catalogStore.TemplateUploadLimit(ctx, resTplID)
	if err != nil {
		t.Fatalf("TemplateUploadLimit: %v", err)
	}
	if uploadLimit != 3<<30 {
		t.Fatalf("TemplateUploadLimit = %d, want %d (must subtract pending_size_bytes)", uploadLimit, int64(3<<30))
	}

	// #24: Port-forwarding rule on a FIP must scope target_ip strictly to the FIP's VPC/network.
	pfProj, err := catalogStore.CreateProject(ctx, acctID, "pf-scope-proj", nil)
	if err != nil {
		t.Fatal(err)
	}
	pfVPCA, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: pfProj.ID, ZoneID: w1Zone.ID, Name: "pf-vpc-a", CIDR: "10.224.0.0/20",
	})
	if err != nil {
		t.Fatal(err)
	}
	pfVPCB, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: pfProj.ID, ZoneID: w1Zone.ID, Name: "pf-vpc-b", CIDR: "10.225.0.0/20",
	})
	if err != nil {
		t.Fatal(err)
	}
	pfNetAID, _ := newUUID()
	pfNetBID, _ := newUUID()
	if _, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: pfNetAID, ProjectID: pfProj.ID, ZoneID: w1Zone.ID, OfferingID: w1Off.ID, VPCID: pfVPCA.ID,
		Name: "pf-net-a", IPv4CIDR: "10.224.1.0/24", IPv4Gateway: "10.224.1.1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: pfNetBID, ProjectID: pfProj.ID, ZoneID: w1Zone.ID, OfferingID: w1Off.ID, VPCID: pfVPCB.ID,
		Name: "pf-net-b", IPv4CIDR: "10.225.2.0/24", IPv4Gateway: "10.225.2.1",
	}); err != nil {
		t.Fatal(err)
	}
	pfFIPID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.floating_ips
		(id, project_id, zone_id, provider_network_id, network_id, address, state)
		VALUES ($1, $2, $3, $4, $5, '198.18.10.18'::inet, 'ready')`,
		pfFIPID, pfProj.ID, w1Zone.ID, w1Prov.ID, pfNetAID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.CreatePortForwardingRule(ctx, catalog.PortForwardingRuleSpec{
		ProjectID: pfProj.ID, FloatingIPID: pfFIPID, Name: "pf-cross-net", Protocol: "tcp",
		PublicPort: 8080, TargetIP: "10.225.2.10", PrivatePort: 80,
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("CreatePortForwardingRule cross-VPC target err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.CreatePortForwardingRule(ctx, catalog.PortForwardingRuleSpec{
		ProjectID: pfProj.ID, FloatingIPID: pfFIPID, Name: "pf-same-net", Protocol: "tcp",
		PublicPort: 8080, TargetIP: "10.224.1.10", PrivatePort: 80,
	}); err != nil {
		t.Fatalf("CreatePortForwardingRule same-network non-VPC target err = %v", err)
	}

	// --- Verification for final re-review fixes (Findings 1-3) ---
	// Default SG cannot be deleted, egress allow rules use reserved priorities 2/3,
	// user rule priority < 4 is rejected, user deny at priority 10 is accepted,
	// and deleting a custom SG bumps attached port desired_generation.
	var defSGID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM latticeve.security_groups WHERE project_id = $1 AND name = 'default'`, l2DHCPProj.ID).Scan(&defSGID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.DeleteSecurityGroup(ctx, l2DHCPProj.ID, defSGID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteSecurityGroup default err = %v, want ErrConflict", err)
	}
	var defPrios []int
	prioRows, err := pool.Query(ctx, `SELECT priority FROM latticeve.security_group_rules WHERE security_group_id = $1 AND direction = 'egress' ORDER BY priority`, defSGID)
	if err != nil {
		t.Fatal(err)
	}
	for prioRows.Next() {
		var p int
		if err := prioRows.Scan(&p); err != nil {
			prioRows.Close()
			t.Fatal(err)
		}
		defPrios = append(defPrios, p)
	}
	prioRows.Close()
	if len(defPrios) != 2 || defPrios[0] != 2 || defPrios[1] != 3 {
		t.Fatalf("default SG egress rule priorities = %v, want [2 3]", defPrios)
	}
	if _, err := catalogStore.AddSecurityGroupRule(ctx, catalog.SecurityGroupRuleSpec{
		ProjectID: l2DHCPProj.ID, SecurityGroupID: defSGID, Direction: "egress",
		Priority: 3, Action: "deny", Protocol: "any", RemoteCIDR: "0.0.0.0/0",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("AddSecurityGroupRule priority 3 err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.AddSecurityGroupRule(ctx, catalog.SecurityGroupRuleSpec{
		ProjectID: l2DHCPProj.ID, SecurityGroupID: defSGID, Direction: "egress",
		Priority: 10, Action: "deny", Protocol: "any", RemoteCIDR: "198.51.100.0/24",
	}); err != nil {
		t.Fatalf("AddSecurityGroupRule deny priority 10 on default SG err = %v", err)
	}
	custSG, err := catalogStore.CreateSecurityGroup(ctx, catalog.SecurityGroupSpec{
		ProjectID: l2DHCPProj.ID, Name: "custom-gen-bump",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.AttachPortSecurityGroup(ctx, l2DHCPProj.ID, l2Port1, custSG.ID); err != nil {
		t.Fatal(err)
	}
	var genBefore int64
	if err := pool.QueryRow(ctx, `SELECT desired_generation FROM latticeve.network_ports WHERE id = $1`, l2Port1).Scan(&genBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.DeleteSecurityGroup(ctx, l2DHCPProj.ID, custSG.ID); err != nil {
		t.Fatalf("DeleteSecurityGroup custom err = %v", err)
	}
	var genAfter int64
	if err := pool.QueryRow(ctx, `SELECT desired_generation FROM latticeve.network_ports WHERE id = $1`, l2Port1).Scan(&genAfter); err != nil {
		t.Fatal(err)
	}
	if genAfter <= genBefore {
		t.Fatalf("expected DeleteSecurityGroup to bump attached port generation: before=%d after=%d", genBefore, genAfter)
	}

	// RegisterRenewedHostCertificate rejects legacy NULL-issuer cert when a retired CA exists.
	renewedLegacyFP := sha256.Sum256([]byte("legacy-null-issuer-renewed"))
	if err := catalogStore.RegisterRenewedHostCertificate(ctx, legacyHost.ID, legacyFP[:], renewedLegacyFP[:], "legacy-renew-01", time.Now().Add(24*time.Hour)); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("RegisterRenewedHostCertificate NULL-issuer with retired CA err = %v, want ErrNotFound", err)
	}

	// --- Conflict-safe v54 default SG upgrade + concurrent SG attach/delete ---
	migProj, err := catalogStore.CreateProject(ctx, acctID, "v54-conflict-proj", nil)
	if err != nil {
		t.Fatal(err)
	}
	migSGID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.security_groups (id, project_id, name) VALUES ($1, $2, 'default')`, migSGID, migProj.ID); err != nil {
		t.Fatal(err)
	}
	rU2, _ := newUUID()
	rU3, _ := newUUID()
	rD100, _ := newUUID()
	rD101, _ := newUUID()
	for _, r := range []struct {
		id, action, cidr string
		prio             int
	}{
		{rU2, "deny", "198.51.100.0/24", 2},
		{rU3, "deny", "2001:db8:dead::/48", 3},
		{rD100, "allow", "0.0.0.0/0", 100},
		{rD101, "allow", "::/0", 101},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO latticeve.security_group_rules
			(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr)
			VALUES ($1, $2, $3, 'egress', $4, $5, 'any', $6::cidr)`,
			r.id, migProj.ID, migSGID, r.prio, r.action, r.cidr); err != nil {
			t.Fatal(err)
		}
	}
	// Exercise the actual schema-53 -> schema-54 Migrate path with conflicting priority 2/3 rules.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.schema_version SET version = 53 WHERE singleton = true`); err != nil {
		t.Fatalf("rewind schema_version to 53: %v", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate(53 -> 54) on conflicting default SG rules: %v", err)
	}
	var postMigVer int
	if err := pool.QueryRow(ctx, `SELECT version FROM latticeve.schema_version WHERE singleton = true`).Scan(&postMigVer); err != nil || postMigVer != schemaVersion {
		t.Fatalf("post-Migrate schema version = %d, want %d err=%v", postMigVer, schemaVersion, err)
	}
	var p2Action, p3Action string
	if err := pool.QueryRow(ctx, `SELECT action FROM latticeve.security_group_rules WHERE security_group_id = $1 AND direction = 'egress' AND priority = 2`, migSGID).Scan(&p2Action); err != nil || p2Action != "allow" {
		t.Fatalf("expected priority 2 allow after v54, got %q err=%v", p2Action, err)
	}
	if err := pool.QueryRow(ctx, `SELECT action FROM latticeve.security_group_rules WHERE security_group_id = $1 AND direction = 'egress' AND priority = 3`, migSGID).Scan(&p3Action); err != nil || p3Action != "allow" {
		t.Fatalf("expected priority 3 allow after v54, got %q err=%v", p3Action, err)
	}
	var relocatedCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.security_group_rules WHERE id IN ($1, $2) AND priority >= 4`, rU2, rU3).Scan(&relocatedCount); err != nil || relocatedCount != 2 {
		t.Fatalf("expected both conflicting user rules relocated to priority >= 4, got %d err=%v", relocatedCount, err)
	}
	var oldLeft int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM latticeve.security_group_rules WHERE security_group_id = $1 AND priority IN (100, 101)`, migSGID).Scan(&oldLeft); err != nil || oldLeft != 0 {
		t.Fatalf("expected old 100/101 default rules gone, got %d err=%v", oldLeft, err)
	}

	// Concurrent AttachPortSecurityGroup + DeleteSecurityGroup must never deadlock (SQLSTATE 40P01).
	for round := 0; round < 6; round++ {
		raceSG, err := catalogStore.CreateSecurityGroup(ctx, catalog.SecurityGroupSpec{
			ProjectID: l2DHCPProj.ID, Name: fmt.Sprintf("race-sg-%d", round),
		})
		if err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 2)
		go func() {
			errCh <- catalogStore.AttachPortSecurityGroup(ctx, l2DHCPProj.ID, l2Port1, raceSG.ID)
		}()
		go func() {
			_, err := catalogStore.DeleteSecurityGroup(ctx, l2DHCPProj.ID, raceSG.ID)
			errCh <- err
		}()
		for i := 0; i < 2; i++ {
			if err := <-errCh; err != nil && !errors.Is(err, catalog.ErrConflict) && !errors.Is(err, catalog.ErrNotFound) {
				t.Fatalf("concurrent attach/delete round %d unexpected error (possible deadlock): %v", round, err)
			}
		}
	}

	// --- Local username/password auth (Argon2id + unique salt, lockout, session & API-key revocation) ---
	sharedPW := "super-secure-password-1234"
	luAlice, err := catalogStore.CreateLocalUser(ctx, catalog.LocalUserCreateSpec{
		Username: "Alice", Password: sharedPW, DisplayName: "Alice Local", Email: "alice@example.com",
		SystemRole: "system_admin", MustChangePassword: true,
	})
	if err != nil || luAlice.Username != "alice" || luAlice.SystemRole != "system_admin" || !luAlice.MustChangePassword {
		t.Fatalf("CreateLocalUser alice = %#v err=%v", luAlice, err)
	}
	luBob, err := catalogStore.CreateLocalUser(ctx, catalog.LocalUserCreateSpec{
		Username: "bob", Password: sharedPW, SystemRole: "system_reader",
	})
	if err != nil || luBob.Username != "bob" {
		t.Fatalf("CreateLocalUser bob = %#v err=%v", luBob, err)
	}
	// Duplicate username (case-insensitive) must conflict.
	if _, err := catalogStore.CreateLocalUser(ctx, catalog.LocalUserCreateSpec{
		Username: "ALICE", Password: sharedPW,
	}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("duplicate local user err = %v, want ErrConflict", err)
	}
	// Identical passwords MUST produce different Argon2id salts/hashes.
	var hashAlice, hashBob string
	if err := pool.QueryRow(ctx, `SELECT password_hash FROM latticeve.local_users WHERE id = $1`, luAlice.ID).Scan(&hashAlice); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT password_hash FROM latticeve.local_users WHERE id = $1`, luBob.ID).Scan(&hashBob); err != nil {
		t.Fatal(err)
	}
	if hashAlice == hashBob || !strings.HasPrefix(hashAlice, "$argon2id$v=19$") {
		t.Fatalf("expected unique Argon2id hashes, alice=%q bob=%q", hashAlice, hashBob)
	}
	laStatus, err := catalogStore.LocalAccessStatus(ctx)
	if err != nil || !laStatus.LocalPasswordEnabled || !laStatus.LocalAdminPasswordEnabled {
		t.Fatalf("LocalAccessStatus = %#v err=%v, want LocalPasswordEnabled=true & LocalAdminPasswordEnabled=true", laStatus, err)
	}
	// Non-admin or locked local user must NOT satisfy LocalAdminPasswordEnabled.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.local_users SET locked_until = clock_timestamp() + interval '10 minutes' WHERE id = $1`, luAlice.ID); err != nil {
		t.Fatal(err)
	}
	laLockedStatus, err := catalogStore.LocalAccessStatus(ctx)
	if err != nil || !laLockedStatus.LocalPasswordEnabled || laLockedStatus.LocalAdminPasswordEnabled {
		t.Fatalf("LocalAccessStatus with locked admin + active reader = %#v err=%v, want LocalPasswordEnabled=true & LocalAdminPasswordEnabled=false", laLockedStatus, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.local_users SET locked_until = NULL WHERE id = $1`, luAlice.ID); err != nil {
		t.Fatal(err)
	}

	// Create an API key for alice to verify self-service password change revokes API keys.
	alicePrincipal := catalog.Principal{Issuer: authn.LocalAdminIssuer, Subject: "alice", Type: "user"}
	_, aliceKeyRaw, err := catalogStore.CreateAPIKey(ctx, alicePrincipal, catalog.APIKeySpec{Name: "alice-pre-change-key"})
	if err != nil {
		t.Fatalf("CreateAPIKey alice: %v", err)
	}
	if _, err := catalogStore.AuthenticateAPIKey(ctx, aliceKeyRaw); err != nil {
		t.Fatalf("AuthenticateAPIKey alice before change: %v", err)
	}

	// Authenticate alice twice (two sessions) then change password and confirm other session & API key are revoked.
	sessHash1 := sha256.Sum256([]byte("local-sess-1"))
	sessHash2 := sha256.Sum256([]byte("local-sess-2"))
	csrf1 := "csrf-token-1-012345678901234567890123456789"
	csrf2 := "csrf-token-2-012345678901234567890123456789"
	if _, gotU, err := catalogStore.AuthenticateLocalPassword(ctx, "alice", sharedPW, sessHash1[:], csrf1, time.Now().UTC().Add(time.Hour)); err != nil || gotU.Username != "alice" {
		t.Fatalf("AuthenticateLocalPassword 1: %#v err=%v", gotU, err)
	}
	if _, _, err := catalogStore.AuthenticateLocalPassword(ctx, "alice", sharedPW, sessHash2[:], csrf2, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("AuthenticateLocalPassword 2: %v", err)
	}
	newPW := "rotated-secure-password-5678"
	if err := catalogStore.ChangeLocalUserPassword(ctx, "alice", "wrong-current-pw", newPW, sessHash1[:]); !errors.Is(err, catalog.ErrForbidden) {
		t.Fatalf("ChangeLocalUserPassword wrong current err = %v, want ErrForbidden", err)
	}
	if err := catalogStore.ChangeLocalUserPassword(ctx, "alice", sharedPW, newPW, sessHash1[:]); err != nil {
		t.Fatalf("ChangeLocalUserPassword: %v", err)
	}
	if _, err := catalogStore.GetBrowserSession(ctx, sessHash1[:]); err != nil {
		t.Fatalf("expected current session kept after password change: %v", err)
	}
	if _, err := catalogStore.GetBrowserSession(ctx, sessHash2[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected other session revoked after password change, err=%v", err)
	}
	if _, err := catalogStore.AuthenticateAPIKey(ctx, aliceKeyRaw); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected API key revoked after password change, err=%v", err)
	}
	if gotU, err := catalogStore.GetLocalUserBySubject(ctx, "alice"); err != nil || gotU.MustChangePassword {
		t.Fatalf("expected must_change_password cleared after change, user=%#v err=%v", gotU, err)
	}

	// Admin password reset and disable must also revoke active API keys (even after re-enable).
	bobPrincipal := catalog.Principal{Issuer: authn.LocalAdminIssuer, Subject: "bob", Type: "user"}
	_, bobKey1, err := catalogStore.CreateAPIKey(ctx, bobPrincipal, catalog.APIKeySpec{Name: "bob-reset-key"})
	if err != nil {
		t.Fatalf("CreateAPIKey bob 1: %v", err)
	}
	resetBobPW := "admin-reset-bob-password-9999"
	if _, err := catalogStore.UpdateLocalUser(ctx, luBob.ID, catalog.LocalUserUpdateSpec{Password: &resetBobPW}); err != nil {
		t.Fatalf("UpdateLocalUser reset bob pw: %v", err)
	}
	if _, err := catalogStore.AuthenticateAPIKey(ctx, bobKey1); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected bob API key revoked after admin password reset, err=%v", err)
	}
	_, bobKey2, err := catalogStore.CreateAPIKey(ctx, bobPrincipal, catalog.APIKeySpec{Name: "bob-disable-key"})
	if err != nil {
		t.Fatalf("CreateAPIKey bob 2: %v", err)
	}
	disabledState, activeState := "disabled", "active"
	if _, err := catalogStore.UpdateLocalUser(ctx, luBob.ID, catalog.LocalUserUpdateSpec{State: &disabledState}); err != nil {
		t.Fatalf("UpdateLocalUser disable bob: %v", err)
	}
	if _, err := catalogStore.UpdateLocalUser(ctx, luBob.ID, catalog.LocalUserUpdateSpec{State: &activeState}); err != nil {
		t.Fatalf("UpdateLocalUser re-enable bob: %v", err)
	}
	if _, err := catalogStore.AuthenticateAPIKey(ctx, bobKey2); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected bob API key permanently revoked on disable even after re-enable, err=%v", err)
	}
	sharedPW = resetBobPW

	// Lockout after 5 failed attempts on bob, then admin unlock.
	for i := 1; i <= 5; i++ {
		badHash := sha256.Sum256([]byte(fmt.Sprintf("bad-sess-%d", i)))
		_, _, err := catalogStore.AuthenticateLocalPassword(ctx, "bob", "wrong-password-1234", badHash[:], csrf1, time.Now().UTC().Add(time.Hour))
		if i < 5 && !errors.Is(err, catalog.ErrNotFound) {
			t.Fatalf("attempt %d err = %v, want ErrNotFound", i, err)
		}
		if i == 5 && !errors.Is(err, catalog.ErrRateLimited) {
			t.Fatalf("attempt 5 err = %v, want ErrRateLimited", err)
		}
	}
	sessHashBob := sha256.Sum256([]byte("local-sess-bob"))
	if _, _, err := catalogStore.AuthenticateLocalPassword(ctx, "bob", sharedPW, sessHashBob[:], csrf2, time.Now().UTC().Add(time.Hour)); !errors.Is(err, catalog.ErrRateLimited) {
		t.Fatalf("locked bob login err = %v, want ErrRateLimited", err)
	}
	if _, err := catalogStore.UpdateLocalUser(ctx, luBob.ID, catalog.LocalUserUpdateSpec{Unlock: true}); err != nil {
		t.Fatalf("UpdateLocalUser unlock bob: %v", err)
	}
	if _, _, err := catalogStore.AuthenticateLocalPassword(ctx, "bob", sharedPW, sessHashBob[:], csrf2, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("unlocked bob login err = %v", err)
	}

	// Delete bob works cleanly and revokes his session.
	if err := catalogStore.DeleteLocalUser(ctx, luBob.ID); err != nil {
		t.Fatalf("DeleteLocalUser bob: %v", err)
	}
	if _, err := catalogStore.GetBrowserSession(ctx, sessHashBob[:]); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected deleted bob session revoked, err=%v", err)
	}

	// --- Schema v55 backfill: ungrouped legacy ports get 'default' SG ---
	bfProj, err := catalogStore.CreateProject(ctx, acctID, "v55-backfill-proj", nil)
	if err != nil {
		t.Fatal(err)
	}
	bfVPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: bfProj.ID, ZoneID: w1Zone.ID, Name: "v55-bf-vpc", CIDR: "10.220.0.0/16",
	})
	if err != nil {
		t.Fatal(err)
	}
	bfNetID, _ := newUUID()
	bfNet, err := portStore.CreateNetwork(ctx, networking.NetworkSpec{
		ID: bfNetID, ProjectID: bfProj.ID, ZoneID: w1Zone.ID, OfferingID: w1Off.ID, VPCID: bfVPC.ID,
		Name: "v55-bf-net", IPv4CIDR: "10.220.0.0/24", IPv4Gateway: "10.220.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	bfPortID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, state)
		VALUES ($1, $2, $3, 'vm', $4, '52:54:00:55:00:01'::macaddr, 'ready')`, bfPortID, bfProj.ID, bfNet.ID, bfPortID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.schema_version SET version = 54 WHERE singleton = true`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate(54 -> 55): %v", err)
	}
	var bfSGName string
	if err := pool.QueryRow(ctx, `SELECT sg.name FROM latticeve.port_security_groups psg
		JOIN latticeve.security_groups sg ON sg.id = psg.security_group_id
		WHERE psg.port_id = $1`, bfPortID).Scan(&bfSGName); err != nil || bfSGName != "default" {
		t.Fatalf("expected v55 backfill to attach 'default' SG to legacy port, got %q err=%v", bfSGName, err)
	}

	// Managed K3s security group & its generated rules cannot be deleted while the cluster is active.
	k3sSGClusterID, _ := newUUID()
	k3sTokHash := sha256.Sum256([]byte("sg-guard-k3s-join-token"))
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.k3s_clusters
		(id, project_id, network_id, template_id, control_plane_offering_id, worker_offering_id, name, k3s_version, join_token_hash, state)
		VALUES ($1, $2, $3,
			(SELECT id FROM latticeve.templates LIMIT 1),
			(SELECT id FROM latticeve.vm_offerings LIMIT 1),
			(SELECT id FROM latticeve.vm_offerings LIMIT 1),
			'sg-guard-k3s', 'v1.32.2+k3s1', $4, 'ready')`,
		k3sSGClusterID, bfProj.ID, bfNet.ID, k3sTokHash[:]); err != nil {
		t.Fatalf("insert k3s cluster fixture: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.schema_version SET version = 54 WHERE singleton = true`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate(54 -> 55) for k3s cluster: %v", err)
	}
	managedSGName := k3sManagedSecurityGroupName(k3sSGClusterID)
	var managedSGID, managedRuleID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM latticeve.security_groups WHERE project_id = $1 AND name = $2`, bfProj.ID, managedSGName).Scan(&managedSGID); err != nil {
		t.Fatalf("expected v55 to create managed K3s SG %q: %v", managedSGName, err)
	}
	if err := pool.QueryRow(ctx, `SELECT id::text FROM latticeve.security_group_rules WHERE security_group_id = $1 AND direction = 'ingress' AND priority = 10`, managedSGID).Scan(&managedRuleID); err != nil {
		t.Fatalf("expected managed K3s TCP 6443 rule: %v", err)
	}
	if _, err := catalogStore.DeleteSecurityGroup(ctx, bfProj.ID, managedSGID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteSecurityGroup on active K3s managed SG err = %v, want ErrConflict", err)
	}
	if err := catalogStore.DeleteSecurityGroupRule(ctx, bfProj.ID, managedSGID, managedRuleID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DeleteSecurityGroupRule on active K3s managed rule err = %v, want ErrConflict", err)
	}
	// A legacy user-created rule in priority 13 on an IPv4-only K3s cluster (managed=false) MUST remain deletable.
	legacyUserP13ID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.security_group_rules
		(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr, port_start, port_end, managed)
		VALUES ($1, $2, $3, 'ingress', 13, 'allow', 'tcp', '0.0.0.0/0'::cidr, 8080, 8080, false)`,
		legacyUserP13ID, bfProj.ID, managedSGID); err != nil {
		t.Fatalf("seed legacy user rule at priority 13: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.schema_version SET version = 55 WHERE singleton = true`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate(55 -> 56): %v", err)
	}
	if err := catalogStore.DeleteSecurityGroupRule(ctx, bfProj.ID, managedSGID, legacyUserP13ID); err != nil {
		t.Fatalf("DeleteSecurityGroupRule on legacy user-created priority-13 rule err = %v, want nil", err)
	}
	// User-added rule in reserved K3s managed ingress band (10-13) is rejected, while >=14 works.
	k3sP80 := 80
	if _, err := catalogStore.AddSecurityGroupRule(ctx, catalog.SecurityGroupRuleSpec{
		ProjectID: bfProj.ID, SecurityGroupID: managedSGID, Direction: "ingress",
		Priority: 13, Action: "allow", Protocol: "tcp", RemoteCIDR: "0.0.0.0/0", PortStart: &k3sP80, PortEnd: &k3sP80,
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("AddSecurityGroupRule in reserved K3s band err = %v, want ErrInvalidSpecification", err)
	}
	userK3sRule, err := catalogStore.AddSecurityGroupRule(ctx, catalog.SecurityGroupRuleSpec{
		ProjectID: bfProj.ID, SecurityGroupID: managedSGID, Direction: "ingress",
		Priority: 50, Action: "allow", Protocol: "tcp", RemoteCIDR: "0.0.0.0/0", PortStart: &k3sP80, PortEnd: &k3sP80,
	})
	if err != nil {
		t.Fatalf("AddSecurityGroupRule user rule on K3s SG: %v", err)
	}
	if err := catalogStore.DeleteSecurityGroupRule(ctx, bfProj.ID, managedSGID, userK3sRule.ID); err != nil {
		t.Fatalf("DeleteSecurityGroupRule user rule on K3s SG: %v", err)
	}

	// Detaching the managed K3s SG from an active K3s node port must return ErrConflict and keep the attachment.
	k3sNodeID, _ := newUUID()
	k3sNodePortID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, state)
		VALUES ($1, $2, $3, 'k3s_node', $4, '52:54:00:55:00:02'::macaddr, 'ready')`, k3sNodePortID, bfProj.ID, bfNet.ID, k3sNodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.k3s_nodes (id, cluster_id, project_id, role, ordinal, port_id, k3s_version, state)
		VALUES ($1, $2, $3, 'server', 0, $4, 'v1.32.2+k3s1', 'ready')`, k3sNodeID, k3sSGClusterID, bfProj.ID, k3sNodePortID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.AttachPortSecurityGroup(ctx, bfProj.ID, k3sNodePortID, managedSGID); err != nil {
		t.Fatalf("attach managed K3s SG to node port: %v", err)
	}
	if err := catalogStore.DetachPortSecurityGroup(ctx, bfProj.ID, k3sNodePortID, managedSGID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DetachPortSecurityGroup on active K3s node port err = %v, want ErrConflict", err)
	}
	var stillAttached bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM latticeve.port_security_groups WHERE port_id = $1 AND security_group_id = $2)`, k3sNodePortID, managedSGID).Scan(&stillAttached); err != nil || !stillAttached {
		t.Fatalf("expected managed K3s SG attachment preserved after rejected detach, stillAttached=%t err=%v", stillAttached, err)
	}

	// Multibyte UTF-8 K3s cluster name must not fail UTF-8 truncation in ensureK3sClusterSecurityGroupForPortTx.
	mbClusterID, _ := newUUID()
	mbClusterName := strings.Repeat("日本語テストクラスター", 24) // 264 runes, 792 bytes (>256 runes & bytes)
	mbTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureK3sClusterSecurityGroupForPortTx(ctx, mbTx, bfProj.ID, mbClusterID, mbClusterName, bfNet.ID, bfPortID); err != nil {
		mbTx.Rollback(ctx)
		t.Fatalf("ensureK3sClusterSecurityGroupForPortTx multibyte UTF-8 name: %v", err)
	}
	if err := mbTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// Schema v59: Direct network topology and DHCP/RA configuration without offering_id.
	directVPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: bfProj.ID,
		ZoneID:    w1Zone.ID,
		Name:      "direct-vpc",
		CIDR:      "10.225.0.0/16",
	})
	if err != nil {
		t.Fatalf("CreateVPC direct-vpc: %v", err)
	}
	// 1. Routed VPC subnet without offering_id -> defaults to topology=routed, dhcp4_enabled=true.
	directSubnet, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID:   bfProj.ID,
		ZoneID:      w1Zone.ID,
		VPCID:       directVPC.ID,
		Name:        "direct-routed-subnet",
		IPv4CIDR:    "10.225.1.0/24",
		IPv4Gateway: "10.225.1.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork direct routed subnet: %v", err)
	}
	if directSubnet.OfferingID != "" || directSubnet.Topology != "routed" || !directSubnet.IPv4Enabled || directSubnet.IPv6Enabled || !directSubnet.DHCP4Enabled || directSubnet.DHCP6Enabled || directSubnet.RAEnabled {
		t.Fatalf("unexpected direct routed subnet fields: %+v", directSubnet)
	}
	// 2. Static-IP-only VPC subnet (dhcp4_enabled=false) + IPv6 RA enabled.
	falseVal, trueVal := false, true
	staticDualSubnet, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID:    bfProj.ID,
		ZoneID:       w1Zone.ID,
		VPCID:        directVPC.ID,
		Name:         "direct-static-dual",
		Topology:     "routed",
		DHCP4Enabled: &falseVal,
		DHCP6Enabled: &trueVal,
		RAEnabled:    &trueVal,
		IPv4CIDR:     "10.225.2.0/24",
		IPv4Gateway:  "10.225.2.1",
		IPv6Prefix:   "fd00:225:2::/64",
		IPv6Gateway:  "fd00:225:2::1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork static dual subnet: %v", err)
	}
	if staticDualSubnet.OfferingID != "" || staticDualSubnet.Topology != "routed" || staticDualSubnet.DHCP4Enabled || !staticDualSubnet.DHCP6Enabled || !staticDualSubnet.RAEnabled {
		t.Fatalf("unexpected static dual subnet fields: %+v", staticDualSubnet)
	}
	// 3. Isolated L2 network without offering_id -> defaults to topology=l2, dhcp4_enabled=true.
	isolatedL2, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID:   bfProj.ID,
		ZoneID:      w1Zone.ID,
		Name:        "direct-isolated-l2",
		IPv4CIDR:    "10.226.0.0/24",
		IPv4Gateway: "10.226.0.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork isolated l2: %v", err)
	}
	if isolatedL2.OfferingID != "" || isolatedL2.Topology != "l2" || !isolatedL2.DHCP4Enabled || isolatedL2.RAEnabled {
		t.Fatalf("unexpected isolated l2 fields: %+v", isolatedL2)
	}
	// 4. Provider-bound L2 bridge without offering_id -> defaults to topology=l2, dhcp4_enabled=false (external DHCP/router).
	bridgePN, err := catalogStore.CreateProviderNetwork(ctx, catalog.ProviderNetworkSpec{
		ZoneID:              w1Zone.ID,
		Name:                "direct-lan-pn",
		PhysicalNetwork:     "phys-lan-v59",
		VLANID:              59,
		MTU:                 1500,
		IPv4CIDR:            "192.168.59.0/24",
		IPv4Gateway:         "192.168.59.1",
		IPv4AllocationStart: "192.168.59.100",
		IPv4AllocationEnd:   "192.168.59.200",
	})
	if err != nil {
		t.Fatalf("CreateProviderNetwork direct-lan-pn: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.provider_networks SET state = 'enabled' WHERE id = $1`, bridgePN.ID); err != nil {
		t.Fatal(err)
	}
	bridgeL2, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID:         bfProj.ID,
		ZoneID:            w1Zone.ID,
		ProviderNetworkID: bridgePN.ID,
		Name:              "direct-lan-bridge",
		IPv4CIDR:          "192.168.59.0/24",
	})
	if err != nil {
		t.Fatalf("CreateNetwork provider bridge l2: %v", err)
	}
	if bridgeL2.OfferingID != "" || bridgeL2.Topology != "l2" || bridgeL2.DHCP4Enabled {
		t.Fatalf("expected provider L2 bridge to default dhcp4_enabled=false, got %+v", bridgeL2)
	}
	// 5. Validation rejections: routed without VPC, l2 with VPC, dhcp4 without ipv4.
	if _, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: bfProj.ID, ZoneID: w1Zone.ID, Name: "bad-routed-no-vpc", Topology: "routed", IPv4CIDR: "10.227.0.0/24",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("routed without vpc err = %v, want ErrInvalidSpecification", err)
	}
	if _, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: bfProj.ID, ZoneID: w1Zone.ID, VPCID: directVPC.ID, Name: "bad-l2-with-vpc", Topology: "l2", IPv4CIDR: "10.225.9.0/24",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("l2 with vpc err = %v, want ErrInvalidSpecification", err)
	}
	// 6. Verify ListNetworks & OVN reconciliation read direct fields cleanly with offering_id IS NULL.
	listedNets, err := catalogStore.ListNetworks(ctx, bfProj.ID)
	if err != nil {
		t.Fatalf("ListNetworks after direct creates: %v", err)
	}
	foundDirect := false
	for _, n := range listedNets {
		if n.ID == staticDualSubnet.ID {
			foundDirect = true
			if n.Topology != "routed" || n.DHCP4Enabled || !n.DHCP6Enabled || !n.RAEnabled {
				t.Fatalf("ListNetworks mismatch for staticDualSubnet: %+v", n)
			}
		}
	}
	if !foundDirect {
		t.Fatal("ListNetworks did not return staticDualSubnet")
	}
	reconcileNets, err := catalogStore.ListNetworksToReconcile(ctx)
	if err != nil {
		t.Fatalf("ListNetworksToReconcile: %v", err)
	}
	reconcileFound := false
	for _, rn := range reconcileNets {
		if rn.ID == bridgeL2.ID {
			reconcileFound = true
			if rn.Topology != "l2" || rn.DHCP4Enabled {
				t.Fatalf("ListNetworksToReconcile mismatch for bridgeL2: %+v", rn)
			}
		}
	}
	if !reconcileFound {
		t.Fatal("ListNetworksToReconcile did not include bridgeL2 (offering_id IS NULL)")
	}

	// Global instance type deletion safeguards: reject when referenced, succeed when unused.
	tempGlobalType, err := catalogStore.CreateVMOffering(ctx, catalog.VMOfferingSpec{
		Name: "temp-global-delete-test", CPUs: 1, MemoryBytes: 1 << 30, RootDiskBytes: 10 << 30,
	})
	if err != nil {
		t.Fatalf("CreateVMOffering temp-global-delete-test: %v", err)
	}
	if err := catalogStore.DeleteVMOffering(ctx, "", tempGlobalType.ID); err != nil {
		t.Fatalf("DeleteVMOffering unused global type: %v", err)
	}
	// Attempting to delete a global instance type still referenced by an active VM must fail with ErrConflict.
	var busyOfferingID string
	if err := pool.QueryRow(ctx, `SELECT o.id::text FROM latticeve.vm_offerings o
		JOIN latticeve.virtual_machines vm ON vm.offering_id = o.id
		WHERE o.project_id IS NULL AND vm.state <> 'deleted' LIMIT 1`).Scan(&busyOfferingID); err == nil {
		if err := catalogStore.DeleteVMOffering(ctx, "", busyOfferingID); !errors.Is(err, catalog.ErrConflict) {
			t.Fatalf("DeleteVMOffering referenced global type err = %v, want ErrConflict", err)
		}
	}

	// Schema v60: Compute Parity integration tests (firmware/vTPM, multi-NIC, resize, clone, template export).
	cpProj, err := catalogStore.CreateProject(ctx, acctID, "compute-parity-proj", nil)
	if err != nil {
		t.Fatalf("CreateProject compute-parity-proj: %v", err)
	}
	cpPool, err := catalogStore.CreateStoragePool(ctx, catalog.StoragePoolSpec{
		ZoneID: w1Zone.ID, Name: "cp-local-pool", Backend: "directory", Shared: false, CapacityBytes: 200 << 30,
	})
	if err != nil {
		t.Fatalf("CreateStoragePool cp-local-pool: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.storage_pools SET state = 'enabled', available_bytes = capacity_bytes WHERE id = $1`, cpPool.ID); err != nil {
		t.Fatal(err)
	}
	cpHost, err := catalogStore.CreateHost(ctx, catalog.HostSpec{
		ZoneID: w1Zone.ID, Name: "cp-host", ManagementAddress: "192.0.2.231",
	})
	if err != nil {
		t.Fatalf("CreateHost cp-host: %v", err)
	}
	cpHostFP := sha256.Sum256([]byte("cp-host-cert"))
	if _, err := pool.Exec(ctx, `UPDATE latticeve.hosts
		SET state = 'enabled', cpus = 4, memory_bytes = $2, architecture = 'amd64',
			kvm_available = true, libvirt_version = '12.5.0', agent_version = '0.4.0', last_heartbeat_at = clock_timestamp()
		WHERE id = $1`, cpHost.ID, int64(8<<30)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.host_agent_certificates (fingerprint, host_id, serial_number, not_after, issuer_ca_fingerprint)
		VALUES (
			$1, $2, 'cp-host-serial', clock_timestamp() + interval '1 day',
			COALESCE(
				(SELECT fingerprint FROM latticeve.installation_ca_certificates WHERE state = 'active' LIMIT 1),
				(SELECT host_agent_ca_fingerprint FROM latticeve.installation_identity WHERE singleton = true)
			)
		)`, cpHostFP[:], cpHost.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.host_storage_pools (host_id, storage_pool_id, local_path, capacity_bytes, available_bytes, state)
		VALUES ($1, $2, '/var/lib/latticeve/pools/cp-int', $3, $3, 'enabled')`, cpHost.ID, cpPool.ID, int64(200<<30)); err != nil {
		t.Fatal(err)
	}
	cpOtherZone, err := catalogStore.CreateZone(ctx, "cp-other-zone", "")
	if err != nil {
		t.Fatalf("CreateZone cp-other-zone: %v", err)
	}
	cpNet1, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: cpProj.ID, ZoneID: w1Zone.ID, Name: "cp-net-1", Topology: "l2", IPv4CIDR: "10.231.1.0/24", IPv4Gateway: "10.231.1.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork cp-net-1: %v", err)
	}
	cpNet2, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: cpProj.ID, ZoneID: w1Zone.ID, Name: "cp-net-2", Topology: "l2", IPv4CIDR: "10.231.2.0/24", IPv4Gateway: "10.231.2.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork cp-net-2: %v", err)
	}
	cpNet3, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: cpProj.ID, ZoneID: w1Zone.ID, Name: "cp-net-3", Topology: "l2", IPv4CIDR: "10.231.3.0/24", IPv4Gateway: "10.231.3.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork cp-net-3: %v", err)
	}
	cpNetOtherZone, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: cpProj.ID, ZoneID: cpOtherZone.ID, Name: "cp-net-other-zone", Topology: "l2", IPv4CIDR: "10.232.1.0/24", IPv4Gateway: "10.232.1.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork cp-net-other-zone: %v", err)
	}
	cpSmall, err := catalogStore.CreateVMOffering(ctx, catalog.VMOfferingSpec{
		ProjectID: cpProj.ID, Name: "cp-small", CPUs: 2, MemoryBytes: 2 << 30, RootDiskBytes: 20 << 30,
	})
	if err != nil {
		t.Fatalf("CreateVMOffering cp-small: %v", err)
	}
	cpTooSmall, err := catalogStore.CreateVMOffering(ctx, catalog.VMOfferingSpec{
		ProjectID: cpProj.ID, Name: "cp-too-small", CPUs: 1, MemoryBytes: 1 << 30, RootDiskBytes: 20 << 30,
	})
	if err != nil {
		t.Fatalf("CreateVMOffering cp-too-small: %v", err)
	}
	cpMedium, err := catalogStore.CreateVMOffering(ctx, catalog.VMOfferingSpec{
		ProjectID: cpProj.ID, Name: "cp-medium", CPUs: 2, MemoryBytes: 4 << 30, RootDiskBytes: 40 << 30,
	})
	if err != nil {
		t.Fatalf("CreateVMOffering cp-medium: %v", err)
	}
	cpQuotaExceed, err := catalogStore.CreateVMOffering(ctx, catalog.VMOfferingSpec{
		ProjectID: cpProj.ID, Name: "cp-quota-exceed", CPUs: 4, MemoryBytes: 6 << 30, RootDiskBytes: 20 << 30,
	})
	if err != nil {
		t.Fatalf("CreateVMOffering cp-quota-exceed: %v", err)
	}
	cpHostExceed, err := catalogStore.CreateVMOffering(ctx, catalog.VMOfferingSpec{
		ProjectID: cpProj.ID, Name: "cp-host-exceed", CPUs: 8, MemoryBytes: 16 << 30, RootDiskBytes: 20 << 30,
	})
	if err != nil {
		t.Fatalf("CreateVMOffering cp-host-exceed: %v", err)
	}

	// 1. Template & ISO firmware/vTPM persistence + Firecracker rejection.
	cpUEFITpl, err := catalogStore.CreateTemplate(ctx, catalog.TemplateSpec{
		ProjectID: cpProj.ID, Name: "cp-uefi-secure", ImageRef: "file:///cp-uefi.qcow2",
		OSType: "linux", Format: "raw", Architecture: "amd64",
		Firmware: "uefi_secure", TPMEnabled: true,
		MinimumCPUs: 2, MinimumMemoryBytes: 2 << 30,
	})
	if err != nil {
		t.Fatalf("CreateTemplate cp-uefi-secure: %v", err)
	}
	cpUEFIRawSHA := sha256.Sum256([]byte("cp-uefi-raw"))
	if _, err := pool.Exec(ctx, `UPDATE latticeve.templates SET state = 'ready', raw_size_bytes = $2, raw_sha256 = $3 WHERE id = $1`,
		cpUEFITpl.ID, int64(1<<30), cpUEFIRawSHA[:]); err != nil {
		t.Fatal(err)
	}
	cpTplList, err := catalogStore.ListProjectTemplates(ctx, cpProj.ID)
	if err != nil {
		t.Fatalf("ListProjectTemplates: %v", err)
	}
	foundCPTpl := false
	for _, tpl := range cpTplList {
		if tpl.ID == cpUEFITpl.ID {
			foundCPTpl = true
			if tpl.Firmware != "uefi_secure" || !tpl.TPMEnabled {
				t.Fatalf("ListProjectTemplates firmware/tpm mismatch: %+v", tpl)
			}
		}
	}
	if !foundCPTpl {
		t.Fatal("ListProjectTemplates did not return cpUEFITpl")
	}

	cpISO, err := catalogStore.CreateISO(ctx, catalog.ISOSpec{
		ProjectID: cpProj.ID, Name: "cp-win-iso", URL: "https://example.com/cp.iso",
		OSType: "windows", Architecture: "amd64", Firmware: "uefi", TPMEnabled: true,
	})
	if err != nil {
		t.Fatalf("CreateISO cp-win-iso: %v", err)
	}
	cpISOList, err := catalogStore.ListISOs(ctx, cpProj.ID)
	if err != nil {
		t.Fatalf("ListISOs: %v", err)
	}
	foundCPISO := false
	for _, iso := range cpISOList {
		if iso.ID == cpISO.ID {
			foundCPISO = true
			if iso.Firmware != "uefi" || !iso.TPMEnabled {
				t.Fatalf("ListISOs firmware/tpm mismatch: %+v", iso)
			}
		}
	}
	if !foundCPISO {
		t.Fatal("ListISOs did not return cpISO")
	}

	cpFCTpl, err := catalogStore.CreateTemplate(ctx, catalog.TemplateSpec{
		ProjectID: cpProj.ID, Name: "cp-fc-tpl", ImageRef: "file:///cp-fc.ext4",
		OSType: "linux", Format: "firecracker_ext4", Architecture: "amd64",
		MinimumCPUs: 1, MinimumMemoryBytes: 512 << 20,
	})
	if err != nil {
		t.Fatalf("CreateTemplate cp-fc-tpl: %v", err)
	}
	cpFCRawSHA := sha256.Sum256([]byte("cp-fc-raw"))
	if _, err := pool.Exec(ctx, `UPDATE latticeve.templates SET state = 'ready', raw_size_bytes = $2, raw_sha256 = $3 WHERE id = $1`,
		cpFCTpl.ID, int64(512<<20), cpFCRawSHA[:]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := catalogStore.CreateVM(ctx, adminIdentity, cpProj.ID, catalog.VMCreateSpec{
		Name: "cp-fc-uefi-reject", TemplateID: cpFCTpl.ID, OfferingID: cpSmall.ID,
		StoragePoolID: cpPool.ID, Firmware: "uefi", IdempotencyKey: "cp-fc-uefi-reject",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("Firecracker UEFI CreateVM err = %v, want ErrInvalidSpecification", err)
	}
	if _, _, err := catalogStore.CreateVM(ctx, adminIdentity, cpProj.ID, catalog.VMCreateSpec{
		Name: "cp-fc-tpm-reject", TemplateID: cpFCTpl.ID, OfferingID: cpSmall.ID,
		StoragePoolID: cpPool.ID, TPMEnabled: &trueVal, IdempotencyKey: "cp-fc-tpm-reject",
	}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("Firecracker vTPM CreateVM err = %v, want ErrInvalidSpecification", err)
	}

	// 2. Multi-NIC CreateVM inheriting UEFI Secure Boot + vTPM, cloud-init config, and ClaimHostVMTask.
	cpVM, cpCreateJobID, err := catalogStore.CreateVM(ctx, adminIdentity, cpProj.ID, catalog.VMCreateSpec{
		Name: "cp-vm", TemplateID: cpUEFITpl.ID, OfferingID: cpSmall.ID,
		StoragePoolID: cpPool.ID, NetworkID: cpNet1.ID,
		AdditionalNetworkIDs: []string{cpNet2.ID},
		IdempotencyKey:       "cp-vm-create",
	})
	if err != nil {
		t.Fatalf("CreateVM cp-vm: %v", err)
	}
	if cpVM.Firmware != "uefi_secure" || !cpVM.TPMEnabled || cpVM.RootDiskBytes != int64(20<<30) {
		t.Fatalf("unexpected cpVM fields: %+v", cpVM)
	}
	var cpNetCfg string
	if err := pool.QueryRow(ctx, `SELECT cloud_init_network_config FROM latticeve.virtual_machines WHERE id = $1`, cpVM.ID).Scan(&cpNetCfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cpNetCfg, "eth0:") || !strings.Contains(cpNetCfg, "eth1:") || !strings.Contains(cpNetCfg, "via: 10.231.1.1") || strings.Contains(cpNetCfg, "via: 10.231.2.1") {
		t.Fatalf("unexpected multi-NIC cloud_init_network_config:\n%s", cpNetCfg)
	}
	var cpTask catalog.HostVMTask
	for attempt := 0; attempt < 32; attempt++ {
		task, claimed, claimErr := catalogStore.ClaimHostVMTask(ctx, cpHost.ID, cpHostFP[:], time.Minute)
		if claimErr != nil || !claimed {
			t.Fatalf("ClaimHostVMTask cpHost attempt=%d claimed=%t err=%v", attempt, claimed, claimErr)
		}
		if task.VMID == cpVM.ID {
			cpTask = task
			break
		}
	}
	if cpTask.VMID != cpVM.ID || cpTask.Firmware != "uefi_secure" || !cpTask.TPMEnabled || len(cpTask.Interfaces) != 2 {
		t.Fatalf("unexpected claimed HostVMTask: %+v", cpTask)
	}
	cpRootDiskID, _ := newUUID()
	if _, err := pool.Exec(ctx, `UPDATE latticeve.jobs SET status = 'succeeded', lease_owner = NULL, lease_until = NULL WHERE id = $1`, cpCreateJobID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running', root_disk_id = $2 WHERE id = $1`, cpVM.ID, cpRootDiskID); err != nil {
		t.Fatal(err)
	}
	cpNICs, err := catalogStore.ListVMNICs(ctx, cpProj.ID, cpVM.ID)
	if err != nil {
		t.Fatalf("ListVMNICs initial: %v", err)
	}
	if len(cpNICs) != 2 || cpNICs[0].NetworkID != cpNet1.ID || cpNICs[1].NetworkID != cpNet2.ID {
		t.Fatalf("unexpected initial NICs order: %+v", cpNICs)
	}

	// 3. ResizeVM safeguards and success path.
	if _, err := catalogStore.ResizeVM(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMResizeSpec{OfferingID: cpMedium.ID}); !errors.Is(err, catalog.ErrInvalidState) {
		t.Fatalf("ResizeVM while running err = %v, want ErrInvalidState", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'stopped' WHERE id = $1`, cpVM.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.ResizeVM(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMResizeSpec{OfferingID: cpTooSmall.ID}); !errors.Is(err, catalog.ErrOfferingUnavailable) {
		t.Fatalf("ResizeVM below template min err = %v, want ErrOfferingUnavailable", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.project_quotas (project_id, resource, hard_limit)
		VALUES ($1, 'vcpus', 3), ($1, 'memory_bytes', $2)
		ON CONFLICT (project_id, resource) DO UPDATE SET hard_limit = EXCLUDED.hard_limit`, cpProj.ID, int64(64<<30)); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.ResizeVM(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMResizeSpec{OfferingID: cpQuotaExceed.ID}); !errors.Is(err, catalog.ErrQuotaExceeded) {
		t.Fatalf("ResizeVM exceeding vcpu quota err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.project_quotas SET hard_limit = 16 WHERE project_id = $1 AND resource = 'vcpus'`, cpProj.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.ResizeVM(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMResizeSpec{OfferingID: cpHostExceed.ID}); !errors.Is(err, catalog.ErrOfferingUnavailable) {
		t.Fatalf("ResizeVM exceeding host capacity err = %v, want ErrOfferingUnavailable", err)
	}
	cpK3sNodeID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.k3s_nodes (id, cluster_id, project_id, role, ordinal, vm_id, k3s_version, state)
		VALUES ($1, $2, $3, 'agent', 99, $4, 'v1.32.2+k3s1', 'ready')`, cpK3sNodeID, k3sSGClusterID, bfProj.ID, cpVM.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.ResizeVM(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMResizeSpec{OfferingID: cpMedium.ID}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("ResizeVM on K3s node err = %v, want ErrConflict", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.k3s_nodes WHERE id = $1`, cpK3sNodeID); err != nil {
		t.Fatal(err)
	}
	resizedVM, err := catalogStore.ResizeVM(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMResizeSpec{OfferingID: cpMedium.ID})
	if err != nil {
		t.Fatalf("ResizeVM cpMedium: %v", err)
	}
	if resizedVM.OfferingID != cpMedium.ID || resizedVM.CPUs != 2 || resizedVM.MemoryBytes != int64(4<<30) || resizedVM.RootDiskBytes != int64(20<<30) {
		t.Fatalf("unexpected resizedVM fields: %+v", resizedVM)
	}

	// 4. Day-2 Multi-NIC attach/detach safeguards, 8-NIC cap, floating IP guard, and ListVMs deleting-port filter.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'running' WHERE id = $1`, cpVM.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.AttachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMNICAttachSpec{NetworkID: cpNet3.ID}); !errors.Is(err, catalog.ErrInvalidState) {
		t.Fatalf("AttachVMNIC while running err = %v, want ErrInvalidState", err)
	}
	if err := catalogStore.DetachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, cpNICs[1].ID); !errors.Is(err, catalog.ErrInvalidState) {
		t.Fatalf("DetachVMNIC while running err = %v, want ErrInvalidState", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.virtual_machines SET state = 'stopped' WHERE id = $1`, cpVM.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.AttachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMNICAttachSpec{NetworkID: cpNetOtherZone.ID}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("AttachVMNIC wrong zone err = %v, want ErrConflict", err)
	}
	cpNIC3, err := catalogStore.AttachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMNICAttachSpec{NetworkID: cpNet3.ID})
	if err != nil {
		t.Fatalf("AttachVMNIC cpNet3: %v", err)
	}
	cpNICs, err = catalogStore.ListVMNICs(ctx, cpProj.ID, cpVM.ID)
	if err != nil || len(cpNICs) != 3 {
		t.Fatalf("ListVMNICs after attach3 = %d err=%v, want 3", len(cpNICs), err)
	}
	if err := pool.QueryRow(ctx, `SELECT cloud_init_network_config FROM latticeve.virtual_machines WHERE id = $1`, cpVM.ID).Scan(&cpNetCfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cpNetCfg, "eth2:") {
		t.Fatalf("cloud_init_network_config missing eth2 after attach:\n%s", cpNetCfg)
	}
	for i := 4; i <= 8; i++ {
		if _, err := catalogStore.AttachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMNICAttachSpec{NetworkID: cpNet3.ID}); err != nil {
			t.Fatalf("AttachVMNIC #%d failed: %v", i, err)
		}
	}
	if _, err := catalogStore.AttachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, catalog.VMNICAttachSpec{NetworkID: cpNet3.ID}); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("9th AttachVMNIC err = %v, want ErrInvalidSpecification", err)
	}
	cpFIPID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.floating_ips (id, project_id, zone_id, provider_network_id, network_id, address, port_id, state)
		VALUES ($1, $2, $3, $4, $5, '192.168.59.150', $6, 'ready')`,
		cpFIPID, cpProj.ID, w1Zone.ID, bridgePN.ID, cpNet3.ID, cpNIC3.ID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.DetachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, cpNIC3.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("DetachVMNIC with floating IP err = %v, want ErrConflict", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.floating_ips WHERE id = $1`, cpFIPID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.DetachVMNIC(ctx, adminIdentity, cpProj.ID, cpVM.ID, cpNIC3.ID); err != nil {
		t.Fatalf("DetachVMNIC cpNIC3: %v", err)
	}
	cpNICs, err = catalogStore.ListVMNICs(ctx, cpProj.ID, cpVM.ID)
	if err != nil || len(cpNICs) != 7 {
		t.Fatalf("ListVMNICs after detach = %d err=%v, want 7", len(cpNICs), err)
	}
	listedCPVMs, err := catalogStore.ListVMs(ctx, cpProj.ID)
	if err != nil || len(listedCPVMs) != 1 {
		t.Fatalf("ListVMs cpProj len=%d err=%v", len(listedCPVMs), err)
	}
	if len(cpNIC3.IPAddresses) > 0 {
		for _, ip := range listedCPVMs[0].IPAddresses {
			if ip == cpNIC3.IPAddresses[0] {
				t.Fatalf("ListVMs leaked IP %s from deleting port %s", ip, cpNIC3.ID)
			}
		}
	}

	// 5. VM clone and stopped-VM template export preserve firmware & tpm_enabled.
	cpSnapID, _ := newUUID()
	cpSnapDisks, _ := json.Marshal([]catalog.VMSnapshotDisk{{
		Kind: "root", DiskID: cpRootDiskID, Format: "raw", SizeBytes: 20 << 30, StoragePoolID: cpPool.ID,
	}})
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.vm_snapshots (id, project_id, vm_id, name, include_memory, quiesce, size_bytes, host_id, disks, state)
		VALUES ($1, $2, $3, 'cp-snap', false, false, $4, $5, $6, 'ready')`,
		cpSnapID, cpProj.ID, cpVM.ID, int64(20<<30), cpHost.ID, cpSnapDisks); err != nil {
		t.Fatal(err)
	}
	cpClone, err := catalogStore.CloneVMFromSnapshot(ctx, adminIdentity, catalog.VMCloneFromSnapshotSpec{
		ProjectID: cpProj.ID, SnapshotID: cpSnapID, Name: "cp-vm-clone", NetworkID: cpNet1.ID,
	})
	if err != nil {
		t.Fatalf("CloneVMFromSnapshot cp-vm-clone: %v", err)
	}
	if cpClone.Firmware != "uefi_secure" || !cpClone.TPMEnabled {
		t.Fatalf("cloned VM lost firmware/tpm: %+v", cpClone)
	}
	cpExportedTpl, err := catalogStore.CreateTemplateFromVM(ctx, adminIdentity, catalog.CreateTemplateFromVMSpec{
		ProjectID: cpProj.ID, VMID: cpVM.ID, Name: "cp-exported-tpl", OSType: "linux",
	})
	if err != nil {
		t.Fatalf("CreateTemplateFromVM cp-exported-tpl: %v", err)
	}
	if cpExportedTpl.Firmware != "uefi_secure" || !cpExportedTpl.TPMEnabled {
		t.Fatalf("exported template lost firmware/tpm: %+v", cpExportedTpl)
	}

	// Schema v61: nic_index backfill preserves primary/secondary order and ranks duplicate-network Day-2 ports after max_idx.
	var cpNIC0Idx, cpNIC1Idx int
	if err := pool.QueryRow(ctx, `SELECT nic_index FROM latticeve.network_ports WHERE id = $1`, cpNICs[0].ID).Scan(&cpNIC0Idx); err != nil || cpNIC0Idx != 0 {
		t.Fatalf("cpVM primary port nic_index = %d err=%v, want 0", cpNIC0Idx, err)
	}
	if err := pool.QueryRow(ctx, `SELECT nic_index FROM latticeve.network_ports WHERE id = $1`, cpNICs[1].ID).Scan(&cpNIC1Idx); err != nil || cpNIC1Idx != 1 {
		t.Fatalf("cpVM secondary port nic_index = %d err=%v, want 1", cpNIC1Idx, err)
	}

	v61VMID, _ := newUUID()
	v61JobID, _ := newUUID()
	v61PortPrimary := "99999999-9999-4999-8999-999999999991"
	v61PortSecondary := "11111111-1111-4111-8111-111111111112"
	v61PortDay2 := "55555555-5555-4555-8555-555555555553"
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, host_id, storage_pool_id, state)
		VALUES ($1, $2, 'v61-backfill-vm', $3, $4, 2, $5, $6, $7, $8, 'stopped')`,
		v61VMID, cpProj.ID, cpUEFITpl.ID, cpSmall.ID, int64(2<<30), int64(20<<30), cpHost.ID, cpPool.ID); err != nil {
		t.Fatalf("insert v61-backfill-vm: %v", err)
	}
	v61Req, _ := json.Marshal(map[string]any{
		"network_id":             cpNet1.ID,
		"additional_network_ids": []string{cpNet2.ID},
	})
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.jobs (id, project_id, resource_type, resource_id, action, idempotency_key, request, status)
		VALUES ($1, $2, 'vm', $3, 'create', 'v61-backfill-create', $4, 'succeeded')`,
		v61JobID, cpProj.ID, v61VMID, v61Req); err != nil {
		t.Fatalf("insert v61 create job: %v", err)
	}
	v61BaseTime := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, nic_index, created_at)
		VALUES
			($1, $4, $5, 'vm', $7, '02:61:00:00:00:01', 0, $8),
			($2, $4, $6, 'vm', $7, '02:61:00:00:00:02', 0, $8),
			($3, $4, $5, 'vm', $7, '02:61:00:00:00:03', 0, $8 + interval '1 minute')`,
		v61PortPrimary, v61PortSecondary, v61PortDay2, cpProj.ID, cpNet1.ID, cpNet2.ID, v61VMID, v61BaseTime); err != nil {
		t.Fatalf("insert v61 ports: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.schema_version SET version = 60 WHERE singleton = true`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate(60 -> 61): %v", err)
	}
	var postV61Ver int
	if err := pool.QueryRow(ctx, `SELECT version FROM latticeve.schema_version WHERE singleton = true`).Scan(&postV61Ver); err != nil || postV61Ver != schemaVersion {
		t.Fatalf("schema_version after v61 backfill = %d err=%v, want %d", postV61Ver, err, schemaVersion)
	}
	v61NICs, err := catalogStore.ListVMNICs(ctx, cpProj.ID, v61VMID)
	if err != nil {
		t.Fatalf("ListVMNICs v61: %v", err)
	}
	if len(v61NICs) != 3 || v61NICs[0].ID != v61PortPrimary || v61NICs[1].ID != v61PortSecondary || v61NICs[2].ID != v61PortDay2 {
		t.Fatalf("v61 backfilled NIC order = %+v, want [%s %s %s]", v61NICs, v61PortPrimary, v61PortSecondary, v61PortDay2)
	}
	for i, id := range []string{v61PortPrimary, v61PortSecondary, v61PortDay2} {
		var idx int
		if err := pool.QueryRow(ctx, `SELECT nic_index FROM latticeve.network_ports WHERE id = $1`, id).Scan(&idx); err != nil || idx != i {
			t.Fatalf("v61 port %s nic_index = %d err=%v, want %d", id, idx, err, i)
		}
	}

	// Native OVN internal VPC DNS integration test.
	dnsVPC, err := catalogStore.CreateVPC(ctx, catalog.VPCSpec{
		ProjectID: cpProj.ID, ZoneID: w1Zone.ID, Name: "App VPC", CIDR: "10.90.0.0/16",
	})
	if err != nil {
		t.Fatalf("CreateVPC dnsVPC: %v", err)
	}
	dnsNet, err := catalogStore.CreateNetwork(ctx, catalog.NetworkSpec{
		ProjectID: cpProj.ID, ZoneID: w1Zone.ID, VPCID: dnsVPC.ID, Topology: "routed",
		Name: "Web Tier", IPv4CIDR: "10.90.1.0/24", IPv4Gateway: "10.90.1.1",
	})
	if err != nil {
		t.Fatalf("CreateNetwork dnsNet: %v", err)
	}
	dnsVMID, _ := newUUID()
	dnsPortID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, host_id, storage_pool_id, state)
		VALUES ($1, $2, 'web-01', $3, $4, 2, $5, $6, $7, $8, 'running')`,
		dnsVMID, cpProj.ID, cpUEFITpl.ID, cpSmall.ID, int64(2<<30), int64(20<<30), cpHost.ID, cpPool.ID); err != nil {
		t.Fatalf("insert dnsVM: %v", err)
	}
	dnsK3sClusterID, _ := newUUID()
	dnsK3sNodeID, _ := newUUID()
	dnsK3sVMID, _ := newUUID()
	dnsK3sPortID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.k3s_clusters
		(id, project_id, network_id, name, k3s_version, template_id, control_plane_offering_id, worker_offering_id, join_token_hash, state)
		VALUES ($1, $2, $3, 'dns-cluster', 'v1.31.0+k3s1', $4, $5, $5, decode('0000000000000000000000000000000000000000000000000000000000000000', 'hex'), 'ready')`,
		dnsK3sClusterID, cpProj.ID, dnsNet.ID, cpUEFITpl.ID, cpSmall.ID); err != nil {
		t.Fatalf("insert dns K3s cluster: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
		(id, project_id, name, template_id, offering_id, cpus, memory_bytes, root_disk_bytes, host_id, storage_pool_id, state)
		VALUES ($1, $2, 'k3s-dns-worker-0-aaaaaaaa', $3, $4, 2, $5, $6, $7, $8, 'running')`,
		dnsK3sVMID, cpProj.ID, cpUEFITpl.ID, cpSmall.ID, int64(2<<30), int64(20<<30), cpHost.ID, cpPool.ID); err != nil {
		t.Fatalf("insert dns K3s VM: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, nic_index)
		VALUES ($1, $2, $3, 'k3s_node', $4, '02:62:00:00:00:02', 0)`,
		dnsK3sPortID, cpProj.ID, dnsNet.ID, dnsK3sNodeID); err != nil {
		t.Fatalf("insert dns K3s port: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.ip_allocations (network_id, project_id, port_id, address, allocation_type)
		VALUES ($1, $2, $3, '10.90.1.11'::inet, 'private')`,
		dnsNet.ID, cpProj.ID, dnsK3sPortID); err != nil {
		t.Fatalf("insert dns K3s ip allocation: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.k3s_nodes
		(id, cluster_id, project_id, role, ordinal, vm_id, port_id, node_ip, k3s_version, state)
		VALUES ($1, $2, $3, 'agent', 0, $4, $5, '10.90.1.11'::inet, 'v1.31.0+k3s1', 'ready')`,
		dnsK3sNodeID, dnsK3sClusterID, cpProj.ID, dnsK3sVMID, dnsK3sPortID); err != nil {
		t.Fatalf("insert dns K3s node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.network_ports (id, project_id, network_id, owner_type, owner_id, mac_address, nic_index)
		VALUES ($1, $2, $3, 'vm', $4, '02:62:00:00:00:01', 0)`,
		dnsPortID, cpProj.ID, dnsNet.ID, dnsVMID); err != nil {
		t.Fatalf("insert dnsPort: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.ip_allocations (network_id, project_id, port_id, address, allocation_type)
		VALUES ($1, $2, $3, '10.90.1.10'::inet, 'private')`,
		dnsNet.ID, cpProj.ID, dnsPortID); err != nil {
		t.Fatalf("insert dns ip allocation: %v", err)
	}
	dnsLB, err := catalogStore.CreateLoadBalancer(ctx, catalog.LoadBalancerSpec{
		ProjectID: cpProj.ID, VPCID: dnsVPC.ID, Name: "API Gateway", VIP: "10.90.1.50", Protocol: "tcp", VIPPort: 443,
		Backends: []catalog.LoadBalancerBackend{{IP: "10.90.1.10", Port: 8443}},
	})
	if err != nil {
		t.Fatalf("CreateLoadBalancer dnsLB: %v", err)
	}
	_ = dnsLB
	customRec, err := catalogStore.CreateVPCDNSRecord(ctx, catalog.VPCDNSRecordSpec{
		ProjectID: cpProj.ID, VPCID: dnsVPC.ID, Hostname: "web-01.app-vpc.internal", IPAddresses: []string{"10.90.1.99"},
	})
	if err != nil {
		t.Fatalf("CreateVPCDNSRecord: %v", err)
	}
	customList, autoList, err := catalogStore.ListVPCDNSRecords(ctx, cpProj.ID, dnsVPC.ID)
	if err != nil {
		t.Fatalf("ListVPCDNSRecords: %v", err)
	}
	if len(customList) != 1 || customList[0].ID != customRec.ID {
		t.Fatalf("unexpected custom DNS records: %+v", customList)
	}
	wantAuto := map[string]bool{
		"web-01.web-tier.internal":                    false,
		"web-01.app-vpc.internal":                     true,
		"api-gateway.app-vpc.internal":                false,
		"api-gateway.lb.app-vpc.internal":             false,
		"k3s-dns-worker-0-aaaaaaaa.web-tier.internal": false,
		"k3s-dns-worker-0-aaaaaaaa.app-vpc.internal":  false,
	}
	for _, a := range autoList {
		wantOverridden, ok := wantAuto[a.Hostname]
		if ok {
			if a.Overridden != wantOverridden {
				t.Fatalf("auto DNS %s overridden = %v, want %v", a.Hostname, a.Overridden, wantOverridden)
			}
			delete(wantAuto, a.Hostname)
		}
	}
	if len(wantAuto) != 0 {
		t.Fatalf("missing expected auto DNS hostnames: %v (got %+v)", wantAuto, autoList)
	}
	dnsZones, err := catalogStore.ListDNSZonesToReconcile(ctx)
	if err != nil {
		t.Fatalf("ListDNSZonesToReconcile: %v", err)
	}
	foundVPCZone := false
	for _, z := range dnsZones {
		if z.Scope == "vpc:"+dnsVPC.ID {
			foundVPCZone = true
			if got := z.Records["web-01.app-vpc.internal"]; len(got) != 1 || got[0] != "10.90.1.99" {
				t.Fatalf("expected custom record to override auto DNS in zone, got %v", got)
			}
			if got := z.Records["api-gateway.lb.app-vpc.internal"]; len(got) != 1 || got[0] != "10.90.1.50" {
				t.Fatalf("expected LB DNS record in zone, got %v", got)
			}
			if got := z.Records["k3s-dns-worker-0-aaaaaaaa.app-vpc.internal"]; len(got) != 1 || got[0] != "10.90.1.11" {
				t.Fatalf("expected K3s node DNS record in zone, got %v", got)
			}
		}
	}
	if !foundVPCZone {
		t.Fatalf("ListDNSZonesToReconcile missing vpc:%s", dnsVPC.ID)
	}
	vpcDetail, err := catalogStore.GetVPC(ctx, cpProj.ID, dnsVPC.ID)
	if err != nil || len(vpcDetail.DNSRecords) != 1 {
		t.Fatalf("GetVPC DNSRecords = %+v err=%v, want 1", vpcDetail.DNSRecords, err)
	}
	if err := catalogStore.DeleteVPCDNSRecord(ctx, cpProj.ID, dnsVPC.ID, customRec.ID); err != nil {
		t.Fatalf("DeleteVPCDNSRecord: %v", err)
	}

	// GPU / PCIe VFIO passthrough integration test.
	pciHost, _, pciToken, err := catalogStore.CreateHostAndEnrollment(ctx, catalog.HostSpec{
		ZoneID: w1Zone.ID, Name: "gpu-host-1", ManagementAddress: "10.231.0.50",
	})
	if err != nil {
		t.Fatalf("CreateHostAndEnrollment pciHost: %v", err)
	}
	pciFP := sha256.Sum256([]byte("pci-host-cert-fp"))
	if err := catalogStore.ConsumeHostEnrollment(ctx, pciToken, pciHost.ID, pciFP[:], "pci-serial-1", time.Now().Add(24*time.Hour)); err != nil {
		t.Fatalf("ConsumeHostEnrollment pciHost: %v", err)
	}
	pciHB := catalog.HostHeartbeat{
		AgentVersion: "0.5.0", Architecture: "amd64", CPUs: 16, MemoryBytes: 64 << 30,
		KVMAvailable: true, IOMMUEnabled: true, LibvirtVersion: "12.5.0",
		PCIDevicesReported: true,
		PCIDevices: []catalog.HostPCIDeviceReport{
			{PCIAddress: "0000:01:00.0", VendorID: "10de", DeviceID: "2684", PCIClass: "030000", DeviceType: "gpu", VendorName: "NVIDIA", DeviceName: "GeForce RTX 4090", IOMMUGroup: 12, Driver: "vfio-pci", VFIOBound: true},
			{PCIAddress: "0000:01:00.1", VendorID: "10de", DeviceID: "22ba", PCIClass: "040300", DeviceType: "audio", VendorName: "NVIDIA", DeviceName: "NVIDIA Audio Device [10de:22ba]", IOMMUGroup: 12, Driver: "vfio-pci", VFIOBound: true},
			{PCIAddress: "0000:03:00.0", VendorID: "15b3", DeviceID: "101d", PCIClass: "020000", DeviceType: "nic", VendorName: "Mellanox", DeviceName: "ConnectX-6 Dx", IOMMUGroup: 15, Driver: "mlx5_core", VFIOBound: false},
		},
	}
	hbHost, err := catalogStore.RecordHostHeartbeat(ctx, pciHost.ID, pciFP[:], pciHB)
	if err != nil || !hbHost.IOMMUEnabled {
		t.Fatalf("RecordHostHeartbeat pciHost: host=%+v err=%v", hbHost, err)
	}
	hostPCIs, err := catalogStore.ListHostPCIDevices(ctx, w1Zone.ID, pciHost.ID)
	if err != nil || len(hostPCIs) != 3 {
		t.Fatalf("ListHostPCIDevices: len=%d err=%v", len(hostPCIs), err)
	}
	gpuDev, audioDev, nicDev := hostPCIs[0], hostPCIs[1], hostPCIs[2]
	if !gpuDev.PassthroughEnabled || !audioDev.PassthroughEnabled || nicDev.PassthroughEnabled {
		t.Fatalf("unexpected initial passthrough_enabled defaults: gpu=%v audio=%v nic=%v", gpuDev.PassthroughEnabled, audioDev.PassthroughEnabled, nicDev.PassthroughEnabled)
	}

	// Admin enables NIC passthrough.
	nicDev, err = catalogStore.SetHostPCIDevicePassthrough(ctx, adminIdentity, w1Zone.ID, pciHost.ID, nicDev.ID, true)
	if err != nil || !nicDev.PassthroughEnabled {
		t.Fatalf("SetHostPCIDevicePassthrough enable NIC: %+v err=%v", nicDev, err)
	}

	// Create stopped KVM VM on pciHost + another stopped KVM VM for IOMMU conflict check.
	pciVM1ID, _ := newUUID()
	pciVM2ID, _ := newUUID()
	for _, vmPair := range []struct{ id, name string }{{pciVM1ID, "gpu-vm-1"}, {pciVM2ID, "gpu-vm-2"}} {
		if _, err := pool.Exec(ctx, `INSERT INTO latticeve.virtual_machines
			(id, project_id, name, template_id, offering_id, runtime, cpus, memory_bytes, root_disk_bytes, host_id, storage_pool_id, state)
			VALUES ($1, $2, $3, $4, $5, 'libvirt', 4, $6, $7, $8, $9, 'stopped')`,
			vmPair.id, cpProj.ID, vmPair.name, cpUEFITpl.ID, cpSmall.ID, int64(4<<30), int64(20<<30), pciHost.ID, cpPool.ID); err != nil {
			t.Fatalf("insert %s: %v", vmPair.name, err)
		}
	}
	// Attach GPU and paired audio function (same IOMMU group 12) to pciVM1.
	if _, err := catalogStore.AttachVMPCIDevice(ctx, adminIdentity, cpProj.ID, pciVM1ID, gpuDev.ID); err != nil {
		t.Fatalf("AttachVMPCIDevice gpu: %v", err)
	}
	if _, err := catalogStore.AttachVMPCIDevice(ctx, adminIdentity, cpProj.ID, pciVM1ID, audioDev.ID); err != nil {
		t.Fatalf("AttachVMPCIDevice paired audio: %v", err)
	}
	// Attaching audio function to a different VM would also violate IOMMU group isolation.
	if _, err := catalogStore.SetHostPCIDevicePassthrough(ctx, adminIdentity, w1Zone.ID, pciHost.ID, gpuDev.ID, false); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("expected ErrConflict disabling attached GPU passthrough, got %v", err)
	}
	if err := catalogStore.DetachVMPCIDevice(ctx, adminIdentity, cpProj.ID, pciVM1ID, audioDev.ID); err != nil {
		t.Fatalf("DetachVMPCIDevice audio: %v", err)
	}
	if _, err := catalogStore.AttachVMPCIDevice(ctx, adminIdentity, cpProj.ID, pciVM2ID, audioDev.ID); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("expected ErrConflict attaching same IOMMU group to second VM, got %v", err)
	}
	// Migration rejected while GPU is attached.
	if _, _, err := catalogStore.MigrateVM(ctx, adminIdentity, catalog.VMMigrateSpec{
		ProjectID: cpProj.ID, VMID: pciVM1ID, TargetHostID: cpHost.ID, Mode: "cold",
	}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("expected ErrConflict migrating VM with attached GPU, got %v", err)
	}
	// Stale device not in next heartbeat is marked present=false.
	pciHB.PCIDevices = pciHB.PCIDevices[:2]
	if _, err := catalogStore.RecordHostHeartbeat(ctx, pciHost.ID, pciFP[:], pciHB); err != nil {
		t.Fatalf("second RecordHostHeartbeat pciHost: %v", err)
	}
	hostPCIsAfter, err := catalogStore.ListHostPCIDevices(ctx, w1Zone.ID, pciHost.ID)
	if err != nil || len(hostPCIsAfter) != 3 || hostPCIsAfter[2].Present {
		t.Fatalf("expected removed NIC marked present=false: %+v err=%v", hostPCIsAfter, err)
	}
	// Fencible VM list excludes VMs with attached PCI devices.
	fencible, err := catalogStore.ListHostFencibleVMIDs(ctx, pciHost.ID)
	if err != nil {
		t.Fatalf("ListHostFencibleVMIDs: %v", err)
	}
	for _, id := range fencible {
		if id == pciVM1ID {
			t.Fatalf("expected GPU VM %s excluded from fencible list", pciVM1ID)
		}
	}
	// Detach GPU and verify clean state.
	if err := catalogStore.DetachVMPCIDevice(ctx, adminIdentity, cpProj.ID, pciVM1ID, gpuDev.ID); err != nil {
		t.Fatalf("DetachVMPCIDevice gpu: %v", err)
	}

	// K3s one-click node replacement and auto-heal integration assertions.
	ahTrue := true
	if _, err := catalogStore.ScaleOrUpgradeK3sCluster(ctx, adminIdentity, cpProj.ID, dnsK3sClusterID, catalog.K3sClusterScaleSpec{
		AutoHealEnabled: &ahTrue,
	}); err != nil {
		t.Fatalf("ScaleOrUpgradeK3sCluster auto_heal_enabled: %v", err)
	}
	ahCluster, err := catalogStore.GetK3sCluster(ctx, cpProj.ID, dnsK3sClusterID)
	if err != nil || !ahCluster.AutoHealEnabled {
		t.Fatalf("expected auto_heal_enabled=true, cluster=%+v err=%v", ahCluster, err)
	}
	replacedNode, err := catalogStore.ReplaceK3sNode(ctx, adminIdentity, cpProj.ID, dnsK3sClusterID, dnsK3sNodeID, "kernel panic")
	if err != nil || replacedNode.ReplaceRequestedAt == nil || replacedNode.ReplaceReason != "kernel panic" {
		t.Fatalf("ReplaceK3sNode: node=%+v err=%v", replacedNode, err)
	}
	if _, err := catalogStore.ReplaceK3sNode(ctx, adminIdentity, cpProj.ID, dnsK3sClusterID, dnsK3sNodeID, "dup"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate ReplaceK3sNode, got %v", err)
	}
	reconcileList, err := catalogStore.ListK3sClustersToReconcile(ctx)
	if err != nil {
		t.Fatalf("ListK3sClustersToReconcile: %v", err)
	}
	foundReplacing := false
	for _, rc := range reconcileList {
		if rc.ID == dnsK3sClusterID {
			for _, rn := range rc.Nodes {
				if rn.ID == dnsK3sNodeID && rn.ReplaceRequested {
					foundReplacing = true
				}
			}
		}
	}
	if !foundReplacing {
		t.Fatalf("expected node %s to report ReplaceRequested=true in ListK3sClustersToReconcile", dnsK3sNodeID)
	}
	if err := catalogStore.SyncK3sClusterState(ctx, dnsK3sClusterID); err != nil {
		t.Fatalf("SyncK3sClusterState with replacing node: %v", err)
	}
	ahCluster, err = catalogStore.GetK3sCluster(ctx, cpProj.ID, dnsK3sClusterID)
	if err != nil || ahCluster.State != "reconciling" {
		t.Fatalf("expected cluster to stay reconciling while node is replacing, got state=%q err=%v", ahCluster.State, err)
	}
	// Reset node and verify TriggerK3sNodeAutoHeal marks node and sets last_healed_at.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_nodes SET replace_requested_at = NULL, replace_reason = '' WHERE id = $1`, dnsK3sNodeID); err != nil {
		t.Fatalf("reset replace_requested_at: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_clusters SET state = 'degraded', last_healed_at = NULL WHERE id = $1`, dnsK3sClusterID); err != nil {
		t.Fatalf("set cluster degraded: %v", err)
	}
	if err := catalogStore.TriggerK3sNodeAutoHeal(ctx, dnsK3sClusterID, dnsK3sNodeID, "NotReady"); err != nil {
		t.Fatalf("TriggerK3sNodeAutoHeal: %v", err)
	}
	ahCluster, err = catalogStore.GetK3sCluster(ctx, cpProj.ID, dnsK3sClusterID)
	if err != nil || ahCluster.State != "reconciling" || ahCluster.LastHealedAt == nil {
		t.Fatalf("expected auto-heal to set state=reconciling and last_healed_at, got %+v err=%v", ahCluster, err)
	}

	// K3s worker node pools CRUD, ordinal uniqueness across pools, sync, and delete.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.project_quotas SET hard_limit = CASE resource
		WHEN 'instances' THEN 64
		WHEN 'vcpus' THEN 128
		WHEN 'memory_bytes' THEN 549755813888
		WHEN 'storage_bytes' THEN 2199023255552
		ELSE hard_limit END
		WHERE project_id = $1`, cpProj.ID); err != nil {
		t.Fatalf("raise cpProj quota for node pool test: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_nodes SET replace_requested_at = NULL, replace_reason = '' WHERE id = $1`, dnsK3sNodeID); err != nil {
		t.Fatalf("reset node before pool test: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_clusters SET state = 'ready', runtime = 'libvirt', architecture = 'amd64', callback_token = 'tok', join_token = 'jtok' WHERE id = $1`, dnsK3sClusterID); err != nil {
		t.Fatalf("prepare cluster for pool test: %v", err)
	}
	pool1, err := catalogStore.CreateK3sNodePool(ctx, adminIdentity, cpProj.ID, dnsK3sClusterID, catalog.K3sNodePoolCreateSpec{
		Name:         "gpu-pool",
		OfferingID:   cpSmall.ID,
		Architecture: "amd64",
		DesiredCount: 1,
		Labels:       map[string]string{"workload": "gpu"},
		Taints:       []catalog.K3sNodeTaint{{Key: "nvidia.com/gpu", Value: "true", Effect: "NoSchedule"}},
	})
	if err != nil || pool1.Name != "gpu-pool" || pool1.State != "reconciling" {
		t.Fatalf("CreateK3sNodePool pool1: %+v err=%v", pool1, err)
	}
	pool2, err := catalogStore.CreateK3sNodePool(ctx, adminIdentity, cpProj.ID, dnsK3sClusterID, catalog.K3sNodePoolCreateSpec{
		Name:         "batch-pool",
		OfferingID:   cpSmall.ID,
		Architecture: "amd64",
		DesiredCount: 1,
	})
	if err != nil || pool2.Name != "batch-pool" {
		t.Fatalf("CreateK3sNodePool pool2: %+v err=%v", pool2, err)
	}
	// Verify ordinal 0 can coexist across distinct pools in the same cluster.
	p1NodeID, _ := newUUID()
	p2NodeID, _ := newUUID()
	if _, err := pool.Exec(ctx, `INSERT INTO latticeve.k3s_nodes (id, cluster_id, project_id, node_pool_id, role, ordinal, k3s_version, state)
		VALUES ($1, $2, $3, $4, 'agent', 0, 'v1.31.0+k3s1', 'ready'),
		       ($5, $2, $3, $6, 'agent', 0, 'v1.31.0+k3s1', 'ready')`,
		p1NodeID, dnsK3sClusterID, cpProj.ID, pool1.ID, p2NodeID, pool2.ID); err != nil {
		t.Fatalf("expected ordinal 0 unique per pool: %v", err)
	}
	newDesired := 2
	updatedPool, err := catalogStore.UpdateK3sNodePool(ctx, adminIdentity, cpProj.ID, dnsK3sClusterID, pool1.ID, catalog.K3sNodePoolUpdateSpec{
		DesiredCount: &newDesired,
	})
	if err != nil || updatedPool.DesiredCount != 2 {
		t.Fatalf("UpdateK3sNodePool: %+v err=%v", updatedPool, err)
	}
	poolsList, err := catalogStore.ListK3sNodePools(ctx, cpProj.ID, dnsK3sClusterID)
	if err != nil || len(poolsList) != 2 {
		t.Fatalf("ListK3sNodePools: len=%d err=%v", len(poolsList), err)
	}
	// Clean up synthetic pool nodes and verify DeleteK3sNodePool transitions to deleting.
	if _, err := pool.Exec(ctx, `UPDATE latticeve.k3s_nodes SET state = 'deleted' WHERE id IN ($1, $2)`, p1NodeID, p2NodeID); err != nil {
		t.Fatalf("mark synthetic pool nodes deleted: %v", err)
	}
	delPool, err := catalogStore.DeleteK3sNodePool(ctx, adminIdentity, cpProj.ID, dnsK3sClusterID, pool2.ID)
	if err != nil || delPool.State != "deleting" {
		t.Fatalf("DeleteK3sNodePool: %+v err=%v", delPool, err)
	}
	if err := catalogStore.SyncK3sClusterState(ctx, dnsK3sClusterID); err != nil {
		t.Fatalf("SyncK3sClusterState after pool delete: %v", err)
	}
	if _, err := catalogStore.GetK3sNodePool(ctx, cpProj.ID, dnsK3sClusterID, pool2.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("expected deleted pool2 to be NotFound after sync, got %v", err)
	}

	// Verify backup_targets CRUD, secret encryption/redaction, default swap, and test recording.
	t.Setenv("LATTICEVE_SECRET_KEY", "test-backup-secret-key-0123456789")
	bt1, err := catalogStore.CreateBackupTarget(ctx, catalog.BackupTargetSpec{
		Name:              "minio-primary",
		Kind:              "s3",
		IsDefault:         true,
		S3Endpoint:        "https://192.168.1.50:9000",
		S3Region:          "us-east-1",
		S3Bucket:          "latticeve-backups",
		S3Prefix:          "lab",
		S3AccessKeyID:     "minioadmin",
		S3SecretAccessKey: "super-secret-value",
	})
	if err != nil || !bt1.IsDefault || !bt1.HasSecretKey {
		t.Fatalf("CreateBackupTarget s3: %+v err=%v", bt1, err)
	}
	if _, err := catalogStore.CreateBackupTarget(ctx, catalog.BackupTargetSpec{
		Name:          "MINIO-PRIMARY",
		Kind:          "nfs",
		NFSServer:     "192.168.1.50",
		NFSExportPath: "/export/backups",
		NFSLocalPath:  "/mnt/latticeve/backups",
	}); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("expected duplicate case-insensitive backup target name conflict, got %v", err)
	}
	btCreds, err := catalogStore.GetBackupTargetCredentials(ctx, bt1.ID)
	if err != nil || btCreds.S3SecretAccessKey != "super-secret-value" {
		t.Fatalf("GetBackupTargetCredentials mismatch: err=%v", err)
	}
	bt2, err := catalogStore.CreateBackupTarget(ctx, catalog.BackupTargetSpec{
		Name:          "nfs-archive",
		Kind:          "nfs",
		IsDefault:     true,
		NFSServer:     "192.168.1.60",
		NFSExportPath: "/export/archive",
		NFSLocalPath:  "/mnt/latticeve/archive",
	})
	if err != nil || !bt2.IsDefault {
		t.Fatalf("CreateBackupTarget nfs: %+v err=%v", bt2, err)
	}
	bt1After, err := catalogStore.GetBackupTarget(ctx, bt1.ID)
	if err != nil || bt1After.IsDefault {
		t.Fatalf("expected bt1 default cleared when bt2 became default: %+v err=%v", bt1After, err)
	}
	tested, err := catalogStore.RecordBackupTargetTest(ctx, bt1.ID, true, "Connected to s3://latticeve-backups/lab")
	if err != nil || tested.LastTestOK == nil || !*tested.LastTestOK {
		t.Fatalf("RecordBackupTargetTest: %+v err=%v", tested, err)
	}
	if err := catalogStore.DeleteBackupTarget(ctx, bt1.ID); err != nil {
		t.Fatalf("DeleteBackupTarget bt1: %v", err)
	}
	if err := catalogStore.DeleteBackupTarget(ctx, bt2.ID); err != nil {
		t.Fatalf("DeleteBackupTarget bt2: %v", err)
	}

	// Verify backup_policies, backups, jobs.request secret redaction, hydration on claim, and cross-host restore.
	btVol, err := catalogStore.CreateBackupTarget(ctx, catalog.BackupTargetSpec{
		Name:              "minio-policy-test",
		Kind:              "s3",
		S3Endpoint:        "https://192.168.1.51:9000",
		S3Bucket:          "vol-backups",
		S3AccessKeyID:     "minio",
		S3SecretAccessKey: "never-in-job-json",
	})
	if err != nil {
		t.Fatalf("CreateBackupTarget btVol: %v", err)
	}
	bkVol, err := catalogStore.CreateVolume(ctx, catalog.VolumeSpec{
		ProjectID:     cpProj.ID,
		ZoneID:        zoneID,
		StoragePoolID: poolID,
		Name:          "bk-src-vol",
		SizeBytes:     1 << 30,
		Format:        "raw",
	})
	if err != nil {
		t.Fatalf("CreateVolume bk-src-vol: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE latticeve.volumes SET state = 'available' WHERE id = $1::uuid`, bkVol.ID); err != nil {
		t.Fatal(err)
	}
	bpol, err := catalogStore.CreateBackupPolicy(ctx, catalog.BackupPolicySpec{
		ProjectID:       cpProj.ID,
		Name:            "vol-hourly",
		SourceType:      "volume",
		SourceID:        bkVol.ID,
		BackupTargetID:  btVol.ID,
		IntervalMinutes: 60,
		RetentionCount:  5,
		RetentionDays:   7,
	})
	if err != nil {
		t.Fatalf("CreateBackupPolicy: %v", err)
	}
	bk, err := catalogStore.RunBackupPolicyNow(ctx, adminIdentity, cpProj.ID, bpol.ID)
	if err != nil || bk.State != "queued" {
		t.Fatalf("RunBackupPolicyNow: %+v err=%v", bk, err)
	}
	var jobReq string
	if err := pool.QueryRow(ctx, `SELECT request::text FROM latticeve.jobs WHERE resource_id = $1::uuid AND action = 'backup_create'`, bk.ID).Scan(&jobReq); err != nil {
		t.Fatalf("query backup_create job: %v", err)
	}
	if strings.Contains(jobReq, "never-in-job-json") {
		t.Fatalf("S3 secret leaked into jobs.request: %s", jobReq)
	}
	// Clean up test backup rows so later teardown isn't blocked.
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.jobs WHERE resource_id = $1::uuid`, bk.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.backups WHERE id = $1::uuid`, bk.ID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.DeleteBackupPolicy(ctx, cpProj.ID, bpol.ID); err != nil {
		t.Fatalf("DeleteBackupPolicy: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM latticeve.volumes WHERE id = $1::uuid`, bkVol.ID); err != nil {
		t.Fatal(err)
	}
	if err := catalogStore.DeleteBackupTarget(ctx, btVol.ID); err != nil {
		t.Fatalf("DeleteBackupTarget btVol: %v", err)
	}
}
