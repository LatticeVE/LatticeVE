package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/backup"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/hostagent"
	"github.com/latticeve/latticeve/internal/jobs"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/telemetry"
	"github.com/latticeve/latticeve/internal/templates"
)

type Check func(context.Context) error

type TokenAuthenticator interface {
	Authenticate(context.Context, string) (authn.Principal, error)
}

type SystemAuthorizer interface {
	SystemAccess(context.Context, string, string, authz.Permission) (bool, error)
}

type AccountAuthorizer interface {
	AccountAccess(context.Context, string, string, string, authz.Permission) (bool, error)
	ProjectAccess(context.Context, string, string, string, authz.Permission) (bool, error)
}

func Handler(ready Check, zones catalog.Infrastructure, projects catalog.Projects, accounts catalog.Accounts, memberships catalog.Memberships, authenticator TokenAuthenticator, authorizer SystemAuthorizer, accountAuthorizer AccountAuthorizer, enrollments ...HostEnrollment) http.Handler {
	var enrollment HostEnrollment
	if len(enrollments) > 0 {
		enrollment = enrollments[0]
	}
	return HandlerWithOptions(HandlerOptions{
		Ready:             ready,
		Zones:             zones,
		Projects:          projects,
		Accounts:          accounts,
		Memberships:       memberships,
		Authenticator:     authenticator,
		Authorizer:        authorizer,
		AccountAuthorizer: accountAuthorizer,
		Enrollment:        enrollment,
	})
}

func HandlerWithOptions(opts HandlerOptions) http.Handler {
	mux := http.NewServeMux()
	ready := opts.Ready
	zones := opts.Zones
	projects := opts.Projects
	accounts := opts.Accounts
	memberships := opts.Memberships
	authenticator := opts.Authenticator
	if opts.Ops != nil {
		authenticator = apiKeyAuthWrapper{base: authenticator, ops: opts.Ops}
	}
	authorizer := opts.Authorizer
	accountAuthorizer := opts.AccountAuthorizer
	enrollment := opts.Enrollment
	sessions := opts.Sessions
	if opts.LocalAccess != nil {
		sessions = opts.LocalAccess
	} else {
		allowLocalUsers := opts.LocalUsers != nil
		if sessions != nil {
			sessions = federatedSessions{SessionStore: sessions, allowLocalUsers: allowLocalUsers}
		}
		if authenticator != nil {
			authenticator = federatedAuthenticator{base: authenticator, allowLocalUsers: allowLocalUsers}
		}
	}
	if opts.PrincipalStates != nil {
		if authenticator != nil {
			authenticator = principalStateAuthenticator{base: authenticator, states: opts.PrincipalStates}
		}
		if sessions != nil {
			sessions = principalStateSessions{base: sessions, states: opts.PrincipalStates}
		}
	}
	consoleHub := opts.Console
	if consoleHub == nil {
		consoleHub = NewConsoleHub()
	}
	if opts.HostTasks != nil {
		consoleHub.SetHostVerifier(opts.HostTasks.VerifyHostCertificate)
	}
	k3sInspector := opts.K3sInspector
	if k3sInspector == nil {
		k3sInspector = k3s.NewInspector(15 * time.Second)
	}
	k3sEtcdSnapshots := opts.K3sEtcdSnapshots
	if k3sEtcdSnapshots == nil {
		if store, ok := opts.K3sClusters.(catalog.K3sEtcdSnapshots); ok {
			k3sEtcdSnapshots = store
		}
	}
	k3sLoadBalancers := opts.K3sLoadBalancers
	if k3sLoadBalancers == nil {
		if store, ok := opts.K3sClusters.(catalog.K3sLoadBalancers); ok {
			k3sLoadBalancers = store
		}
	}
	k3sLBClient := opts.K3sLBClient
	if k3sLBClient == nil {
		k3sLBClient = k3s.HTTPLoadBalancerClient{}
	}
	vmMaturity := opts.VMStorageMaturity
	if vmMaturity == nil {
		if store, ok := opts.Storage.(catalog.VMStorageMaturityStore); ok {
			vmMaturity = store
		} else if store, ok := opts.Projects.(catalog.VMStorageMaturityStore); ok {
			vmMaturity = store
		}
	}
	backupTargets := opts.BackupTargets
	if backupTargets == nil {
		if store, ok := opts.Storage.(catalog.BackupTargets); ok {
			backupTargets = store
		} else if store, ok := opts.Zones.(catalog.BackupTargets); ok {
			backupTargets = store
		}
	}
	backupTargetTester := opts.BackupTargetTester
	if backupTargetTester == nil {
		backupTargetTester = backup.TestTarget
	}
	backupsStore := opts.Backups
	if backupsStore == nil {
		if store, ok := opts.Storage.(catalog.Backups); ok {
			backupsStore = store
		}
	}
	obsStore := opts.Observability
	if obsStore == nil {
		if store, ok := opts.Ops.(catalog.ObservabilityStore); ok {
			obsStore = store
		}
	}
	idempotencyStore := opts.Idempotency
	if idempotencyStore == nil {
		if store, ok := opts.Projects.(IdempotencyStore); ok {
			idempotencyStore = store
		} else if store, ok := opts.Storage.(IdempotencyStore); ok {
			idempotencyStore = store
		} else if store, ok := opts.Zones.(IdempotencyStore); ok {
			idempotencyStore = store
		}
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if ready == nil || ready(ctx) != nil {
			writeProblem(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if zones != nil {
		mux.Handle("GET /api/v1/zones", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listZones(zones)))
		mux.Handle("POST /api/v1/zones", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createZone(zones)))
		mux.Handle("PATCH /api/v1/zones/{zoneID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, updateZone(zones)))
		mux.Handle("DELETE /api/v1/zones/{zoneID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteZone(zones)))
		mux.Handle("GET /api/v1/zones/{zoneID}/hosts", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listHosts(zones)))
		mux.Handle("POST /api/v1/zones/{zoneID}/hosts", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createHost(zones)))
		mux.Handle("POST /api/v1/zones/{zoneID}/hosts/join", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, joinHost(enrollment, opts.ControllerCASHA256)))
		mux.Handle("POST /api/v1/zones/{zoneID}/hosts/{hostID}/enrollment", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, issueHostEnrollment(enrollment)))
		mux.Handle("GET /api/v1/zones/{zoneID}/hosts/{hostID}/pci-devices", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listHostPCIDevices(zones)))
		mux.Handle("PATCH /api/v1/zones/{zoneID}/hosts/{hostID}/pci-devices/{deviceID}", requireSystemPrincipalWithSessions(authenticator, sessions, authorizer, authz.Admin, updateHostPCIDevice(zones)))
		mux.Handle("GET /api/v1/zones/{zoneID}/storage-pools", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listStoragePools(zones)))
		mux.Handle("POST /api/v1/zones/{zoneID}/storage-pools", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createStoragePool(zones)))
		mux.Handle("GET /api/v1/zones/{zoneID}/provider-networks", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listProviderNetworks(zones)))
		mux.Handle("POST /api/v1/zones/{zoneID}/provider-networks", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createProviderNetwork(zones)))
		mux.Handle("PATCH /api/v1/zones/{zoneID}/provider-networks/{providerNetworkID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, updateProviderNetwork(zones)))
		mux.Handle("POST /api/v1/zones/{zoneID}/provider-networks/{providerNetworkID}/state", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, setProviderNetworkState(zones)))
		mux.Handle("GET /api/v1/templates", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listTemplates(zones)))
		mux.Handle("POST /api/v1/templates", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createTemplate(zones, opts.TemplateStore != nil)))
		mux.Handle("DELETE /api/v1/templates/{templateID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteTemplate(zones, opts.TemplateStore, false)))
		mux.Handle("POST /api/v1/templates/{templateID}/import", requireSystemStreamingWithSessions(authenticator, sessions, authorizer, authz.Admin, importRawTemplate(opts.TemplateStore, opts.TemplateRecorder, opts.MaxTemplateBytes)))
		mux.Handle("POST /api/v1/templates/{templateID}/import-url", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, setTemplateImportSource(opts.TemplateStore, nil, opts.TemplateImports, false)))
		mux.Handle("GET /api/v1/instance-types", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listInstanceTypes(zones)))
		mux.Handle("POST /api/v1/instance-types", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createInstanceType(zones)))
		mux.Handle("DELETE /api/v1/instance-types/{instanceTypeID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteGlobalInstanceType(zones, false)))
		mux.Handle("GET /api/v1/vm-offerings", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listVMOfferings(zones)))
		mux.Handle("POST /api/v1/vm-offerings", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createVMOffering(zones)))
		mux.Handle("DELETE /api/v1/vm-offerings/{offeringID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteGlobalInstanceType(zones, true)))
		mux.Handle("GET /api/v1/network-profiles", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listNetworkProfiles(zones)))
		mux.Handle("POST /api/v1/network-profiles", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createNetworkProfile(zones)))
		mux.Handle("GET /api/v1/network-offerings", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listNetworkOfferings(zones)))
		mux.Handle("POST /api/v1/network-offerings", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createNetworkOffering(zones)))
		mux.Handle("GET /api/v1/cluster/agent-ca", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listAgentCAs(opts.AgentCARotation)))
		mux.Handle("POST /api/v1/cluster/agent-ca/stage", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, stageAgentCA(opts.AgentCARotation)))
		mux.Handle("POST /api/v1/cluster/agent-ca/promote", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, promoteAgentCA(opts.AgentCARotation)))
		mux.Handle("POST /api/v1/cluster/agent-ca/retire", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, retireAgentCA(opts.AgentCARotation, opts.HostTasks, consoleHub)))
	}
	mux.Handle("GET /api/v1/secondary-storage", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, getSecondaryStorage(opts.TemplateStore)))
	if opts.OIDCProviders != nil {
		mux.Handle("GET /api/v1/cluster/oidc-providers", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listOIDCProviders(opts.OIDCProviders)))
		mux.Handle("POST /api/v1/cluster/oidc-providers", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createOIDCProvider(opts.OIDCProviders, opts.OnOIDCChange)))
		mux.Handle("PATCH /api/v1/cluster/oidc-providers/{providerID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, updateOIDCProvider(opts.OIDCProviders, opts.OnOIDCChange)))
		mux.Handle("DELETE /api/v1/cluster/oidc-providers/{providerID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteOIDCProvider(opts.OIDCProviders, opts.OnOIDCChange)))
		mux.Handle("POST /api/v1/cluster/oidc-providers/test", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, testOIDCDiscovery(nil)))
	}
	if backupTargets != nil {
		mux.Handle("GET /api/v1/backup-targets", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listBackupTargets(backupTargets)))
		mux.Handle("POST /api/v1/backup-targets", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createBackupTarget(backupTargets)))
		mux.Handle("GET /api/v1/backup-targets/{targetID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, getBackupTarget(backupTargets)))
		mux.Handle("PATCH /api/v1/backup-targets/{targetID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, updateBackupTarget(backupTargets)))
		mux.Handle("DELETE /api/v1/backup-targets/{targetID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteBackupTarget(backupTargets)))
		mux.Handle("POST /api/v1/backup-targets/{targetID}/test", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, testBackupTarget(backupTargets, backupTargetTester)))
	}
	if projects != nil {
		mux.Handle("GET /api/v1/projects", requireAuthenticationWithSessions(authenticator, sessions, listProjects(projects)))
		mux.Handle("PATCH /api/v1/projects/{projectID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, updateProject(projects)))
		mux.Handle("DELETE /api/v1/projects/{projectID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, deleteProject(projects)))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/create-template", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createTemplateFromVM(projects, opts.TemplateStore, authorizer))))
		mux.Handle("POST /api/v1/projects/{projectID}/vm-snapshots/{snapshotID}/create-template", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createTemplateFromSnapshot(projects, opts.TemplateStore, authorizer))))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/clone", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, cloneVM(projects))))
		mux.Handle("GET /api/v1/projects/{projectID}/vms", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) { listVMs(projects)(w, r) }))
		mux.Handle("POST /api/v1/projects/{projectID}/vms", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createVM(projects)))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/actions", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, queueVMAction(projects)))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/resize", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, resizeVM(projects)))
		mux.Handle("GET /api/v1/projects/{projectID}/vms/{vmID}/nics", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVMNICs(projects)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/nics", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, attachVMNIC(projects)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vms/{vmID}/nics/{portID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, detachVMNIC(projects)))
		mux.Handle("GET /api/v1/projects/{projectID}/pci-devices", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listProjectPCIDevices(projects)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/vms/{vmID}/pci-devices", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVMPCIDevices(projects)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/pci-devices", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, attachVMPCIDevice(projects)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vms/{vmID}/pci-devices/{deviceID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, detachVMPCIDevice(projects)))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/migrate", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, migrateVM(vmMaturity))))
		mux.Handle("GET /api/v1/projects/{projectID}/vms/{vmID}/migrations", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVMMigrations(vmMaturity)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/console", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, issueConsoleTicket(projects, consoleHub)))
		mux.HandleFunc("GET /api/v1/projects/{projectID}/vms/{vmID}/console/ws", consoleWebSocket(projects, accountAuthorizer, consoleHub))
		mux.Handle("GET /api/v1/projects/{projectID}/networks", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) { listNetworks(projects)(w, r) }))
		mux.Handle("POST /api/v1/projects/{projectID}/networks", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createNetwork(projects)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/networks/{networkID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteNetwork(projects)))
		mux.Handle("GET /api/v1/projects/{projectID}/vpcs", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVPCs(opts.VPCs)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vpcs", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createVPC(opts.VPCs)))
		mux.Handle("GET /api/v1/projects/{projectID}/vpcs/{vpcID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getVPC(opts.VPCs)(w, r)
		}))
		mux.Handle("PATCH /api/v1/projects/{projectID}/vpcs/{vpcID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, updateVPC(opts.VPCs)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vpcs/{vpcID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVPC(opts.VPCs)))
		mux.Handle("POST /api/v1/projects/{projectID}/vpcs/{vpcID}/routes", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, addVPCRoute(opts.VPCs)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vpcs/{vpcID}/routes/{routeID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVPCRoute(opts.VPCs)))
		mux.Handle("GET /api/v1/projects/{projectID}/vpcs/{vpcID}/dns-records", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVPCDNSRecords(opts.VPCs)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vpcs/{vpcID}/dns-records", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createVPCDNSRecord(opts.VPCs)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vpcs/{vpcID}/dns-records/{recordID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVPCDNSRecord(opts.VPCs)))
		mux.Handle("GET /api/v1/projects/{projectID}/vpc-peerings", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVPCPeerings(opts.VPCs)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vpc-peerings", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createVPCPeering(opts.VPCs)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vpc-peerings/{peeringID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVPCPeering(opts.VPCs)))
		mux.Handle("GET /api/v1/projects/{projectID}/load-balancers", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listLoadBalancers(opts.VPCs)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/load-balancers", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createLoadBalancer(opts.VPCs))))
		mux.Handle("PUT /api/v1/projects/{projectID}/load-balancers/{loadBalancerID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, updateLoadBalancerBackends(opts.VPCs)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/load-balancers/{loadBalancerID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteLoadBalancer(opts.VPCs)))
		mux.Handle("GET /api/v1/projects/{projectID}/networks/{networkID}/ports", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listNetworkPorts(opts.NetworkPorts)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/networks/{networkID}/ports", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createNetworkPort(opts.NetworkPorts)))
		mux.Handle("POST /api/v1/projects/{projectID}/ports/{portID}/allocations", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, allocatePortIP(opts.NetworkPorts)))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sClusters(opts.K3sClusters)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createK3sCluster(opts.K3sClusters))))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getK3sCluster(opts.K3sClusters)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/kubeconfig", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getK3sKubeconfig(opts.K3sClusters)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/pods", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sClusterPods(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/live-nodes", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sClusterLiveNodes(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/workloads", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sClusterWorkloads(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/events", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sClusterEvents(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/services", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sClusterServices(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/health", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getK3sClusterHealth(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/pods/{namespace}/{podName}/logs", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getK3sClusterPodLogs(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("DELETE /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/pods/{namespace}/{podName}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			deleteK3sClusterPod(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/workloads/{kind}/{namespace}/{name}/restart", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			restartK3sClusterWorkload(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/workloads/{kind}/{namespace}/{name}/scale", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			scaleK3sClusterWorkload(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/live-nodes/{nodeName}/action", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			actionK3sClusterLiveNode(opts.K3sClusters, k3sInspector)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/nodes/{nodeID}/replace", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, replaceK3sNode(opts.K3sClusters)))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sNodePools(opts.K3sClusters)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createK3sNodePool(opts.K3sClusters))))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools/{poolID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getK3sNodePool(opts.K3sClusters)(w, r)
		}))
		mux.Handle("PATCH /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools/{poolID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, updateK3sNodePool(opts.K3sClusters)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/node-pools/{poolID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteK3sNodePool(opts.K3sClusters)))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/scale", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, scaleK3sCluster(opts.K3sClusters)))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/upgrade-plan", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getK3sUpgradePlan(opts.K3sClusters, opts.ProjectCatalog, k3sInspector)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/csi-manifest", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getK3sCSIManifest(opts.K3sClusters, projects, opts.PublicURL)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sEtcdSnapshots(k3sEtcdSnapshots)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createK3sEtcdSnapshot(k3sEtcdSnapshots)))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots/{snapshotID}/restore", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, restoreK3sEtcdSnapshot(k3sEtcdSnapshots)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/etcd-snapshots/{snapshotID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteK3sEtcdSnapshot(k3sEtcdSnapshots)))
		mux.Handle("GET /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/load-balancers", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listK3sLoadBalancers(k3sLoadBalancers)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/k3s-clusters/{clusterID}/load-balancers/sync", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			syncK3sLoadBalancers(opts.K3sClusters, k3sLoadBalancers, k3sLBClient)(w, r)
		}))
		mux.Handle("DELETE /api/v1/projects/{projectID}/k3s-clusters/{clusterID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteK3sCluster(opts.K3sClusters)))
		mux.Handle("GET /api/v1/projects/{projectID}/security-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listSecurityGroups(opts.SecurityGroups)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/security-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createSecurityGroup(opts.SecurityGroups)))
		mux.Handle("GET /api/v1/projects/{projectID}/security-groups/{securityGroupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getSecurityGroup(opts.SecurityGroups)(w, r)
		}))
		mux.Handle("DELETE /api/v1/projects/{projectID}/security-groups/{securityGroupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteSecurityGroup(opts.SecurityGroups)))
		mux.Handle("POST /api/v1/projects/{projectID}/security-groups/{securityGroupID}/rules", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, addSecurityGroupRule(opts.SecurityGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/security-groups/{securityGroupID}/rules/{ruleID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteSecurityGroupRule(opts.SecurityGroups)))
		mux.Handle("POST /api/v1/projects/{projectID}/ports/{portID}/security-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, attachPortSecurityGroup(opts.SecurityGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/ports/{portID}/security-groups/{securityGroupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, detachPortSecurityGroup(opts.SecurityGroups)))
		mux.Handle("GET /api/v1/projects/{projectID}/floating-ips", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listFloatingIPs(opts.FloatingIPs)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/floating-ips", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createFloatingIP(opts.FloatingIPs))))
		mux.Handle("POST /api/v1/projects/{projectID}/floating-ips/{floatingIPID}/associate", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, associateFloatingIP(opts.FloatingIPs)))
		mux.Handle("POST /api/v1/projects/{projectID}/floating-ips/{floatingIPID}/disassociate", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, disassociateFloatingIP(opts.FloatingIPs)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/floating-ips/{floatingIPID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteFloatingIP(opts.FloatingIPs)))
		mux.Handle("GET /api/v1/projects/{projectID}/templates", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listProjectTemplates(opts.ProjectCatalog)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/templates", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createProjectTemplate(opts.ProjectCatalog, opts.TemplateStore != nil)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/templates/{templateID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteProjectTemplate(opts.ProjectCatalog, opts.TemplateStore)))
		mux.Handle("POST /api/v1/projects/{projectID}/templates/{templateID}/import", requireProjectStreamingWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, importProjectTemplate(opts.ProjectCatalog, opts.TemplateStore, opts.TemplateRecorder, opts.MaxTemplateBytes)))
		mux.Handle("POST /api/v1/projects/{projectID}/templates/{templateID}/import-url", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, setProjectTemplateImportSource(opts.TemplateStore, opts.ProjectCatalog, opts.TemplateImports)))
		mux.Handle("GET /api/v1/projects/{projectID}/instance-types", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listProjectInstanceTypes(opts.ProjectCatalog)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/instance-types", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, createProjectInstanceType(opts.ProjectCatalog)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/instance-types/{instanceTypeID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, deleteProjectInstanceType(opts.ProjectCatalog)))
		mux.Handle("GET /api/v1/projects/{projectID}/vm-offerings", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listProjectVMOfferings(opts.ProjectCatalog)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vm-offerings", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, createProjectVMOffering(opts.ProjectCatalog)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vm-offerings/{offeringID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, deleteProjectVMOffering(opts.ProjectCatalog)))
		mux.Handle("GET /api/v1/projects/{projectID}/network-profiles", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listProjectNetworkProfiles(opts.ProjectCatalog)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/network-profiles", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, createProjectNetworkProfile(opts.ProjectCatalog)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/network-profiles/{networkProfileID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, deleteProjectNetworkProfile(opts.ProjectCatalog)))
		mux.Handle("GET /api/v1/projects/{projectID}/network-offerings", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listProjectNetworkOfferings(opts.ProjectCatalog)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/network-offerings", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, createProjectNetworkOffering(opts.ProjectCatalog)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/network-offerings/{offeringID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, deleteProjectNetworkOffering(opts.ProjectCatalog)))
		mux.Handle("GET /api/v1/projects/{projectID}/jobs", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) { listJobs(projects)(w, r) }))
		mux.Handle("GET /api/v1/projects/{projectID}/jobs/{jobID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) { getJob(projects)(w, r) }))
		mux.Handle("GET /api/v1/projects/{projectID}/quotas", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			getProjectQuotas(opts.Extras)(w, r)
		}))
		mux.Handle("GET /api/v1/projects/{projectID}/ssh-keys", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listSSHKeys(opts.Extras)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/ssh-keys", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createSSHKey(opts.Extras)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/ssh-keys/{sshKeyID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteSSHKey(opts.Extras)))
		mux.Handle("GET /api/v1/projects/{projectID}/invites", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listInvites(opts.Extras, "project")(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/invites", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, createInvite(opts.Extras, "project", opts.SMTP, opts.Mailer, opts.PublicURL)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/invites/{inviteID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, revokeInvite(opts.Extras, "project")))
		mux.Handle("POST /api/v1/invites/accept", requireAuthenticationWithSessions(authenticator, sessions, acceptInvite(opts.Extras)))
		if accounts != nil {
			mux.Handle("GET /api/v1/accounts", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listAccounts(accounts)))
			mux.Handle("POST /api/v1/accounts", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createAccount(accounts)))
			mux.Handle("POST /api/v1/accounts/{accountID}/projects", requireAccountWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) { createProject(projects)(w, r) }))
			mux.Handle("GET /api/v1/accounts/{accountID}/invites", requireAccountWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
				listInvites(opts.Extras, "account")(w, r)
			}))
			mux.Handle("POST /api/v1/accounts/{accountID}/invites", requireAccountWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, createInvite(opts.Extras, "account", opts.SMTP, opts.Mailer, opts.PublicURL)))
			mux.Handle("DELETE /api/v1/accounts/{accountID}/invites/{inviteID}", requireAccountWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, revokeInvite(opts.Extras, "account")))
			if memberships != nil {
				mux.Handle("GET /api/v1/accounts/{accountID}/members", requireAccountWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
					listMemberships(memberships, "account")(w, r)
				}))
				mux.Handle("POST /api/v1/accounts/{accountID}/members", requireAccountWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, setMembership(memberships, "account")))
				mux.Handle("DELETE /api/v1/accounts/{accountID}/members/{memberID}", requireAccountWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, revokeMembership(memberships, "account")))
			}
		}
		if memberships != nil {
			mux.Handle("GET /api/v1/projects/{projectID}/members", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
				listMemberships(memberships, "project")(w, r)
			}))
			mux.Handle("POST /api/v1/projects/{projectID}/members", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, setMembership(memberships, "project")))
			mux.Handle("DELETE /api/v1/projects/{projectID}/members/{memberID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Admin, revokeMembership(memberships, "project")))
		}
	}
	localUsers := opts.LocalUsers
	if localUsers == nil && opts.LocalAccess != nil {
		if u, ok := opts.LocalAccess.(catalog.LocalUsers); ok {
			localUsers = u
		}
	}
	var localPasswordLoginStore LocalPasswordLoginStore
	if opts.LocalAccess != nil {
		if s, ok := opts.LocalAccess.(LocalPasswordLoginStore); ok {
			localPasswordLoginStore = s
		}
	}
	if localPasswordLoginStore == nil && localUsers != nil {
		if s, ok := localUsers.(LocalPasswordLoginStore); ok {
			localPasswordLoginStore = s
		}
	}
	authLimiter := newSharedIPRateLimiter(opts.Cache, "auth", authRateLimitPerMinute, time.Minute)
	mux.HandleFunc("GET /auth/providers", listAuthProviders(opts.OIDC))
	mux.HandleFunc("GET /auth/setup", localAccessStatus(opts.LocalAccess, localUsers))
	mux.HandleFunc("POST /auth/setup", authLimiter.wrap(redeemLocalAccess(opts.LocalAccess, authn.LocalAccessSetup, opts.SessionTTL)))
	mux.HandleFunc("POST /auth/local-login", authLimiter.wrap(redeemLocalAccess(opts.LocalAccess, authn.LocalAccessLogin, opts.SessionTTL)))
	mux.HandleFunc("POST /auth/password-login", authLimiter.wrap(localPasswordLogin(localPasswordLoginStore, opts.SessionTTL)))
	mux.HandleFunc("POST /auth/change-password", authLimiter.wrap(requireAuthenticationWithSessions(authenticator, sessions, changeLocalPassword(localUsers)).ServeHTTP))
	mux.HandleFunc("GET /auth/login", authLimiter.wrap(beginOIDCLogin(opts.OIDC)))
	mux.HandleFunc("GET /auth/callback", authLimiter.wrap(completeOIDCCallback(opts.OIDC, sessions, opts.SessionTTL)))
	mux.HandleFunc("GET /auth/me", currentPrincipal(authenticator, sessions, authorizer, localUsers))
	mux.HandleFunc("POST /auth/session", authLimiter.wrap(createTokenSession(authenticator, sessions, authorizer, localUsers, opts.SessionTTL)))
	mux.HandleFunc("POST /auth/logout", logoutSession(sessions))
	if localUsers != nil {
		mux.Handle("GET /api/v1/local-users", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listLocalUsers(localUsers)))
		mux.Handle("POST /api/v1/local-users", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createLocalUser(localUsers)))
		mux.Handle("PATCH /api/v1/local-users/{userID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, updateLocalUser(localUsers)))
		mux.Handle("DELETE /api/v1/local-users/{userID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteLocalUser(localUsers)))
	}
	if opts.SetupReadiness != nil {
		mux.Handle("GET /api/v1/setup/readiness", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, getSetupReadiness(opts.SetupReadiness, opts.PublicURL)))
	}
	mux.HandleFunc("GET /api/agent/v1/enrollment-ca", getEnrollmentCA(enrollment, opts.ControllerCAPEM, opts.ControllerCASHA256, opts.AgentCAPEM))
	mux.HandleFunc("POST /api/agent/v1/enroll", authLimiter.wrap(redeemHostEnrollment(enrollment, opts.AgentCAPEM)))
	mux.HandleFunc("POST /api/agent/v1/renew", authLimiter.wrap(renewHostAgentCertificate(enrollment)))
	mux.HandleFunc("POST /api/agent/v1/heartbeat", hostAgentHeartbeat(enrollment))
	mux.HandleFunc("GET /api/agent/v1/ca-bundle", getAgentCABundle(opts.HostTasks, opts.AgentCARotation))
	mux.HandleFunc("GET /api/agent/v1/templates/{templateID}/raw", downloadRawTemplate(opts.HostTasks, opts.TemplateStore))
	mux.HandleFunc("GET /api/agent/v1/templates/{templateID}/kernel", downloadTemplateKernel(opts.HostTasks, opts.TemplateStore))
	mux.HandleFunc("POST /api/agent/v1/templates/{templateID}/upload", uploadAgentTemplate(opts.HostTasks, opts.TemplateStore, opts.TemplateRecorder, opts.MaxTemplateBytes))
	mux.HandleFunc("GET /api/agent/v1/isos/{isoID}/raw", downloadRawISO(opts.HostTasks, opts.TemplateStore))
	mux.HandleFunc("POST /api/agent/v1/tasks/claim", claimHostVMTask(opts.HostTasks, opts.TaskNotifier))
	mux.HandleFunc("POST /api/agent/v1/tasks/{jobID}/renew", renewHostVMTask(opts.HostTasks))
	mux.HandleFunc("POST /api/agent/v1/tasks/{jobID}/complete", completeHostVMTask(opts.HostTasks))
	mux.HandleFunc("POST /api/agent/v1/tasks/{jobID}/fail", failHostVMTask(opts.HostTasks))
	mux.HandleFunc("GET /api/agent/v1/console/ws", consoleAgentWebSocket(opts.HostTasks, consoleHub))
	mux.HandleFunc("POST /api/internal/k3s/{clusterID}/kubeconfig", authLimiter.wrap(postK3sKubeconfigCallback(opts.K3sClusters)))
	if opts.Ops != nil {
		mux.Handle("GET /api/v1/events", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listEvents(opts.Ops, false)))
		mux.Handle("GET /api/v1/alerts", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listAlerts(opts.Ops)))
		mux.Handle("POST /api/v1/alerts", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createAlert(opts.Ops, opts.SMTP, opts.Mailer)))
		mux.Handle("POST /api/v1/alerts/{alertID}/acknowledge", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, _, ok := authenticateHTTPRequest(w, r, authenticator, sessions)
			if ok {
				updateAlertState(opts.Ops, "acknowledged")(w, r, p)
			}
		})))
		mux.Handle("POST /api/v1/alerts/{alertID}/resolve", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, _, ok := authenticateHTTPRequest(w, r, authenticator, sessions)
			if ok {
				updateAlertState(opts.Ops, "resolved")(w, r, p)
			}
		})))
		if accountAuthorizer != nil {
			mux.Handle("GET /api/v1/projects/{projectID}/events", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
				listEvents(opts.Ops, true)(w, r)
			}))
		}
		apiKeyLimiter := newSharedIPRateLimiter(opts.Cache, "apikey", 20, time.Minute)
		mux.Handle("GET /api/v1/api-keys", requireAuthenticationWithSessions(authenticator, sessions, listAPIKeys(opts.Ops)))
		mux.Handle("POST /api/v1/api-keys", apiKeyLimiter.wrapHandler(requireAuthenticationWithSessions(authenticator, sessions, createAPIKey(opts.Ops))))
		mux.Handle("DELETE /api/v1/api-keys/{keyID}", requireAuthenticationWithSessions(authenticator, sessions, revokeAPIKey(opts.Ops)))
	}
	if opts.SMTP != nil {
		mux.Handle("GET /api/v1/cluster/smtp", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, getSMTPSettings(opts.SMTP)))
		mux.Handle("PUT /api/v1/cluster/smtp", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, updateSMTPSettings(opts.SMTP)))
		mux.Handle("POST /api/v1/cluster/smtp/test", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, testSMTPSettings(opts.SMTP, opts.Mailer)))
	}
	if obsStore != nil {
		mux.Handle("GET /api/v1/cluster/alert-webhooks", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, listAlertWebhooks(obsStore)))
		mux.Handle("POST /api/v1/cluster/alert-webhooks", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, createAlertWebhook(obsStore)))
		mux.Handle("PATCH /api/v1/cluster/alert-webhooks/{webhookID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, updateAlertWebhook(obsStore)))
		mux.Handle("DELETE /api/v1/cluster/alert-webhooks/{webhookID}", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, deleteAlertWebhook(obsStore)))
		mux.Handle("POST /api/v1/cluster/alert-webhooks/{webhookID}/test", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, testAlertWebhook(obsStore)))
		metricsLimiter := newSharedIPRateLimiter(opts.Cache, "metrics", 120, time.Minute)
		mux.Handle("GET /metrics", metricsLimiter.wrapHandler(metricsHandler(obsStore, opts.MetricsToken, opts.TelemetryMetrics, authenticator, sessions, authorizer)))
	}
	if authorizer != nil {
		mux.Handle("GET /api/v1/cluster/k3s-images/catalog", requireSystemWithSessions(authenticator, sessions, authorizer, authz.View, listK3sImageCatalog(opts.K3sImageSyncer)))
		mux.Handle("POST /api/v1/cluster/k3s-images/import", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, importK3sCatalogImage(opts.K3sImageSyncer)))
		mux.Handle("POST /api/v1/cluster/k3s-images/sync", requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, syncK3sImageCatalog(opts.K3sImageSyncer)))
	}
	if opts.Storage != nil && accountAuthorizer != nil {
		mux.Handle("GET /api/v1/projects/{projectID}/volumes", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVolumes(opts.Storage)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/volumes", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createVolume(opts.Storage))))
		mux.Handle("POST /api/v1/projects/{projectID}/volumes/{volumeID}/attach", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, attachVolume(opts.Storage)))
		mux.Handle("POST /api/v1/projects/{projectID}/volumes/{volumeID}/detach", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, detachVolume(opts.Storage)))
		mux.Handle("POST /api/v1/projects/{projectID}/volumes/{volumeID}/resize", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, resizeVolume(opts.Storage)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/volumes/{volumeID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVolume(opts.Storage)))

		mux.Handle("GET /api/v1/projects/{projectID}/volume-snapshots", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVolumeSnapshots(opts.Storage)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/volume-snapshots", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createVolumeSnapshot(opts.Storage))))
		mux.Handle("DELETE /api/v1/projects/{projectID}/volume-snapshots/{snapshotID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVolumeSnapshot(opts.Storage)))

		mux.Handle("GET /api/v1/projects/{projectID}/vm-snapshots", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVMSnapshots(opts.Storage)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vm-snapshots", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createVMSnapshot(opts.Storage))))
		mux.Handle("POST /api/v1/projects/{projectID}/vm-snapshots/{snapshotID}/revert", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, revertVMSnapshot(opts.Storage)))
		mux.Handle("POST /api/v1/projects/{projectID}/vm-snapshots/{snapshotID}/clone", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, cloneVMFromSnapshot(vmMaturity))))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vm-snapshots/{snapshotID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVMSnapshot(opts.Storage)))

		mux.Handle("GET /api/v1/projects/{projectID}/snapshot-policies", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listSnapshotPolicies(vmMaturity)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/snapshot-policies", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createSnapshotPolicy(vmMaturity)))
		mux.Handle("PATCH /api/v1/projects/{projectID}/snapshot-policies/{policyID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, updateSnapshotPolicy(vmMaturity)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/snapshot-policies/{policyID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteSnapshotPolicy(vmMaturity)))
		mux.Handle("POST /api/v1/projects/{projectID}/snapshot-policies/{policyID}/run", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, runSnapshotPolicyNow(vmMaturity)))
	}
	if backupsStore != nil && accountAuthorizer != nil {
		mux.Handle("GET /api/v1/projects/{projectID}/backup-policies", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, listBackupPolicies(backupsStore)))
		mux.Handle("POST /api/v1/projects/{projectID}/backup-policies", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createBackupPolicy(backupsStore)))
		mux.Handle("GET /api/v1/projects/{projectID}/backup-policies/{policyID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, getBackupPolicy(backupsStore)))
		mux.Handle("PATCH /api/v1/projects/{projectID}/backup-policies/{policyID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, updateBackupPolicy(backupsStore)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/backup-policies/{policyID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteBackupPolicy(backupsStore)))
		mux.Handle("POST /api/v1/projects/{projectID}/backup-policies/{policyID}/run", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, runBackupPolicyNow(backupsStore)))

		mux.Handle("GET /api/v1/projects/{projectID}/backups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, listBackups(backupsStore)))
		mux.Handle("POST /api/v1/projects/{projectID}/backups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, createBackup(backupsStore))))
		mux.Handle("GET /api/v1/projects/{projectID}/backups/{backupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, getBackup(backupsStore)))
		mux.Handle("POST /api/v1/projects/{projectID}/backups/{backupID}/restore", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, withOptionalIdempotency(idempotencyStore, restoreBackup(backupsStore))))
		mux.Handle("DELETE /api/v1/projects/{projectID}/backups/{backupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteBackup(backupsStore)))
	}
	if opts.ComputeGroups != nil && accountAuthorizer != nil {
		mux.Handle("GET /api/v1/projects/{projectID}/instance-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listInstanceGroups(opts.ComputeGroups)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/instance-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createInstanceGroup(opts.ComputeGroups)))
		mux.Handle("POST /api/v1/projects/{projectID}/instance-groups/{groupID}/vms", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, addInstanceGroupVM(opts.ComputeGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/instance-groups/{groupID}/vms/{vmID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, removeInstanceGroupVM(opts.ComputeGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/instance-groups/{groupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteInstanceGroup(opts.ComputeGroups)))

		mux.Handle("GET /api/v1/projects/{projectID}/affinity-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listAffinityGroups(opts.ComputeGroups)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/affinity-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createAffinityGroup(opts.ComputeGroups)))
		mux.Handle("POST /api/v1/projects/{projectID}/affinity-groups/{groupID}/vms", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, addAffinityGroupVM(opts.ComputeGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/affinity-groups/{groupID}/vms/{vmID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, removeAffinityGroupVM(opts.ComputeGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/affinity-groups/{groupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteAffinityGroup(opts.ComputeGroups)))

		mux.Handle("GET /api/v1/projects/{projectID}/autoscale-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listAutoScaleGroups(opts.ComputeGroups)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/autoscale-groups", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createAutoScaleGroup(opts.ComputeGroups)))
		mux.Handle("POST /api/v1/projects/{projectID}/autoscale-groups/{groupID}/scale", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, scaleAutoScaleGroup(opts.ComputeGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/autoscale-groups/{groupID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteAutoScaleGroup(opts.ComputeGroups)))

		mux.Handle("GET /api/v1/projects/{projectID}/isos", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listISOs(opts.ComputeGroups)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/isos", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createISO(opts.ComputeGroups, opts.TemplateStore != nil)))
		mux.Handle("POST /api/v1/projects/{projectID}/isos/{isoID}/import", requireProjectStreamingWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, importProjectISO(opts.ComputeGroups, opts.TemplateStore, opts.MaxTemplateBytes)))
		mux.Handle("POST /api/v1/projects/{projectID}/isos/{isoID}/import-url", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, setProjectISOImportSource(opts.ComputeGroups, opts.TemplateStore)))
		mux.Handle("POST /api/v1/projects/{projectID}/isos/{isoID}/attach", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, attachISO(opts.ComputeGroups)))
		mux.Handle("POST /api/v1/projects/{projectID}/isos/{isoID}/detach", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, detachISO(opts.ComputeGroups)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/isos/{isoID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteISO(opts.ComputeGroups, opts.TemplateStore)))
		mux.Handle("POST /api/v1/projects/{projectID}/vms/{vmID}/iso/detach", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, detachVMISO(opts.ComputeGroups)))
	}
	if opts.AdvancedNet != nil && accountAuthorizer != nil {
		mux.Handle("GET /api/v1/projects/{projectID}/port-forwarding", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listPortForwardingRules(opts.AdvancedNet)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/port-forwarding", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, createPortForwardingRule(opts.AdvancedNet)))
		mux.Handle("DELETE /api/v1/projects/{projectID}/port-forwarding/{ruleID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deletePortForwardingRule(opts.AdvancedNet)))

		mux.Handle("GET /api/v1/projects/{projectID}/vpn-tunnels", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listVPNTunnels(opts.AdvancedNet)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/vpn-tunnels", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, p authn.Principal) {
			if !opts.EnableExperimentalVPNBGP {
				writeProblem(w, "VPN tunnel dataplane is not enabled on this controller", http.StatusNotImplemented)
				return
			}
			createVPNTunnel(opts.AdvancedNet)(w, r, p)
		}))
		mux.Handle("DELETE /api/v1/projects/{projectID}/vpn-tunnels/{tunnelID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteVPNTunnel(opts.AdvancedNet)))

		mux.Handle("GET /api/v1/projects/{projectID}/bgp-peers", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listBGPPeers(opts.AdvancedNet)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/bgp-peers", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, func(w http.ResponseWriter, r *http.Request, p authn.Principal) {
			if !opts.EnableExperimentalVPNBGP {
				writeProblem(w, "BGP peering dataplane is not enabled on this controller", http.StatusNotImplemented)
				return
			}
			createBGPPeer(opts.AdvancedNet)(w, r, p)
		}))
		mux.Handle("DELETE /api/v1/projects/{projectID}/bgp-peers/{peerID}", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, deleteBGPPeer(opts.AdvancedNet)))

		mux.Handle("GET /api/v1/projects/{projectID}/usage", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.View, func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
			listUsageRecords(opts.AdvancedNet)(w, r)
		}))
		mux.Handle("POST /api/v1/projects/{projectID}/usage/snapshot", requireProjectWithSessions(authenticator, sessions, accountAuthorizer, authz.Operate, captureUsageSnapshot(opts.AdvancedNet)))
	}
	if opts.UI != nil {
		mux.Handle("/", uiHandler(opts.UI))
	}
	handler := securityHeadersMiddleware(withLocalPasswordPolicy(localUsers, auditMiddleware(opts.Ops, mux)))
	return telemetry.WrapHTTPHandler(handler, opts.TelemetryMetrics)
}

func extendK3sCatalogWriteDeadline(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(35 * time.Second))
}

func listK3sImageCatalog(syncer *K3sImageSyncer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		extendK3sCatalogWriteDeadline(w)
		if syncer == nil || syncer.Store == nil {
			writeProblem(w, "official K3s image catalog is disabled or template store is not configured", http.StatusServiceUnavailable)
			return
		}
		manifestURL, enabled := syncer.effectiveManifestURL()
		if !enabled {
			writeProblem(w, "official K3s image catalog is disabled", http.StatusServiceUnavailable)
			return
		}
		refresh := strings.EqualFold(r.URL.Query().Get("refresh"), "true") || r.URL.Query().Get("refresh") == "1"
		fetchCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		images, fetchedAt, err := syncer.ListCatalog(fetchCtx, refresh)
		if err != nil {
			writeProblem(w, "failed to fetch official K3s image catalog: "+err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, struct {
			Images      []catalog.K3sCatalogImage `json:"images"`
			ManifestURL string                    `json:"manifest_url"`
			AutoImport  string                    `json:"auto_import"`
			FetchedAt   *time.Time                `json:"fetched_at,omitempty"`
		}{
			Images:      images,
			ManifestURL: manifestURL,
			AutoImport:  syncer.autoImportMode(),
			FetchedAt:   &fetchedAt,
		})
	}
}

func importK3sCatalogImage(syncer *K3sImageSyncer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		extendK3sCatalogWriteDeadline(w)
		if syncer == nil || syncer.Store == nil {
			writeProblem(w, "official K3s image catalog is disabled or template store is not configured", http.StatusServiceUnavailable)
			return
		}
		if _, enabled := syncer.effectiveManifestURL(); !enabled {
			writeProblem(w, "official K3s image catalog is disabled", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name         string `json:"name"`
			K3sVersion   string `json:"k3s_version"`
			Architecture string `json:"architecture"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		importCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		tpl, err := syncer.ImportImage(importCtx, input.Name, input.K3sVersion, input.Architecture)
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "name or k3s_version with a unique architecture match is required", http.StatusBadRequest)
			return
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "requested image was not found in the official K3s catalog", http.StatusNotFound)
			return
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "a conflicting non-official template already exists with this name", http.StatusConflict)
			return
		case err != nil:
			writeProblem(w, "failed to import official K3s image: "+err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusAccepted, struct {
			Template catalog.Template `json:"template"`
		}{Template: tpl})
	}
}

func syncK3sImageCatalog(syncer *K3sImageSyncer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		extendK3sCatalogWriteDeadline(w)
		if syncer == nil || syncer.Store == nil {
			writeProblem(w, "official K3s image catalog sync is disabled or template store is not configured", http.StatusServiceUnavailable)
			return
		}
		manifestURL, enabled := syncer.effectiveManifestURL()
		if !enabled {
			writeProblem(w, "official K3s image catalog sync is disabled", http.StatusServiceUnavailable)
			return
		}
		syncCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		count, err := syncer.SyncOnce(syncCtx)
		if err != nil {
			writeProblem(w, "failed to sync official K3s image catalog: "+err.Error(), http.StatusBadGateway)
			return
		}
		images, _, _ := syncer.ListCatalog(syncCtx, false)
		writeJSON(w, http.StatusOK, struct {
			Synced       int                       `json:"synced"`
			CatalogCount int                       `json:"catalog_count"`
			ManifestURL  string                    `json:"manifest_url"`
			Images       []catalog.K3sCatalogImage `json:"images,omitempty"`
		}{Synced: count, CatalogCount: len(images), ManifestURL: manifestURL, Images: images})
	}
}

const apiDeprecationSunset = "Thu, 01 Jul 2027 00:00:00 GMT"

func writeDeprecatedHeaders(w http.ResponseWriter, successor string) {
	w.Header().Set("Deprecation", "true")
	w.Header().Set("Sunset", apiDeprecationSunset)
	if successor != "" {
		w.Header().Set("Link", `<`+successor+`>; rel="successor-version"`)
	}
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if r.Method == http.MethodGet && strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_deleting")), "true") {
			r = r.WithContext(catalog.WithIncludeDeleting(r.Context()))
		}
		next.ServeHTTP(w, r)
	})
}

func renewHostAgentCertificate(enrollment HostEnrollment) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if enrollment == nil {
			writeProblem(w, "host-agent mTLS is not configured", http.StatusServiceUnavailable)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			w.Header().Set("WWW-Authenticate", `Mutual realm="latticeve-host-agent"`)
			writeProblem(w, "verified host-agent client certificate required", http.StatusUnauthorized)
			return
		}
		certificate := r.TLS.PeerCertificates[0]
		hostID, err := hostagent.HostIDFromCertificate(certificate)
		if err != nil {
			writeProblem(w, "client certificate host identity is invalid", http.StatusUnauthorized)
			return
		}
		var input struct {
			CSR string `json:"csr_pem"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.CSR) == "" || len(input.CSR) > 12*1024 || !utf8.ValidString(input.CSR) {
			writeProblem(w, "csr_pem must contain a valid certificate request", http.StatusBadRequest)
			return
		}
		fingerprint := sha256.Sum256(certificate.Raw)
		issued, err := enrollment.Renew(r.Context(), hostID, fingerprint[:], []byte(input.CSR))
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is disabled or in maintenance", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "certificate renewal request is invalid", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "host certificate could not be renewed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, struct {
			CertificatePEM string `json:"certificate_pem"`
		}{string(issued)})
	}
}

func hostAgentHeartbeat(enrollment HostEnrollment) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if enrollment == nil {
			writeProblem(w, "host-agent mTLS is not configured", http.StatusServiceUnavailable)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			w.Header().Set("WWW-Authenticate", `Mutual realm="latticeve-host-agent"`)
			writeProblem(w, "verified host-agent client certificate required", http.StatusUnauthorized)
			return
		}
		certificate := r.TLS.PeerCertificates[0]
		hostID, err := hostagent.HostIDFromCertificate(certificate)
		if err != nil {
			writeProblem(w, "client certificate host identity is invalid", http.StatusUnauthorized)
			return
		}
		var input struct {
			AgentVersion    string                          `json:"agent_version"`
			Architecture    string                          `json:"architecture"`
			CPUs            int                             `json:"cpus"`
			MemoryBytes     int64                           `json:"memory_bytes"`
			CPUPercent      float64                         `json:"cpu_percent"`
			MemoryUsedBytes int64                           `json:"memory_used_bytes"`
			Load1m          float64                         `json:"load_1m"`
			KVMAvailable    bool                            `json:"kvm_available"`
			IOMMUEnabled    bool                            `json:"iommu_enabled"`
			LibvirtVersion  string                          `json:"libvirt_version"`
			StoragePools    []catalog.HostStoragePoolReport `json:"storage_pools"`
			VMMetrics       []catalog.HostVMMetricReport    `json:"vm_metrics"`
			RunningVMIDs    *[]string                       `json:"running_vm_ids"`
			PCIDevices      *[]catalog.HostPCIDeviceReport  `json:"pci_devices"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.RunningVMIDs != nil {
			if len(*input.RunningVMIDs) > 4096 {
				writeProblem(w, "heartbeat requires valid host capabilities and agent version", http.StatusBadRequest)
				return
			}
			for _, id := range *input.RunningVMIDs {
				if !catalog.ValidUUID(id) {
					writeProblem(w, "heartbeat requires valid host capabilities and agent version", http.StatusBadRequest)
					return
				}
			}
		}
		if !utf8.ValidString(input.AgentVersion) || strings.TrimSpace(input.AgentVersion) == "" || strings.ContainsRune(input.AgentVersion, '\x00') || len([]rune(input.AgentVersion)) > 128 ||
			(input.Architecture != "amd64" && input.Architecture != "arm64") || input.CPUs < 1 || input.CPUs > 65536 || input.MemoryBytes < 1 ||
			math.IsNaN(input.CPUPercent) || math.IsInf(input.CPUPercent, 0) || input.CPUPercent < 0 || input.CPUPercent > 100 ||
			input.MemoryUsedBytes < 0 || input.MemoryUsedBytes > input.MemoryBytes ||
			math.IsNaN(input.Load1m) || math.IsInf(input.Load1m, 0) || input.Load1m < 0 || input.Load1m > 10000 ||
			!utf8.ValidString(input.LibvirtVersion) || strings.ContainsRune(input.LibvirtVersion, '\x00') || len([]rune(input.LibvirtVersion)) > 128 ||
			!validStoragePoolReports(input.StoragePools) || !validVMMetricReports(input.VMMetrics) {
			writeProblem(w, "heartbeat requires valid host capabilities and agent version", http.StatusBadRequest)
			return
		}
		fingerprint := sha256.Sum256(certificate.Raw)
		heartbeat := catalog.HostHeartbeat{AgentVersion: input.AgentVersion, Architecture: input.Architecture, CPUs: input.CPUs, MemoryBytes: input.MemoryBytes, CPUPercent: input.CPUPercent, MemoryUsedBytes: input.MemoryUsedBytes, Load1m: input.Load1m, KVMAvailable: input.KVMAvailable, IOMMUEnabled: input.IOMMUEnabled, LibvirtVersion: input.LibvirtVersion, StoragePools: input.StoragePools, VMMetrics: input.VMMetrics}
		if input.RunningVMIDs != nil {
			heartbeat.RunningVMIDsReported = true
			heartbeat.RunningVMIDs = *input.RunningVMIDs
		}
		if input.PCIDevices != nil {
			if len(*input.PCIDevices) > 256 {
				writeProblem(w, "heartbeat pci_devices cannot exceed 256 entries", http.StatusBadRequest)
				return
			}
			heartbeat.PCIDevicesReported = true
			heartbeat.PCIDevices = *input.PCIDevices
		}
		host, err := enrollment.Heartbeat(r.Context(), hostID, fingerprint[:], heartbeat)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host certificate is unknown, expired, or revoked", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is disabled or in maintenance", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "heartbeat payload is invalid", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "host heartbeat could not be recorded", http.StatusInternalServerError)
			return
		}
		resp := struct {
			Host                 catalog.Host `json:"host"`
			AssignedVMIDs        []string     `json:"assigned_vm_ids,omitempty"`
			FencibleVMIDs        *[]string    `json:"fencible_vm_ids,omitempty"`
			FailoverDelaySeconds int          `json:"failover_delay_seconds,omitempty"`
		}{Host: host}
		if provider, ok := enrollment.(AssignedVMProvider); ok {
			if ids, listErr := provider.ListHostAssignedVMIDs(r.Context(), hostID); listErr == nil {
				if ids == nil {
					ids = []string{}
				}
				resp.AssignedVMIDs = ids
			}
		}
		if provider, ok := enrollment.(FencibleVMProvider); ok {
			if fencible, listErr := provider.ListHostFencibleVMIDs(r.Context(), hostID); listErr == nil {
				if fencible == nil {
					fencible = []string{}
				}
				resp.FencibleVMIDs = &fencible
			}
		}
		if provider, ok := enrollment.(FailoverDelayProvider); ok {
			if secs := int(provider.FailoverDelay().Seconds()); secs > 0 {
				resp.FailoverDelaySeconds = secs
			}
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func issueHostEnrollment(enrollment HostEnrollment) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if enrollment == nil {
			writeProblem(w, "host enrollment is not configured", http.StatusServiceUnavailable)
			return
		}
		zoneID, hostID := r.PathValue("zoneID"), r.PathValue("hostID")
		if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(hostID) {
			writeProblem(w, "zoneID and hostID must be UUIDs", http.StatusBadRequest)
			return
		}
		token, err := enrollment.Issue(r.Context(), zoneID, hostID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "host or enabled zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is not eligible for enrollment", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "host enrollment could not be issued", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Token            string `json:"token"`
			ExpiresInSeconds int    `json:"expires_in_seconds"`
		}{token, 900})
	}
}

type AgentCAPEMProvider interface {
	AgentCAPEM() string
}

type AgentCAPEMContextProvider interface {
	AgentCAPEMContext(context.Context) string
}

func resolveAgentCAPEM(ctx context.Context, enrollment HostEnrollment, configured string) string {
	if provider, ok := enrollment.(AgentCAPEMContextProvider); ok {
		return provider.AgentCAPEMContext(ctx)
	}
	if provider, ok := enrollment.(AgentCAPEMProvider); ok {
		if pem := provider.AgentCAPEM(); strings.TrimSpace(pem) != "" {
			return pem
		}
	}
	if strings.TrimSpace(configured) != "" {
		return configured
	}
	return ""
}

func getEnrollmentCA(enrollment HostEnrollment, controllerCAPEM, controllerCASHA256, agentCAPEM string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			writeProblem(w, "host enrollment requires HTTPS", http.StatusUpgradeRequired)
			return
		}
		if enrollment == nil {
			writeProblem(w, "host enrollment is not configured", http.StatusServiceUnavailable)
			return
		}
		agentPEM := resolveAgentCAPEM(r.Context(), enrollment, agentCAPEM)
		if strings.TrimSpace(controllerCAPEM) == "" || strings.TrimSpace(controllerCASHA256) == "" || strings.TrimSpace(agentPEM) == "" {
			writeProblem(w, "host enrollment CA material is not configured", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, struct {
			ControllerCAPEM    string `json:"controller_ca_pem"`
			ControllerCASHA256 string `json:"controller_ca_sha256"`
			AgentCAPEM         string `json:"agent_ca_pem"`
		}{controllerCAPEM, controllerCASHA256, agentPEM})
	}
}

func redeemHostEnrollment(enrollment HostEnrollment, configuredAgentCAPEM ...string) http.HandlerFunc {
	type request struct {
		Token string `json:"token"`
		CSR   string `json:"csr_pem"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if enrollment == nil {
			writeProblem(w, "host enrollment is not configured", http.StatusServiceUnavailable)
			return
		}
		if r.TLS == nil {
			writeProblem(w, "host enrollment requires HTTPS", http.StatusUpgradeRequired)
			return
		}
		var input request
		if !decodeJSONWithLimit(w, r, 96*1024, &input) {
			return
		}
		if !validText(input.Token, 256, true) || len(input.CSR) == 0 || len(input.CSR) > 64*1024 || !utf8.ValidString(input.CSR) || strings.ContainsRune(input.CSR, '\x00') {
			writeProblem(w, "token and bounded csr_pem are required", http.StatusBadRequest)
			return
		}
		certificate, err := enrollment.Redeem(r.Context(), input.Token, []byte(input.CSR))
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "enrollment token is invalid, expired, or already used", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host is not eligible for enrollment", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "CSR is invalid or uses an unsupported key", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeProblem(w, "host enrollment could not be completed", http.StatusInternalServerError)
			return
		}
		agentCAPEM := ""
		if len(configuredAgentCAPEM) > 0 {
			agentCAPEM = resolveAgentCAPEM(r.Context(), enrollment, configuredAgentCAPEM[0])
		} else {
			agentCAPEM = resolveAgentCAPEM(r.Context(), enrollment, "")
		}
		response := struct {
			Certificate string `json:"certificate_pem"`
			AgentCAPEM  string `json:"agent_ca_pem,omitempty"`
		}{Certificate: string(certificate), AgentCAPEM: agentCAPEM}
		writeJSON(w, http.StatusOK, response)
	}
}

func queueVMAction(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		var input struct {
			Action string `json:"action"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(vmID) || input.Action != "start" && input.Action != "stop" && input.Action != "delete" {
			writeProblem(w, "vmID or action is invalid", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if !utf8.ValidString(key) || strings.TrimSpace(key) == "" || strings.ContainsRune(key, '\x00') || len([]rune(key)) > 200 {
			writeProblem(w, "Idempotency-Key must be 1-200 characters", http.StatusBadRequest)
			return
		}
		vm, jobID, err := projects.QueueVMAction(r.Context(), catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type}, r.PathValue("projectID"), vmID, input.Action, key)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid VM action specification"), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "VM not found"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidState) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidState, "VM is not in a state that permits this action"), http.StatusConflict)
			return
		}
		if errors.Is(err, jobs.ErrIdempotencyConflict) {
			writeProblem(w, "idempotency key was already used for a different request", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "VM has a competing operation in progress"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VM action could not be queued", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			VM    catalog.VM `json:"vm"`
			JobID string     `json:"job_id"`
		}{vm, jobID})
	}
}

func listProviderNetworks(store catalog.ProviderNetworks) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		items, err := store.ListProviderNetworks(r.Context(), zoneID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "zone not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "provider network catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			ProviderNetworks []catalog.ProviderNetwork `json:"provider_networks"`
		}{items})
	}
}

func createProviderNetwork(store catalog.ProviderNetworks) http.HandlerFunc {
	type request struct {
		Name                string `json:"name"`
		PhysicalNetwork     string `json:"physical_network"`
		VLANID              int    `json:"vlan_id"`
		MTU                 int    `json:"mtu"`
		IPv4CIDR            string `json:"ipv4_cidr"`
		IPv4Gateway         string `json:"ipv4_gateway"`
		IPv4AllocationStart string `json:"ipv4_allocation_start"`
		IPv4AllocationEnd   string `json:"ipv4_allocation_end"`
		IPv6Prefix          string `json:"ipv6_prefix"`
		IPv6Gateway         string `json:"ipv6_gateway"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name, input.PhysicalNetwork = strings.TrimSpace(input.Name), strings.TrimSpace(input.PhysicalNetwork)
		switch {
		case !validText(input.Name, 128, true):
			writeProblem(w, "name must be 1-128 characters", http.StatusBadRequest)
			return
		case !validText(input.PhysicalNetwork, 128, true):
			writeProblem(w, "physical_network must be 1-128 characters", http.StatusBadRequest)
			return
		case input.VLANID < 0 || input.VLANID > 4094:
			writeProblem(w, "vlan_id must be between 0 and 4094", http.StatusBadRequest)
			return
		case input.MTU < 576 || input.MTU > 9216:
			writeProblem(w, "mtu must be between 576 and 9216", http.StatusBadRequest)
			return
		case input.IPv4CIDR == "" && input.IPv6Prefix == "":
			writeProblem(w, "at least one of ipv4_cidr or ipv6_prefix is required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateProviderNetwork(r.Context(), catalog.ProviderNetworkSpec{ZoneID: zoneID, Name: input.Name, PhysicalNetwork: input.PhysicalNetwork, VLANID: input.VLANID, MTU: input.MTU, IPv4CIDR: input.IPv4CIDR, IPv4Gateway: input.IPv4Gateway, IPv4AllocationStart: input.IPv4AllocationStart, IPv4AllocationEnd: input.IPv4AllocationEnd, IPv6Prefix: input.IPv6Prefix, IPv6Gateway: input.IPv6Gateway})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "provider network prefixes, gateways, or allocation range are invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "enabled zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "provider network VLAN mapping already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "provider network could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/zones/"+zoneID+"/provider-networks/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			ProviderNetwork catalog.ProviderNetwork `json:"provider_network"`
		}{item})
	}
}

func listNetworkProfiles(store catalog.NetworkOfferings) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeDeprecatedHeaders(w, "")
		items, err := store.ListNetworkOfferings(r.Context())
		if err != nil {
			writeProblem(w, "network profile catalog unavailable", http.StatusInternalServerError)
			return
		}
		if items == nil {
			items = []catalog.NetworkOffering{}
		}
		writeJSON(w, http.StatusOK, struct {
			NetworkProfiles []catalog.NetworkOffering `json:"network_profiles"`
		}{items})
	}
}

func createNetworkProfile(store catalog.NetworkOfferings) http.HandlerFunc {
	type request struct {
		Name         string `json:"name"`
		Topology     string `json:"topology"`
		IPv4Enabled  bool   `json:"ipv4_enabled"`
		IPv6Enabled  bool   `json:"ipv6_enabled"`
		DHCP4Enabled bool   `json:"dhcp4_enabled"`
		DHCP6Enabled bool   `json:"dhcp6_enabled"`
		RAEnabled    bool   `json:"ra_enabled"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		writeDeprecatedHeaders(w, "")
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.Topology != "l2" && input.Topology != "routed" || !input.IPv4Enabled && !input.IPv6Enabled || input.DHCP4Enabled && !input.IPv4Enabled || input.DHCP6Enabled && !input.IPv6Enabled || input.RAEnabled && !input.IPv6Enabled {
			writeProblem(w, "name, topology, and compatible IP-family and DHCP/RA settings are required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateNetworkOffering(r.Context(), catalog.NetworkOfferingSpec{Name: input.Name, Topology: input.Topology, IPv4Enabled: input.IPv4Enabled, IPv6Enabled: input.IPv6Enabled, DHCP4Enabled: input.DHCP4Enabled, DHCP6Enabled: input.DHCP6Enabled, RAEnabled: input.RAEnabled})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "network profile name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "network profile catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/network-profiles/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			NetworkProfile catalog.NetworkOffering `json:"network_profile"`
		}{item})
	}
}

func listNetworkOfferings(store catalog.NetworkOfferings) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeDeprecatedHeaders(w, "")
		items, err := store.ListNetworkOfferings(r.Context())
		if err != nil {
			writeProblem(w, "network offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Offerings []catalog.NetworkOffering `json:"offerings"`
		}{items})
	}
}

func createNetworkOffering(store catalog.NetworkOfferings) http.HandlerFunc {
	type request struct {
		Name         string `json:"name"`
		Topology     string `json:"topology"`
		IPv4Enabled  bool   `json:"ipv4_enabled"`
		IPv6Enabled  bool   `json:"ipv6_enabled"`
		DHCP4Enabled bool   `json:"dhcp4_enabled"`
		DHCP6Enabled bool   `json:"dhcp6_enabled"`
		RAEnabled    bool   `json:"ra_enabled"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		writeDeprecatedHeaders(w, "")
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.Topology != "l2" && input.Topology != "routed" || !input.IPv4Enabled && !input.IPv6Enabled || input.DHCP4Enabled && !input.IPv4Enabled || input.DHCP6Enabled && !input.IPv6Enabled || input.RAEnabled && !input.IPv6Enabled {
			writeProblem(w, "name, topology, and compatible IP-family and DHCP/RA settings are required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateNetworkOffering(r.Context(), catalog.NetworkOfferingSpec{Name: input.Name, Topology: input.Topology, IPv4Enabled: input.IPv4Enabled, IPv6Enabled: input.IPv6Enabled, DHCP4Enabled: input.DHCP4Enabled, DHCP6Enabled: input.DHCP6Enabled, RAEnabled: input.RAEnabled})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "network offering name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "network offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/network-offerings/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Offering catalog.NetworkOffering `json:"offering"`
		}{item})
	}
}

func listNetworks(projects catalog.NetworkCatalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := projects.ListNetworks(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "network catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.Network) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Networks   []catalog.Network `json:"networks"`
			NextCursor string            `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createNetwork(projects catalog.NetworkCatalog) func(http.ResponseWriter, *http.Request, authn.Principal) {
	type request struct {
		ZoneID                    string `json:"zone_id"`
		OfferingID                string `json:"offering_id"`
		VPCID                     string `json:"vpc_id"`
		Name                      string `json:"name"`
		Topology                  string `json:"topology"`
		DHCP4Enabled              *bool  `json:"dhcp4_enabled"`
		DHCP6Enabled              *bool  `json:"dhcp6_enabled"`
		RAEnabled                 *bool  `json:"ra_enabled"`
		IPv4CIDR                  string `json:"ipv4_cidr"`
		IPv4Gateway               string `json:"ipv4_gateway"`
		IPv6Prefix                string `json:"ipv6_prefix"`
		IPv6Gateway               string `json:"ipv6_gateway"`
		ProviderNetworkID         string `json:"provider_network_id"`
		ExternalProviderNetworkID string `json:"external_provider_network_id"`
	}
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		input.Name = name
		switch {
		case !ok:
			writeProblem(w, "name must be 1-128 non-control characters", http.StatusBadRequest)
			return
		case !catalog.ValidUUID(input.ZoneID):
			writeProblem(w, "zone_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.OfferingID != "" && !catalog.ValidUUID(input.OfferingID):
			writeProblem(w, "offering_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.Topology != "" && input.Topology != "routed" && input.Topology != "l2":
			writeProblem(w, "topology must be routed or l2", http.StatusBadRequest)
			return
		case input.VPCID != "" && !catalog.ValidUUID(input.VPCID):
			writeProblem(w, "vpc_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.ProviderNetworkID != "" && !catalog.ValidUUID(input.ProviderNetworkID):
			writeProblem(w, "provider_network_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.ExternalProviderNetworkID != "" && !catalog.ValidUUID(input.ExternalProviderNetworkID):
			writeProblem(w, "external_provider_network_id must be a valid UUID", http.StatusBadRequest)
			return
		}
		for _, item := range []struct {
			prefix, gateway string
			bits            int
		}{{input.IPv4CIDR, input.IPv4Gateway, 32}, {input.IPv6Prefix, input.IPv6Gateway, 128}} {
			if item.prefix == "" && item.gateway == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(item.prefix)
			if err != nil || prefix != prefix.Masked() || item.bits == 32 && !prefix.Addr().Is4() || item.bits == 128 && (!prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() != 64) {
				writeProblem(w, "IPv4 CIDR must be canonical and IPv6 prefix must be a canonical /64", http.StatusBadRequest)
				return
			}
			if item.gateway != "" {
				gateway, err := netip.ParseAddr(item.gateway)
				if err != nil || gateway.Zone() != "" || gateway.IsUnspecified() || gateway.IsMulticast() || !prefix.Contains(gateway) || gateway.Is4() != (item.bits == 32) || (item.bits == 128 && gateway.Is4In6()) {
					writeProblem(w, "gateway must be a unicast address inside its network prefix", http.StatusBadRequest)
					return
				}
			}
		}
		if input.IPv4CIDR == "" && input.IPv6Prefix == "" {
			writeProblem(w, "at least one IP prefix is required", http.StatusBadRequest)
			return
		}
		if input.DHCP4Enabled != nil && *input.DHCP4Enabled && input.IPv4CIDR == "" {
			writeProblem(w, "dhcp4_enabled requires ipv4_cidr", http.StatusBadRequest)
			return
		}
		if input.DHCP6Enabled != nil && *input.DHCP6Enabled && input.IPv6Prefix == "" {
			writeProblem(w, "dhcp6_enabled requires ipv6_prefix", http.StatusBadRequest)
			return
		}
		if input.RAEnabled != nil && *input.RAEnabled && input.IPv6Prefix == "" {
			writeProblem(w, "ra_enabled requires ipv6_prefix", http.StatusBadRequest)
			return
		}
		item, err := projects.CreateNetwork(r.Context(), catalog.NetworkSpec{
			ProjectID: r.PathValue("projectID"), ZoneID: input.ZoneID, OfferingID: input.OfferingID, VPCID: input.VPCID, Name: input.Name,
			Topology: input.Topology, DHCP4Enabled: input.DHCP4Enabled, DHCP6Enabled: input.DHCP6Enabled, RAEnabled: input.RAEnabled,
			IPv4CIDR: input.IPv4CIDR, IPv4Gateway: input.IPv4Gateway, IPv6Prefix: input.IPv6Prefix, IPv6Gateway: input.IPv6Gateway,
			ProviderNetworkID: input.ProviderNetworkID, ExternalProviderNetworkID: input.ExternalProviderNetworkID,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			detail := problemDetail(err, catalog.ErrInvalidSpecification, "")
			if detail == "" {
				detail = "network specification is invalid"
			} else {
				detail = "network specification is invalid: " + detail
			}
			writeProblem(w, detail, http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrQuotaExceeded) {
			writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project public_ipv4 quota would be exceeded"), http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "zone or network offering not found"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrOfferingUnavailable) {
			writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "network offering or provider network is unavailable or incompatible"), http.StatusUnprocessableEntity)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "network name or address range conflicts with existing state"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "network could not be persisted", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/networks/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Network catalog.Network `json:"network"`
		}{item})
	}
}

func listTemplates(store catalog.VMConfigurations) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := store.ListTemplates(r.Context())
		if err != nil {
			writeProblem(w, "template catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.Template) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Templates  []catalog.Template `json:"templates"`
			NextCursor string             `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createTemplate(store catalog.VMConfigurations, importAvailable bool) http.HandlerFunc {
	type request struct {
		Name               string `json:"name"`
		ImageRef           string `json:"image_ref"`
		OSType             string `json:"os_type"`
		Format             string `json:"format"`
		Architecture       string `json:"architecture"`
		Firmware           string `json:"firmware"`
		TPMEnabled         bool   `json:"tpm_enabled"`
		K3sVersion         string `json:"k3s_version"`
		MinimumCPUs        int    `json:"minimum_cpus"`
		MinimumMemoryBytes int64  `json:"minimum_memory_bytes"`
		SourceURL          string `json:"source_url"`
		SourceSHA256       string `json:"source_sha256"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name, input.ImageRef, input.OSType = strings.TrimSpace(input.Name), strings.TrimSpace(input.ImageRef), strings.TrimSpace(input.OSType)
		input.Format = strings.TrimSpace(input.Format)
		if input.Format == "" {
			input.Format = "raw"
		}
		input.Architecture = strings.TrimSpace(input.Architecture)
		if input.Architecture == "" {
			input.Architecture = "amd64"
		}
		input.Firmware = strings.ToLower(strings.TrimSpace(input.Firmware))
		if input.Firmware == "" {
			input.Firmware = "bios"
		}
		switch {
		case input.Firmware != "bios" && input.Firmware != "uefi" && input.Firmware != "uefi_secure":
			writeProblem(w, "firmware must be bios, uefi, or uefi_secure", http.StatusBadRequest)
			return
		case input.Format == "firecracker_ext4" && (input.Firmware != "bios" || input.TPMEnabled):
			writeProblem(w, "UEFI firmware and vTPM are only supported for KVM (raw) templates, not Firecracker", http.StatusBadRequest)
			return
		case !validText(input.Name, 128, true):
			writeProblem(w, "name must be 1-128 characters", http.StatusBadRequest)
			return
		case !utf8.ValidString(input.ImageRef) || strings.ContainsRune(input.ImageRef, '\x00') || len(input.ImageRef) < 1 || len(input.ImageRef) > 2048:
			writeProblem(w, "image_ref must be 1-2048 characters", http.StatusBadRequest)
			return
		case !validText(input.OSType, 128, true):
			writeProblem(w, "os_type must be 1-128 characters", http.StatusBadRequest)
			return
		case input.Format != "raw" && input.Format != "firecracker_ext4":
			writeProblem(w, "format must be raw or firecracker_ext4", http.StatusBadRequest)
			return
		case input.Architecture != "amd64" && input.Architecture != "arm64":
			writeProblem(w, "architecture must be amd64 or arm64", http.StatusBadRequest)
			return
		case strings.TrimSpace(input.K3sVersion) != "" && !k3s.ValidK3sVersion(strings.TrimSpace(input.K3sVersion)):
			writeProblem(w, "k3s_version is invalid (expected e.g. v1.32.1+k3s1)", http.StatusBadRequest)
			return
		case input.MinimumCPUs <= 0:
			writeProblem(w, "minimum_cpus must be greater than 0", http.StatusBadRequest)
			return
		case input.MinimumMemoryBytes <= 0:
			writeProblem(w, "minimum_memory_bytes must be greater than 0", http.StatusBadRequest)
			return
		}
		input.SourceURL = strings.TrimSpace(input.SourceURL)
		sourceSHA, shaOK := templates.ValidSourceSHA256(input.SourceSHA256)
		if !shaOK {
			writeProblem(w, "source_sha256 must be a 64-character hex string", http.StatusBadRequest)
			return
		}
		if input.SourceURL != "" {
			if _, err := templates.ValidateSourceURL(input.SourceURL); err != nil {
				writeProblem(w, "source_url must be a public HTTPS URL", http.StatusBadRequest)
				return
			}
			if !importAvailable {
				writeProblem(w, "template URL import is not configured", http.StatusServiceUnavailable)
				return
			}
		}
		item, err := store.CreateTemplate(r.Context(), catalog.TemplateSpec{Name: input.Name, ImageRef: input.ImageRef, OSType: input.OSType, Format: input.Format, Architecture: input.Architecture, Firmware: input.Firmware, TPMEnabled: input.TPMEnabled, K3sVersion: strings.TrimSpace(input.K3sVersion), MinimumCPUs: input.MinimumCPUs, MinimumMemoryBytes: input.MinimumMemoryBytes, SourceURL: input.SourceURL, SourceSHA256: sourceSHA})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "template name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "template catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/templates/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Template catalog.Template `json:"template"`
		}{item})
	}
}

func listInstanceTypes(store catalog.VMConfigurations) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.ListVMOfferings(r.Context())
		if err != nil {
			writeProblem(w, "instance type catalog unavailable", http.StatusInternalServerError)
			return
		}
		if items == nil {
			items = []catalog.VMOffering{}
		}
		writeJSON(w, http.StatusOK, struct {
			InstanceTypes []catalog.VMOffering `json:"instance_types"`
		}{items})
	}
}

func createInstanceType(store catalog.VMConfigurations) http.HandlerFunc {
	type request struct {
		Name          string `json:"name"`
		CPUs          int    `json:"cpus"`
		MemoryBytes   int64  `json:"memory_bytes"`
		RootDiskBytes int64  `json:"root_disk_bytes"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.CPUs <= 0 || input.MemoryBytes <= 0 || input.RootDiskBytes <= 0 {
			writeProblem(w, "valid name and positive cpus, memory_bytes, and root_disk_bytes are required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateVMOffering(r.Context(), catalog.VMOfferingSpec{Name: input.Name, CPUs: input.CPUs, MemoryBytes: input.MemoryBytes, RootDiskBytes: input.RootDiskBytes})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "instance type name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "instance type catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/instance-types/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			InstanceType catalog.VMOffering `json:"instance_type"`
		}{item})
	}
}

func listVMOfferings(store catalog.VMConfigurations) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeDeprecatedHeaders(w, "/api/v1/instance-types")
		items, err := store.ListVMOfferings(r.Context())
		if err != nil {
			writeProblem(w, "VM offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Offerings []catalog.VMOffering `json:"offerings"`
		}{items})
	}
}

func createVMOffering(store catalog.VMConfigurations) http.HandlerFunc {
	type request struct {
		Name          string `json:"name"`
		CPUs          int    `json:"cpus"`
		MemoryBytes   int64  `json:"memory_bytes"`
		RootDiskBytes int64  `json:"root_disk_bytes"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		writeDeprecatedHeaders(w, "/api/v1/instance-types")
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || input.CPUs <= 0 || input.MemoryBytes <= 0 || input.RootDiskBytes <= 0 {
			writeProblem(w, "valid name and positive cpus, memory_bytes, and root_disk_bytes are required", http.StatusBadRequest)
			return
		}
		item, err := store.CreateVMOffering(r.Context(), catalog.VMOfferingSpec{Name: input.Name, CPUs: input.CPUs, MemoryBytes: input.MemoryBytes, RootDiskBytes: input.RootDiskBytes})
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "VM offering name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VM offering catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/vm-offerings/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Offering catalog.VMOffering `json:"offering"`
		}{item})
	}
}

func listStoragePools(inventory catalog.StoragePools) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		pools, err := inventory.ListStoragePools(r.Context(), zoneID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "zone not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "storage pool catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			StoragePools []catalog.StoragePool `json:"storage_pools"`
		}{pools})
	}
}

func createStoragePool(inventory catalog.StoragePools) http.HandlerFunc {
	type backendConfigInput struct {
		catalog.StoragePoolBackendConfig
		CephSecret string `json:"ceph_secret"`
	}
	type request struct {
		Name          string              `json:"name"`
		Backend       string              `json:"backend"`
		Shared        *bool               `json:"shared"`
		BackendConfig *backendConfigInput `json:"backend_config"`
		CapacityBytes int64               `json:"capacity_bytes"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		switch {
		case !validText(input.Name, 128, true):
			writeProblem(w, "name must be 1-128 characters", http.StatusBadRequest)
			return
		case input.Backend != "directory" && input.Backend != "nfs" && input.Backend != "lvm" && input.Backend != "ceph":
			writeProblem(w, "backend must be directory, nfs, lvm, or ceph", http.StatusBadRequest)
			return
		case input.CapacityBytes <= 0:
			writeProblem(w, "capacity_bytes must be greater than 0", http.StatusBadRequest)
			return
		}
		var rawCfg *catalog.StoragePoolBackendConfig
		var backendSecret string
		if input.BackendConfig != nil {
			rawCfg = &input.BackendConfig.StoragePoolBackendConfig
			backendSecret = strings.TrimSpace(input.BackendConfig.CephSecret)
			if backendSecret != "" && !validText(backendSecret, 512, false) {
				writeProblem(w, "backend_config.ceph_secret must be at most 512 characters", http.StatusBadRequest)
				return
			}
		}
		cfg, errMsg := sanitizeStoragePoolBackendConfig(rawCfg)
		if errMsg != "" {
			writeProblem(w, errMsg, http.StatusBadRequest)
			return
		}
		shared := input.Backend == "nfs" || input.Backend == "ceph"
		if input.Shared != nil {
			shared = *input.Shared
		}
		pool, err := inventory.CreateStoragePool(r.Context(), catalog.StoragePoolSpec{ZoneID: zoneID, Name: input.Name, Backend: input.Backend, Shared: shared, BackendConfig: cfg, BackendSecret: backendSecret, CapacityBytes: input.CapacityBytes})
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "enabled zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "storage pool name already exists in zone", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt secrets", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "storage pool catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/zones/"+zoneID+"/storage-pools/"+pool.ID)
		writeJSON(w, http.StatusCreated, struct {
			StoragePool catalog.StoragePool `json:"storage_pool"`
		}{pool})
	}
}

func sanitizeStoragePoolBackendConfig(in *catalog.StoragePoolBackendConfig) (*catalog.StoragePoolBackendConfig, string) {
	if in == nil {
		return nil, ""
	}
	cfg := catalog.StoragePoolBackendConfig{
		Path:         strings.TrimSpace(in.Path),
		Server:       strings.TrimSpace(in.Server),
		ExportPath:   strings.TrimSpace(in.ExportPath),
		MountOptions: strings.TrimSpace(in.MountOptions),
		VolumeGroup:  strings.TrimSpace(in.VolumeGroup),
		ThinPool:     strings.TrimSpace(in.ThinPool),
		Monitors:     strings.TrimSpace(in.Monitors),
		CephPool:     strings.TrimSpace(in.CephPool),
		CephUser:     strings.TrimSpace(in.CephUser),
		SecretUUID:   strings.TrimSpace(in.SecretUUID),
	}
	if cfg.Path != "" && (!strings.HasPrefix(cfg.Path, "/") || !validText(cfg.Path, 512, false)) {
		return nil, "backend_config.path must be an absolute path up to 512 characters"
	}
	if cfg.ExportPath != "" && (!strings.HasPrefix(cfg.ExportPath, "/") || !validText(cfg.ExportPath, 512, false)) {
		return nil, "backend_config.export_path must be an absolute path up to 512 characters"
	}
	if cfg.Server != "" && !validText(cfg.Server, 255, false) {
		return nil, "backend_config.server must be at most 255 characters"
	}
	if cfg.MountOptions != "" && !validText(cfg.MountOptions, 512, false) {
		return nil, "backend_config.mount_options must be at most 512 characters"
	}
	if cfg.Monitors != "" && !validText(cfg.Monitors, 512, false) {
		return nil, "backend_config.monitors must be at most 512 characters"
	}
	for name, val := range map[string]string{
		"volume_group": cfg.VolumeGroup,
		"thin_pool":    cfg.ThinPool,
		"ceph_pool":    cfg.CephPool,
		"ceph_user":    cfg.CephUser,
	} {
		if val != "" && !validText(val, 128, false) {
			return nil, "backend_config." + name + " must be at most 128 characters"
		}
	}
	if cfg.SecretUUID != "" && !catalog.ValidUUID(cfg.SecretUUID) {
		return nil, "backend_config.secret_uuid must be a UUID"
	}
	if cfg == (catalog.StoragePoolBackendConfig{}) {
		return nil, ""
	}
	return &cfg, ""
}

func listHosts(inventory catalog.Hosts) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		hosts, err := inventory.ListHosts(r.Context(), zoneID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "zone not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "host catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Hosts []catalog.Host `json:"hosts"`
		}{hosts})
	}
}

func createHost(inventory catalog.Hosts) http.HandlerFunc {
	type request struct {
		Name              string `json:"name"`
		ManagementAddress string `json:"management_address"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		address, parseErr := netip.ParseAddr(input.ManagementAddress)
		if !validHostName(input.Name) || parseErr != nil || address.Zone() != "" || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
			writeProblem(w, "name and unicast management_address are required", http.StatusBadRequest)
			return
		}
		host, err := inventory.CreateHost(r.Context(), catalog.HostSpec{ZoneID: zoneID, Name: input.Name, ManagementAddress: address.String()})
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "enabled zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host name or management address already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "host catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/zones/"+zoneID+"/hosts/"+host.ID)
		writeJSON(w, http.StatusCreated, struct {
			Host catalog.Host `json:"host"`
		}{host})
	}
}

func joinHost(enrollment HostEnrollment, controllerCASHA256 ...string) http.HandlerFunc {
	type request struct {
		Name              string `json:"name"`
		ManagementAddress string `json:"management_address"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if enrollment == nil {
			writeProblem(w, "host enrollment is not configured", http.StatusServiceUnavailable)
			return
		}
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		address, parseErr := netip.ParseAddr(input.ManagementAddress)
		if !validHostName(input.Name) || parseErr != nil || address.Zone() != "" || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
			writeProblem(w, "name and unicast management_address are required", http.StatusBadRequest)
			return
		}
		host, clusterID, token, err := enrollment.Register(r.Context(), catalog.HostSpec{ZoneID: zoneID, Name: input.Name, ManagementAddress: address.String()})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "host join specification is invalid", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "enabled zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "host name or management address already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "host join could not be registered", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", "/api/v1/zones/"+zoneID+"/hosts/"+host.ID)
		fingerprint := ""
		if len(controllerCASHA256) > 0 {
			fingerprint = controllerCASHA256[0]
		}
		writeJSON(w, http.StatusCreated, struct {
			ClusterID          string       `json:"cluster_id"`
			Host               catalog.Host `json:"host"`
			EnrollmentToken    string       `json:"enrollment_token"`
			ExpiresInSeconds   int          `json:"expires_in_seconds"`
			ControllerCASHA256 string       `json:"controller_ca_sha256,omitempty"`
		}{clusterID, host, token, 900, fingerprint})
	}
}

func listVMs(projects catalog.Projects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		ctx := r.Context()
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_deleted")), "true") {
			ctx = catalog.WithIncludeDeleted(ctx, true)
		}
		vms, err := projects.ListVMs(ctx, r.PathValue("projectID"))
		if err != nil {
			writeProblem(w, "VM catalog unavailable", http.StatusInternalServerError)
			return
		}
		paged, next := paginateSlice(vms, pageReq, func(it catalog.VM) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			VMs        []catalog.VM `json:"vms"`
			NextCursor string       `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func getJob(projects catalog.Projects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jobID := r.PathValue("jobID")
		if !catalog.ValidUUID(jobID) {
			writeProblem(w, "jobID must be a UUID", http.StatusBadRequest)
			return
		}
		job, err := projects.GetJob(r.Context(), r.PathValue("projectID"), jobID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "job not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "job catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Job catalog.Job `json:"job"`
		}{job})
	}
}

func createVM(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		var input struct {
			Name              string                   `json:"name"`
			TemplateID        string                   `json:"template_id"`
			ISOID             string                   `json:"iso_id"`
			OfferingID        string                   `json:"offering_id"`
			InstanceTypeID    string                   `json:"instance_type_id"`
			RootDiskBytes     int64                    `json:"root_disk_bytes"`
			DataDisks            []catalog.VMDataDiskSpec `json:"data_disks"`
			NetworkID            string                   `json:"network_id"`
			AdditionalNetworkIDs []string                 `json:"additional_network_ids"`
			PCIDeviceIDs         []string                 `json:"pci_device_ids"`
			StoragePoolID        string                   `json:"storage_pool_id"`
			Firmware             string                   `json:"firmware"`
			TPMEnabled           *bool                    `json:"tpm_enabled"`
			CloudInitUserData    string                   `json:"cloud_init_user_data"`
			SSHKeyIDs            []string                 `json:"ssh_key_ids"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		offeringID, err := resolveOfferingIDAlias(input.OfferingID, input.InstanceTypeID, "offering_id", "instance_type_id")
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		input.OfferingID = offeringID
		name, ok := validName(input.Name)
		hasTemplate := input.TemplateID != ""
		hasISO := input.ISOID != ""
		switch {
		case !ok:
			writeProblem(w, "name must be 1-128 non-control characters", http.StatusBadRequest)
			return
		case !hasTemplate && !hasISO:
			writeProblem(w, "either template_id or iso_id is required", http.StatusBadRequest)
			return
		case hasTemplate && hasISO:
			writeProblem(w, "specify either template_id or iso_id, not both", http.StatusBadRequest)
			return
		case hasTemplate && !catalog.ValidUUID(input.TemplateID):
			writeProblem(w, "template_id must be a valid UUID", http.StatusBadRequest)
			return
		case hasISO && !catalog.ValidUUID(input.ISOID):
			writeProblem(w, "iso_id must be a valid UUID", http.StatusBadRequest)
			return
		case !catalog.ValidUUID(input.OfferingID):
			writeProblem(w, "offering_id must be a valid UUID", http.StatusBadRequest)
			return
		case input.RootDiskBytes < 0 || (input.RootDiskBytes > 0 && input.RootDiskBytes%512 != 0):
			writeProblem(w, "root_disk_bytes must be non-negative and 512-byte aligned", http.StatusBadRequest)
			return
		case len(input.DataDisks) > 8:
			writeProblem(w, "at most 8 data_disks are allowed per VM", http.StatusBadRequest)
			return
		case input.NetworkID != "" && !catalog.ValidUUID(input.NetworkID):
			writeProblem(w, "network_id must be a valid UUID", http.StatusBadRequest)
			return
		case len(input.AdditionalNetworkIDs) > 7:
			writeProblem(w, "at most 7 additional_network_ids are allowed per VM (8 total NICs)", http.StatusBadRequest)
			return
		case len(input.AdditionalNetworkIDs) > 0 && input.NetworkID == "":
			writeProblem(w, "network_id is required when specifying additional_network_ids", http.StatusBadRequest)
			return
		case len(input.PCIDeviceIDs) > 8:
			writeProblem(w, "at most 8 pci_device_ids are allowed per VM", http.StatusBadRequest)
			return
		case strings.TrimSpace(input.Firmware) != "" && strings.ToLower(strings.TrimSpace(input.Firmware)) != "bios" && strings.ToLower(strings.TrimSpace(input.Firmware)) != "uefi" && strings.ToLower(strings.TrimSpace(input.Firmware)) != "uefi_secure":
			writeProblem(w, "firmware must be bios, uefi, or uefi_secure", http.StatusBadRequest)
			return
		case input.StoragePoolID != "" && !catalog.ValidUUID(input.StoragePoolID):
			writeProblem(w, "storage_pool_id must be a valid UUID", http.StatusBadRequest)
			return
		case len(input.SSHKeyIDs) > 16:
			writeProblem(w, "ssh_key_ids cannot exceed 16 entries", http.StatusBadRequest)
			return
		case !utf8.ValidString(input.CloudInitUserData) || strings.ContainsRune(input.CloudInitUserData, '\x00') || len(input.CloudInitUserData) > 32768:
			writeProblem(w, "cloud_init_user_data must be valid UTF-8 up to 32 KiB without null bytes", http.StatusBadRequest)
			return
		}
		for _, disk := range input.DataDisks {
			if disk.SizeBytes < (1<<30) || disk.SizeBytes%512 != 0 ||
				(disk.Format != "" && disk.Format != "raw" && disk.Format != "qcow2") ||
				(disk.StoragePoolID != "" && !catalog.ValidUUID(disk.StoragePoolID)) ||
				(disk.Name != "" && !validText(strings.TrimSpace(disk.Name), 128, false)) {
				writeProblem(w, "each data_disk requires size_bytes >= 1 GiB (512-byte aligned), optional format (raw or qcow2), and valid name/storage_pool_id", http.StatusBadRequest)
				return
			}
		}
		for _, id := range input.SSHKeyIDs {
			if !catalog.ValidUUID(id) {
				writeProblem(w, "ssh_key_ids must contain valid UUIDs", http.StatusBadRequest)
				return
			}
		}
		key := r.Header.Get("Idempotency-Key")
		if !utf8.ValidString(key) || strings.TrimSpace(key) == "" || strings.ContainsRune(key, '\x00') || len([]rune(key)) > 200 {
			writeProblem(w, "Idempotency-Key must be 1-200 characters", http.StatusBadRequest)
			return
		}
		vm, jobID, err := projects.CreateVM(r.Context(), catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			r.PathValue("projectID"), catalog.VMCreateSpec{
				Name:              name,
				TemplateID:        input.TemplateID,
				ISOID:             input.ISOID,
				OfferingID:        input.OfferingID,
				RootDiskBytes:     input.RootDiskBytes,
				DataDisks:            input.DataDisks,
				NetworkID:            input.NetworkID,
				AdditionalNetworkIDs: input.AdditionalNetworkIDs,
				PCIDeviceIDs:         input.PCIDeviceIDs,
				StoragePoolID:        input.StoragePoolID,
				Firmware:             strings.ToLower(strings.TrimSpace(input.Firmware)),
				TPMEnabled:           input.TPMEnabled,
				CloudInitUserData:    input.CloudInitUserData,
				SSHKeyIDs:         input.SSHKeyIDs,
				IdempotencyKey:    key,
			})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid VM or data disk specification (Firecracker data disks require raw format and multi-zone data disks require a network or storage pool)"), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "project, template, ISO, or instance type not found or disabled"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrOfferingUnavailable) {
			writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "instance type or root_disk_bytes does not meet template requirements"), http.StatusUnprocessableEntity)
			return
		}
		if errors.Is(err, catalog.ErrQuotaExceeded) {
			writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project quota would be exceeded"), http.StatusConflict)
			return
		}
		if errors.Is(err, jobs.ErrIdempotencyConflict) {
			writeProblem(w, "idempotency key was already used for a different VM request", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "VM name or resource state conflicts with existing state"), http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "VM request could not be persisted", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusAccepted, struct {
			VM    catalog.VM `json:"vm"`
			JobID string     `json:"job_id"`
		}{vm, jobID})
	}
}

func requireAccountWithSessions(authenticator TokenAuthenticator, sessions SessionStore, authorizer AccountAuthorizer, permission authz.Permission, next func(http.ResponseWriter, *http.Request, authn.Principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if authorizer == nil {
			writeProblem(w, "authorization is not configured", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		principal, _, ok := authenticateHTTPRequest(w, r.WithContext(ctx), authenticator, sessions)
		if !ok {
			return
		}
		accountID := r.PathValue("accountID")
		if !catalog.ValidUUID(accountID) {
			writeProblem(w, "accountID must be a UUID", http.StatusBadRequest)
			return
		}
		allowed, err := authorizer.AccountAccess(ctx, principal.Issuer, principal.Subject, accountID, permission)
		if err != nil {
			writeProblem(w, "authorization service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r, principal)
	})
}

func requireProjectWithSessions(authenticator TokenAuthenticator, sessions SessionStore, authorizer AccountAuthorizer, permission authz.Permission, next func(http.ResponseWriter, *http.Request, authn.Principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if authorizer == nil {
			writeProblem(w, "authorization is not configured", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		principal, _, ok := authenticateHTTPRequest(w, r.WithContext(ctx), authenticator, sessions)
		if !ok {
			return
		}
		projectID := r.PathValue("projectID")
		if !catalog.ValidUUID(projectID) {
			writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
			return
		}
		allowed, err := authorizer.ProjectAccess(ctx, principal.Issuer, principal.Subject, projectID, permission)
		if err != nil {
			writeProblem(w, "authorization service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		setAuditProject(r.Context(), projectID)
		next(w, r, principal)
	})
}

func setMembership(memberships catalog.Memberships, scope string) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		var input struct {
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
			Type    string `json:"principal_type"`
			Role    string `json:"role"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.Issuer != actor.Issuer || !utf8.ValidString(input.Subject) || strings.TrimSpace(input.Subject) == "" || strings.ContainsRune(input.Subject, '\x00') || len([]rune(input.Subject)) > 512 || (input.Type != "user" && input.Type != "service") || !membershipRoleAllowed(scope, input.Role) {
			writeProblem(w, "issuer, subject, principal_type, or role is invalid", http.StatusBadRequest)
			return
		}
		scopeID := r.PathValue("accountID")
		if scope == "project" {
			scopeID = r.PathValue("projectID")
		}
		member, err := memberships.SetMembership(r.Context(), scope, scopeID,
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type},
			catalog.Principal{Issuer: input.Issuer, Subject: input.Subject, Type: input.Type}, input.Role)
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, problemDetail(err, catalog.ErrConflict, "principal identity conflicts with an existing principal"), http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid membership specification"), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "membership administration is no longer authorized", http.StatusForbidden)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "scope or administrator principal not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "membership could not be stored", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Member catalog.Member `json:"member"`
		}{member})
	}
}

func listMemberships(memberships catalog.Memberships, scope string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scopeID := r.PathValue("accountID")
		if scope == "project" {
			scopeID = r.PathValue("projectID")
		}
		members, err := memberships.ListMemberships(r.Context(), scope, scopeID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "scope not found or disabled", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "membership catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Members []catalog.Member `json:"members"`
		}{members})
	}
}

func revokeMembership(memberships catalog.Memberships, scope string) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		scopeID, memberID := r.PathValue("accountID"), r.PathValue("memberID")
		if scope == "project" {
			scopeID = r.PathValue("projectID")
		}
		if !catalog.ValidUUID(memberID) {
			writeProblem(w, "memberID must be a UUID", http.StatusBadRequest)
			return
		}
		err := memberships.RevokeMembership(r.Context(), scope, scopeID,
			catalog.Principal{Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type}, memberID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, problemDetail(err, catalog.ErrNotFound, "scope or administrator principal not found"), http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid membership revocation request"), http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrForbidden) {
			writeProblem(w, "membership administration is no longer authorized", http.StatusForbidden)
			return
		}
		if err != nil {
			writeProblem(w, "membership could not be revoked", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func membershipRoleAllowed(scope, role string) bool {
	if scope == "account" {
		return role == "account_admin" || role == "account_reader"
	}
	return scope == "project" && (role == "project_admin" || role == "project_operator" || role == "project_reader")
}

func createAccount(accounts catalog.Accounts) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Name string `json:"name"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "name must be 1-128 characters", http.StatusBadRequest)
			return
		}
		account, err := accounts.CreateAccount(r.Context(), name)
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "account name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/accounts/"+account.ID)
		writeJSON(w, http.StatusCreated, struct {
			Account catalog.Account `json:"account"`
		}{account})
	})
}

func createProject(projects catalog.Projects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Name   string           `json:"name"`
			Quotas map[string]int64 `json:"quotas"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "name must be 1-128 characters", http.StatusBadRequest)
			return
		}
		for resource, limit := range input.Quotas {
			if limit < 0 || !map[string]bool{"instances": true, "vcpus": true, "memory_bytes": true, "storage_bytes": true, "public_ipv4": true}[resource] {
				writeProblem(w, "invalid quota resource or limit", http.StatusBadRequest)
				return
			}
		}
		project, err := projects.CreateProject(r.Context(), r.PathValue("accountID"), name, input.Quotas)
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "project name already exists", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "account not found or disabled", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+project.ID)
		writeJSON(w, http.StatusCreated, struct {
			Project catalog.Project `json:"project"`
		}{project})
	}
}

func validHostName(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlnum {
				return false
			}
			continue
		}
		if !isAlnum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validName(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if !validText(value, 128, true) {
		return value, false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return value, false
		}
	}
	return value, true
}

func validText(value string, maxRunes int, required bool) bool {
	if !utf8.ValidString(value) || strings.ContainsRune(value, '\x00') || len([]rune(value)) > maxRunes {
		return false
	}
	return !required || strings.TrimSpace(value) != ""
}

func decodeJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	return decodeJSONWithLimit(w, r, 16*1024, value)
}

func decodeJSONWithLimit(w http.ResponseWriter, r *http.Request, limit int64, value any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeProblem(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		writeProblem(w, "invalid JSON body", http.StatusBadRequest)
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeProblem(w, "request must contain one JSON object", http.StatusBadRequest)
		return false
	}
	return true
}

func requireAuthenticationWithSessions(authenticator TokenAuthenticator, sessions SessionStore, next func(http.ResponseWriter, *http.Request, authn.Principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		principal, _, ok := authenticateHTTPRequest(w, r.WithContext(ctx), authenticator, sessions)
		if !ok {
			return
		}
		next(w, r, principal)
	})
}

func requireSystemWithSessions(authenticator TokenAuthenticator, sessions SessionStore, authorizer SystemAuthorizer, permission authz.Permission, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if authorizer == nil {
			writeProblem(w, "authentication is not configured", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		principal, _, ok := authenticateHTTPRequest(w, r.WithContext(ctx), authenticator, sessions)
		if !ok {
			return
		}
		allowed, err := authorizer.SystemAccess(ctx, principal.Issuer, principal.Subject, permission)
		if err != nil {
			writeProblem(w, "authorization service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireSystemPrincipalWithSessions(authenticator TokenAuthenticator, sessions SessionStore, authorizer SystemAuthorizer, permission authz.Permission, next func(http.ResponseWriter, *http.Request, authn.Principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if authorizer == nil {
			writeProblem(w, "authentication is not configured", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		principal, _, ok := authenticateHTTPRequest(w, r.WithContext(ctx), authenticator, sessions)
		if !ok {
			return
		}
		allowed, err := authorizer.SystemAccess(ctx, principal.Issuer, principal.Subject, permission)
		if err != nil {
			writeProblem(w, "authorization service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r, principal)
	})
}

func requireSystemStreamingWithSessions(authenticator TokenAuthenticator, sessions SessionStore, authorizer SystemAuthorizer, permission authz.Permission, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if authorizer == nil {
			writeProblem(w, "authentication is not configured", http.StatusServiceUnavailable)
			return
		}
		authCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		principal, _, ok := authenticateHTTPRequest(w, r.WithContext(authCtx), authenticator, sessions)
		if !ok {
			cancel()
			return
		}
		allowed, err := authorizer.SystemAccess(authCtx, principal.Issuer, principal.Subject, permission)
		cancel()
		if err != nil {
			writeProblem(w, "authorization service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireProjectStreamingWithSessions(authenticator TokenAuthenticator, sessions SessionStore, authorizer AccountAuthorizer, permission authz.Permission, next func(http.ResponseWriter, *http.Request, authn.Principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if authorizer == nil {
			writeProblem(w, "authorization is not configured", http.StatusServiceUnavailable)
			return
		}
		authCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		principal, _, ok := authenticateHTTPRequest(w, r.WithContext(authCtx), authenticator, sessions)
		if !ok {
			cancel()
			return
		}
		projectID := r.PathValue("projectID")
		if !catalog.ValidUUID(projectID) {
			cancel()
			writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
			return
		}
		allowed, err := authorizer.ProjectAccess(authCtx, principal.Issuer, principal.Subject, projectID, permission)
		cancel()
		if err != nil {
			writeProblem(w, "authorization service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			writeProblem(w, "forbidden", http.StatusForbidden)
			return
		}
		setAuditProject(r.Context(), projectID)
		next(w, r, principal)
	})
}

type PrincipalStateChecker interface {
	PrincipalActive(ctx context.Context, issuer, subject string) (bool, error)
}

type principalStateAuthenticator struct {
	base   TokenAuthenticator
	states PrincipalStateChecker
}

func (a principalStateAuthenticator) Authenticate(ctx context.Context, authorization string) (authn.Principal, error) {
	principal, err := a.base.Authenticate(ctx, authorization)
	if err != nil {
		return authn.Principal{}, err
	}
	active, err := a.states.PrincipalActive(ctx, principal.Issuer, principal.Subject)
	if err != nil {
		return authn.Principal{}, err
	}
	if !active {
		return authn.Principal{}, authn.ErrUnauthenticated
	}
	return principal, nil
}

type principalStateSessions struct {
	base   SessionStore
	states PrincipalStateChecker
}

func (s principalStateSessions) CreateBrowserSession(ctx context.Context, tokenHash []byte, session authn.BrowserSession) error {
	active, err := s.states.PrincipalActive(ctx, session.Issuer, session.Subject)
	if err != nil {
		return err
	}
	if !active {
		return catalog.ErrForbidden
	}
	return s.base.CreateBrowserSession(ctx, tokenHash, session)
}

func (s principalStateSessions) GetBrowserSession(ctx context.Context, tokenHash []byte) (authn.BrowserSession, error) {
	session, err := s.base.GetBrowserSession(ctx, tokenHash)
	if err != nil {
		return authn.BrowserSession{}, err
	}
	active, err := s.states.PrincipalActive(ctx, session.Issuer, session.Subject)
	if err != nil {
		return authn.BrowserSession{}, err
	}
	if !active {
		return authn.BrowserSession{}, catalog.ErrNotFound
	}
	return session, nil
}

func (s principalStateSessions) RevokeBrowserSession(ctx context.Context, tokenHash []byte) error {
	return s.base.RevokeBrowserSession(ctx, tokenHash)
}

func authenticateRequest(w http.ResponseWriter, r *http.Request, authenticator TokenAuthenticator) (authn.Principal, bool) {
	if authenticator == nil {
		writeProblem(w, "authentication is not configured", http.StatusServiceUnavailable)
		return authn.Principal{}, false
	}
	principal, err := authenticator.Authenticate(r.Context(), r.Header.Get("Authorization"))
	if errors.Is(err, authn.ErrUnauthenticated) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="latticeve"`)
		writeProblem(w, "authentication required", http.StatusUnauthorized)
		return authn.Principal{}, false
	}
	if err != nil {
		writeProblem(w, "authentication provider unavailable", http.StatusServiceUnavailable)
		return authn.Principal{}, false
	}
	if !enforceLocalPasswordPolicy(w, r, principal) {
		return authn.Principal{}, false
	}
	return principal, true
}

func listZones(zones catalog.Zones) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := zones.ListZones(r.Context())
		if err != nil {
			writeProblem(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Zones []catalog.Zone `json:"zones"`
		}{items})
	}
}

func listProjects(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, principal authn.Principal) {
		items, err := projects.ListForPrincipal(r.Context(), principal.Issuer, principal.Subject)
		if err != nil {
			writeProblem(w, "project catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Projects []catalog.Project `json:"projects"`
		}{items})
	}
}

func createZone(zones catalog.Zones) http.HandlerFunc {
	type request struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) || !validText(input.Description, 1024, false) {
			writeProblem(w, "name must be 1-128 characters and description at most 1024 characters", http.StatusBadRequest)
			return
		}
		zone, err := zones.CreateZone(r.Context(), input.Name, input.Description)
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "zone name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Location", "/api/v1/zones/"+zone.ID)
		writeJSON(w, http.StatusCreated, struct {
			Zone catalog.Zone `json:"zone"`
		}{zone})
	}
}

func updateZone(zones catalog.Zones) http.HandlerFunc {
	type request struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		input.Description = strings.TrimSpace(input.Description)
		if !validText(input.Name, 128, true) || !validText(input.Description, 1024, false) {
			writeProblem(w, "name must be 1-128 characters and description at most 1024 characters", http.StatusBadRequest)
			return
		}
		zone, err := zones.UpdateZone(r.Context(), zoneID, input.Name, input.Description)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "zone name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Zone catalog.Zone `json:"zone"`
		}{zone})
	}
}

func deleteZone(zones catalog.Zones) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		zoneID := r.PathValue("zoneID")
		if !catalog.ValidUUID(zoneID) {
			writeProblem(w, "zoneID must be a UUID", http.StatusBadRequest)
			return
		}
		err := zones.DeleteZone(r.Context(), zoneID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "zone not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "zone has active resources and cannot be deleted", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func updateProject(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	type request struct {
		Name string `json:"name"`
	}
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		if !catalog.ValidUUID(projectID) {
			writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
			return
		}
		var input request
		if !decodeJSON(w, r, &input) {
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !validText(input.Name, 128, true) {
			writeProblem(w, "name must be 1-128 characters", http.StatusBadRequest)
			return
		}
		project, err := projects.UpdateProject(r.Context(), projectID, input.Name)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "project name already exists", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "project catalog unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Project catalog.Project `json:"project"`
		}{project})
	}
}

func deleteProject(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		projectID := r.PathValue("projectID")
		if !catalog.ValidUUID(projectID) {
			writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
			return
		}
		err := projects.DeleteProject(r.Context(), projectID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "project not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "project has active resources and cannot be deleted", http.StatusConflict)
			return
		}
		if err != nil {
			writeProblem(w, "project catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeProblem(w http.ResponseWriter, detail string, status int) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}{"about:blank", http.StatusText(status), status, detail})
}
