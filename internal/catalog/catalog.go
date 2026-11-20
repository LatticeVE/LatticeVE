package catalog

import (
	"context"
	"errors"
	"time"
)

var ErrConflict = errors.New("catalog conflict")
var ErrNotFound = errors.New("catalog resource not found")
var ErrForbidden = errors.New("catalog operation forbidden")
var ErrQuotaExceeded = errors.New("project quota exceeded")
var ErrOfferingUnavailable = errors.New("template or offering unavailable or incompatible")
var ErrInvalidSpecification = errors.New("invalid resource specification")
var ErrInvalidState = errors.New("invalid resource state transition")

type Zone struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	State       string    `json:"state"`
	CreatedAt   time.Time `json:"created_at"`
}

type Zones interface {
	ListZones(context.Context) ([]Zone, error)
	CreateZone(context.Context, string, string) (Zone, error)
}

type Infrastructure interface {
	Zones
	Hosts
	StoragePools
	VMConfigurations
	NetworkOfferings
	ProviderNetworks
}

type ProviderNetwork struct {
	ID                  string    `json:"id"`
	ZoneID              string    `json:"zone_id"`
	Name                string    `json:"name"`
	PhysicalNetwork     string    `json:"physical_network"`
	VLANID              int       `json:"vlan_id"`
	MTU                 int       `json:"mtu"`
	IPv4CIDR            string    `json:"ipv4_cidr,omitempty"`
	IPv4Gateway         string    `json:"ipv4_gateway,omitempty"`
	IPv4AllocationStart string    `json:"ipv4_allocation_start,omitempty"`
	IPv4AllocationEnd   string    `json:"ipv4_allocation_end,omitempty"`
	IPv6Prefix          string    `json:"ipv6_prefix,omitempty"`
	IPv6Gateway         string    `json:"ipv6_gateway,omitempty"`
	State               string    `json:"state"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

type ProviderNetworkSpec struct {
	ZoneID, Name, PhysicalNetwork                                 string
	VLANID, MTU                                                   int
	IPv4CIDR, IPv4Gateway, IPv4AllocationStart, IPv4AllocationEnd string
	IPv6Prefix, IPv6Gateway                                       string
}

type ProviderNetworks interface {
	ListProviderNetworks(context.Context, string) ([]ProviderNetwork, error)
	CreateProviderNetwork(context.Context, ProviderNetworkSpec) (ProviderNetwork, error)
}

type NetworkOffering struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Topology     string    `json:"topology"`
	IPv4Enabled  bool      `json:"ipv4_enabled"`
	IPv6Enabled  bool      `json:"ipv6_enabled"`
	DHCP4Enabled bool      `json:"dhcp4_enabled"`
	DHCP6Enabled bool      `json:"dhcp6_enabled"`
	RAEnabled    bool      `json:"ra_enabled"`
	State        string    `json:"state"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type NetworkOfferingSpec struct {
	Name         string
	Topology     string
	IPv4Enabled  bool
	IPv6Enabled  bool
	DHCP4Enabled bool
	DHCP6Enabled bool
	RAEnabled    bool
}

type NetworkOfferings interface {
	ListNetworkOfferings(context.Context) ([]NetworkOffering, error)
	CreateNetworkOffering(context.Context, NetworkOfferingSpec) (NetworkOffering, error)
}

type Host struct {
	ID                string     `json:"id"`
	ZoneID            string     `json:"zone_id"`
	Name              string     `json:"name"`
	ManagementAddress string     `json:"management_address"`
	State             string     `json:"state"`
	CPUs              int        `json:"cpus"`
	MemoryBytes       int64      `json:"memory_bytes"`
	Architecture      string     `json:"architecture"`
	KVMAvailable      bool       `json:"kvm_available"`
	LibvirtVersion    string     `json:"libvirt_version"`
	AgentVersion      string     `json:"agent_version"`
	LastHeartbeatAt   *time.Time `json:"last_heartbeat_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type HostHeartbeat struct {
	AgentVersion   string
	Architecture   string
	CPUs           int
	MemoryBytes    int64
	KVMAvailable   bool
	LibvirtVersion string
}

type HostSpec struct {
	ZoneID            string
	Name              string
	ManagementAddress string
	CPUs              int
	MemoryBytes       int64
}

type Hosts interface {
	ListHosts(context.Context, string) ([]Host, error)
	CreateHost(context.Context, HostSpec) (Host, error)
	IssueHostEnrollment(context.Context, string, string) (string, error)
	EnrollmentHost(context.Context, string) (string, error)
	ConsumeHostEnrollment(context.Context, string, string, []byte, string, time.Time) error
	RecordHostHeartbeat(context.Context, string, []byte, HostHeartbeat) (Host, error)
}

type StoragePool struct {
	ID             string    `json:"id"`
	ZoneID         string    `json:"zone_id"`
	Name           string    `json:"name"`
	Backend        string    `json:"backend"`
	CapacityBytes  int64     `json:"capacity_bytes"`
	AvailableBytes int64     `json:"available_bytes"`
	State          string    `json:"state"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type StoragePoolSpec struct {
	ZoneID        string
	Name          string
	Backend       string
	CapacityBytes int64
}

type StoragePools interface {
	ListStoragePools(context.Context, string) ([]StoragePool, error)
	CreateStoragePool(context.Context, StoragePoolSpec) (StoragePool, error)
}

type Template struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	ImageRef           string    `json:"image_ref"`
	OSType             string    `json:"os_type"`
	MinimumCPUs        int       `json:"minimum_cpus"`
	MinimumMemoryBytes int64     `json:"minimum_memory_bytes"`
	State              string    `json:"state"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type TemplateSpec struct {
	Name               string
	ImageRef           string
	OSType             string
	MinimumCPUs        int
	MinimumMemoryBytes int64
}

type VMOffering struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	CPUs          int       `json:"cpus"`
	MemoryBytes   int64     `json:"memory_bytes"`
	RootDiskBytes int64     `json:"root_disk_bytes"`
	State         string    `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type VMOfferingSpec struct {
	Name          string
	CPUs          int
	MemoryBytes   int64
	RootDiskBytes int64
}

type VMConfigurations interface {
	ListTemplates(context.Context) ([]Template, error)
	CreateTemplate(context.Context, TemplateSpec) (Template, error)
	ListVMOfferings(context.Context) ([]VMOffering, error)
	CreateVMOffering(context.Context, VMOfferingSpec) (VMOffering, error)
}

type Project struct {
	ID        string    `json:"id"`
	AccountID string    `json:"account_id"`
	Name      string    `json:"name"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

type Account struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

type Principal struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
	Type    string `json:"type"`
}

type Member struct {
	ID            string `json:"id"`
	Issuer        string `json:"issuer"`
	Subject       string `json:"subject"`
	PrincipalType string `json:"principal_type"`
	Role          string `json:"role"`
}

type Memberships interface {
	ListMemberships(context.Context, string, string) ([]Member, error)
	SetMembership(context.Context, string, string, Principal, Principal, string) (Member, error)
	RevokeMembership(context.Context, string, string, Principal, string) error
}

type Accounts interface {
	CreateAccount(context.Context, string) (Account, error)
}

type Projects interface {
	NetworkCatalog
	ListForPrincipal(context.Context, string, string) ([]Project, error)
	CreateProject(context.Context, string, string, map[string]int64) (Project, error)
	CreateVM(context.Context, Principal, string, VMCreateSpec) (VM, string, error)
	QueueVMAction(context.Context, Principal, string, string, string, string) (VM, string, error)
	ListVMs(context.Context, string) ([]VM, error)
	GetJob(context.Context, string, string) (Job, error)
}

type Network struct {
	ID                string    `json:"id"`
	ProjectID         string    `json:"project_id"`
	ZoneID            string    `json:"zone_id"`
	OfferingID        string    `json:"offering_id"`
	Name              string    `json:"name"`
	IPv4CIDR          string    `json:"ipv4_cidr,omitempty"`
	IPv4Gateway       string    `json:"ipv4_gateway,omitempty"`
	IPv6Prefix        string    `json:"ipv6_prefix,omitempty"`
	IPv6Gateway       string    `json:"ipv6_gateway,omitempty"`
	ProviderNetworkID string    `json:"provider_network_id,omitempty"`
	State             string    `json:"state"`
	DesiredGeneration int64     `json:"desired_generation"`
	CreatedAt         time.Time `json:"created_at"`
}

type NetworkSpec struct {
	ProjectID         string
	ZoneID            string
	OfferingID        string
	Name              string
	IPv4CIDR          string
	IPv4Gateway       string
	IPv6Prefix        string
	IPv6Gateway       string
	ProviderNetworkID string
}

type NetworkCatalog interface {
	ListNetworks(context.Context, string) ([]Network, error)
	CreateNetwork(context.Context, NetworkSpec) (Network, error)
}

type Job struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id"`
	ResourceType string    `json:"resource_type"`
	ResourceID   string    `json:"resource_id"`
	Action       string    `json:"action"`
	Status       string    `json:"status"`
	Attempts     int       `json:"attempts"`
	MaxAttempts  int       `json:"max_attempts"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type VMCreateSpec struct {
	Name           string
	TemplateID     string
	OfferingID     string
	IdempotencyKey string
}

type VM struct {
	ID                 string    `json:"id"`
	ProjectID          string    `json:"project_id"`
	Name               string    `json:"name"`
	TemplateID         string    `json:"template_id"`
	OfferingID         string    `json:"offering_id"`
	State              string    `json:"state"`
	CPUs               int       `json:"cpus"`
	MemoryBytes        int64     `json:"memory_bytes"`
	RootDiskBytes      int64     `json:"root_disk_bytes"`
	DesiredGeneration  int64     `json:"desired_generation"`
	ObservedGeneration int64     `json:"observed_generation"`
	CreatedAt          time.Time `json:"created_at"`
}
