package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var ErrConflict = errors.New("catalog conflict")
var ErrNotFound = errors.New("catalog resource not found")
var ErrForbidden = errors.New("catalog operation forbidden")
var ErrQuotaExceeded = errors.New("project quota exceeded")
var ErrOfferingUnavailable = errors.New("template or offering unavailable or incompatible")
var ErrInvalidSpecification = errors.New("invalid resource specification")
var ErrInvalidState = errors.New("invalid resource state transition")
var ErrNotImplemented = errors.New("operation is not implemented")
var ErrUnsupportedFeature = errors.New("requested feature is not supported")
var ErrSecretKeyMissing = errors.New("LATTICEVE_SECRET_KEY is required to encrypt secrets")
var ErrRateLimited = errors.New("request rate limited")
var ErrTemplateTooLarge = errors.New("raw template exceeds size limit")
var ErrTemplateVersionMismatch = errors.New("template does not match requested k3s version")
var ErrK3sImageUnavailable = errors.New("no ready official k3s image is available")

type includeDeletingKey struct{}

// WithIncludeDeleting marks a read context as opting into resources currently
// in the asynchronous 'deleting' state (used by delete completion waiters).
func WithIncludeDeleting(ctx context.Context) context.Context {
	return context.WithValue(ctx, includeDeletingKey{}, true)
}

// IncludeDeleting reports whether a read context opted into 'deleting' rows.
func IncludeDeleting(ctx context.Context) bool {
	v, _ := ctx.Value(includeDeletingKey{}).(bool)
	return v
}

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
	UpdateZone(ctx context.Context, zoneID, name, description string) (Zone, error)
	DeleteZone(ctx context.Context, zoneID string) error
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
	SetProviderNetworkState(context.Context, string, string, string) (ProviderNetwork, error)
	UpdateProviderNetworkAllocationRange(context.Context, string, string, string, string) (ProviderNetwork, error)
}

type NetworkOffering struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id,omitempty"`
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
	ProjectID    string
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
	CPUPercent        float64    `json:"cpu_percent"`
	MemoryUsedBytes   int64      `json:"memory_used_bytes"`
	Load1m            float64    `json:"load_1m"`
	Architecture      string     `json:"architecture"`
	KVMAvailable      bool       `json:"kvm_available"`
	IOMMUEnabled      bool       `json:"iommu_enabled"`
	LibvirtVersion    string     `json:"libvirt_version"`
	AgentVersion      string     `json:"agent_version"`
	LastHeartbeatAt   *time.Time `json:"last_heartbeat_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type HostStoragePoolReport struct {
	PoolID         string `json:"pool_id"`
	LocalPath      string `json:"local_path"`
	CapacityBytes  int64  `json:"capacity_bytes"`
	AvailableBytes int64  `json:"available_bytes"`
	Reachable      bool   `json:"reachable"`
}

type HostVMMetricReport struct {
	VMID             string  `json:"vm_id"`
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryUsedBytes  int64   `json:"memory_used_bytes"`
	MemoryTotalBytes int64   `json:"memory_total_bytes"`
}

type HostPCIDeviceReport struct {
	PCIAddress string `json:"pci_address"`
	VendorID   string `json:"vendor_id"`
	DeviceID   string `json:"device_id"`
	PCIClass   string `json:"pci_class"`
	DeviceType string `json:"device_type"`
	VendorName string `json:"vendor_name,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	IOMMUGroup int    `json:"iommu_group"`
	Driver     string `json:"driver,omitempty"`
	VFIOBound  bool   `json:"vfio_bound"`
}

type HostPCIDevice struct {
	ID                 string    `json:"id"`
	HostID             string    `json:"host_id"`
	HostName           string    `json:"host_name,omitempty"`
	ZoneID             string    `json:"zone_id,omitempty"`
	PCIAddress         string    `json:"pci_address"`
	VendorID           string    `json:"vendor_id"`
	DeviceID           string    `json:"device_id"`
	PCIClass           string    `json:"pci_class"`
	DeviceType         string    `json:"device_type"`
	VendorName         string    `json:"vendor_name,omitempty"`
	DeviceName         string    `json:"device_name,omitempty"`
	IOMMUGroup         int       `json:"iommu_group"`
	Driver             string    `json:"driver,omitempty"`
	VFIOBound          bool      `json:"vfio_bound"`
	PassthroughEnabled bool      `json:"passthrough_enabled"`
	Present            bool      `json:"present"`
	InUse              bool      `json:"in_use"`
	AttachedVMID       string    `json:"attached_vm_id,omitempty"`
	AttachedProjectID  string    `json:"attached_project_id,omitempty"`
	LastSeenAt         time.Time `json:"last_seen_at"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type HostVMPCIDevice struct {
	ID         string `json:"id"`
	PCIAddress string `json:"pci_address"`
	VendorID   string `json:"vendor_id"`
	DeviceID   string `json:"device_id"`
	DeviceType string `json:"device_type"`
	IOMMUGroup int    `json:"iommu_group"`
}

type PCIDeviceStore interface {
	ListHostPCIDevices(ctx context.Context, zoneID, hostID string) ([]HostPCIDevice, error)
	SetHostPCIDevicePassthrough(ctx context.Context, actor Principal, zoneID, hostID, deviceID string, enabled bool) (HostPCIDevice, error)
	ListProjectPCIDevices(ctx context.Context, projectID, zoneID, hostID, deviceType string, availableOnly bool) ([]HostPCIDevice, error)
	ListVMPCIDevices(ctx context.Context, projectID, vmID string) ([]HostPCIDevice, error)
	AttachVMPCIDevice(ctx context.Context, actor Principal, projectID, vmID, pciDeviceID string) (HostPCIDevice, error)
	DetachVMPCIDevice(ctx context.Context, actor Principal, projectID, vmID, pciDeviceID string) error
}

type HostHeartbeat struct {
	AgentVersion         string
	Architecture         string
	CPUs                 int
	MemoryBytes          int64
	CPUPercent           float64
	MemoryUsedBytes      int64
	Load1m               float64
	KVMAvailable         bool
	IOMMUEnabled         bool
	LibvirtVersion       string
	StoragePools         []HostStoragePoolReport
	VMMetrics            []HostVMMetricReport
	RunningVMIDs         []string
	RunningVMIDsReported bool
	PCIDevices           []HostPCIDeviceReport
	PCIDevicesReported   bool
}

type HostSpec struct {
	ZoneID            string
	Name              string
	ManagementAddress string
}

type Hosts interface {
	ListHosts(context.Context, string) ([]Host, error)
	CreateHost(context.Context, HostSpec) (Host, error)
	IssueHostEnrollment(context.Context, string, string) (string, error)
	EnrollmentHost(context.Context, string) (string, error)
	ConsumeHostEnrollment(context.Context, string, string, []byte, string, time.Time) error
	RecordHostHeartbeat(context.Context, string, []byte, HostHeartbeat) (Host, error)
}

type StoragePoolBackendConfig struct {
	Path         string `json:"path,omitempty"`
	Server       string `json:"server,omitempty"`
	ExportPath   string `json:"export_path,omitempty"`
	MountOptions string `json:"mount_options,omitempty"`
	VolumeGroup  string `json:"volume_group,omitempty"`
	ThinPool     string `json:"thin_pool,omitempty"`
	Monitors     string `json:"monitors,omitempty"`
	CephPool     string `json:"ceph_pool,omitempty"`
	CephUser     string `json:"ceph_user,omitempty"`
	SecretUUID   string `json:"secret_uuid,omitempty"`
}

type StoragePool struct {
	ID             string                    `json:"id"`
	ZoneID         string                    `json:"zone_id"`
	Name           string                    `json:"name"`
	Backend        string                    `json:"backend"`
	Shared         bool                      `json:"shared"`
	BackendConfig  *StoragePoolBackendConfig `json:"backend_config,omitempty"`
	HasSecret      bool                      `json:"has_secret,omitempty"`
	CapacityBytes  int64                     `json:"capacity_bytes"`
	AvailableBytes int64                     `json:"available_bytes"`
	ReservedBytes  int64                     `json:"reserved_bytes"`
	State          string                    `json:"state"`
	LastReportedAt *time.Time                `json:"last_reported_at,omitempty"`
	CreatedAt      time.Time                 `json:"created_at"`
	UpdatedAt      time.Time                 `json:"updated_at"`
}

type StoragePoolSpec struct {
	ZoneID        string
	Name          string
	Backend       string
	Shared        bool
	BackendConfig *StoragePoolBackendConfig
	BackendSecret string
	CapacityBytes int64
}

type StoragePools interface {
	ListStoragePools(context.Context, string) ([]StoragePool, error)
	CreateStoragePool(context.Context, StoragePoolSpec) (StoragePool, error)
}

type Template struct {
	ID                 string    `json:"id"`
	ProjectID          string    `json:"project_id,omitempty"`
	Name               string    `json:"name"`
	ImageRef           string    `json:"image_ref"`
	OSType             string    `json:"os_type"`
	Format             string    `json:"format"`
	Architecture       string    `json:"architecture"`
	Firmware           string    `json:"firmware,omitempty"`
	TPMEnabled         bool      `json:"tpm_enabled,omitempty"`
	MinimumCPUs        int       `json:"minimum_cpus"`
	MinimumMemoryBytes int64     `json:"minimum_memory_bytes"`
	RawSizeBytes       int64     `json:"raw_size_bytes,omitempty"`
	RawSHA256          string    `json:"raw_sha256,omitempty"`
	ImportError        string    `json:"import_error,omitempty"`
	State              string    `json:"state"`
	Importing          bool      `json:"importing,omitempty"`
	SourceVMID         string    `json:"source_vm_id,omitempty"`
	OfficialK3s        bool      `json:"official_k3s,omitempty"`
	K3sVersion         string    `json:"k3s_version,omitempty"`
	KernelVersion      string    `json:"kernel_version,omitempty"`
	CiliumVersion      string    `json:"cilium_version,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	SourceURL          string    `json:"-"`
	SourceSHA256       string    `json:"-"`
	KernelURL          string    `json:"-"`
	KernelSHA256       string    `json:"-"`
}

// MarshalJSON derives Importing from State and SourceURL without ever exposing
// SourceURL (which may contain presigned query credentials).
func (t Template) MarshalJSON() ([]byte, error) {
	type templateAlias Template
	out := templateAlias(t)
	out.Importing = t.State == "preparing" && (t.Importing || strings.TrimSpace(t.SourceURL) != "" || strings.TrimSpace(t.SourceVMID) != "")
	return json.Marshal(out)
}

type TemplateSpec struct {
	ProjectID          string
	Name               string
	ImageRef           string
	OSType             string
	Format             string
	Architecture       string
	Firmware           string
	TPMEnabled         bool
	K3sVersion         string
	MinimumCPUs        int
	MinimumMemoryBytes int64
	SourceURL          string
	SourceSHA256       string
}

type OfficialK3sTemplateSpec struct {
	Name               string
	ImageRef           string
	OSType             string
	Format             string
	Architecture       string
	MinimumCPUs        int
	MinimumMemoryBytes int64
	SourceURL          string
	SourceSHA256       string
	K3sVersion         string
	KernelVersion      string
	KernelURL          string
	KernelSHA256       string
	CiliumVersion      string
}

type TemplateImport struct {
	TemplateID   string
	ProjectID    string
	Format       string
	Architecture string
	K3sVersion   string
	SourceURL    string
	SourceSHA256 string
	KernelURL    string
	KernelSHA256 string
}

type TemplateValidationMeta struct {
	Format       string
	Architecture string
	K3sVersion   string
}

type K3sCatalogImage struct {
	K3sVersion         string `json:"k3s_version"`
	Architecture       string `json:"architecture"`
	Format             string `json:"format"`
	Name               string `json:"name"`
	OSType             string `json:"os_type"`
	MinimumCPUs        int    `json:"minimum_cpus"`
	MinimumMemoryBytes int64  `json:"minimum_memory_bytes"`
	RootfsSizeBytes    int64  `json:"rootfs_size_bytes"`
	RootfsSHA256       string `json:"rootfs_sha256"`
	KernelVersion      string `json:"kernel_version"`
	KernelSizeBytes    int64  `json:"kernel_size_bytes"`
	KernelSHA256       string `json:"kernel_sha256"`
	CiliumVersion      string `json:"cilium_version,omitempty"`
	HelmVersion        string `json:"helm_version,omitempty"`
	Status             string `json:"status"`
	TemplateID         string `json:"template_id,omitempty"`
	ImportError        string `json:"import_error,omitempty"`
	HostAvailable      bool   `json:"host_available"`
}

type VMOffering struct {
	ID            string    `json:"id"`
	ProjectID     string    `json:"project_id,omitempty"`
	Name          string    `json:"name"`
	CPUs          int       `json:"cpus"`
	MemoryBytes   int64     `json:"memory_bytes"`
	RootDiskBytes int64     `json:"root_disk_bytes"`
	State         string    `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type VMOfferingSpec struct {
	ProjectID     string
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
	ListAccounts(context.Context) ([]Account, error)
	CreateAccount(context.Context, string) (Account, error)
}

type Projects interface {
	NetworkCatalog
	ListForPrincipal(context.Context, string, string) ([]Project, error)
	CreateProject(context.Context, string, string, map[string]int64) (Project, error)
	UpdateProject(ctx context.Context, projectID, name string) (Project, error)
	DeleteProject(ctx context.Context, projectID string) error
	CreateVM(context.Context, Principal, string, VMCreateSpec) (VM, string, error)
	QueueVMAction(context.Context, Principal, string, string, string, string) (VM, string, error)
	ListVMs(context.Context, string) ([]VM, error)
	ListJobs(context.Context, string) ([]Job, error)
	GetJob(context.Context, string, string) (Job, error)
}

type Network struct {
	ID                        string    `json:"id"`
	ProjectID                 string    `json:"project_id"`
	ZoneID                    string    `json:"zone_id"`
	OfferingID                string    `json:"offering_id,omitempty"`
	VPCID                     string    `json:"vpc_id,omitempty"`
	Name                      string    `json:"name"`
	Topology                  string    `json:"topology"`
	IPv4Enabled               bool      `json:"ipv4_enabled"`
	IPv6Enabled               bool      `json:"ipv6_enabled"`
	DHCP4Enabled              bool      `json:"dhcp4_enabled"`
	DHCP6Enabled              bool      `json:"dhcp6_enabled"`
	RAEnabled                 bool      `json:"ra_enabled"`
	IPv4CIDR                  string    `json:"ipv4_cidr,omitempty"`
	IPv4Gateway               string    `json:"ipv4_gateway,omitempty"`
	IPv6Prefix                string    `json:"ipv6_prefix,omitempty"`
	IPv6Gateway               string    `json:"ipv6_gateway,omitempty"`
	ProviderNetworkID         string    `json:"provider_network_id,omitempty"`
	ExternalProviderNetworkID string    `json:"external_provider_network_id,omitempty"`
	SNATIP                    string    `json:"snat_ip,omitempty"`
	State                     string    `json:"state"`
	DesiredGeneration         int64     `json:"desired_generation"`
	CreatedAt                 time.Time `json:"created_at"`
}

type NetworkSpec struct {
	ProjectID                 string
	ZoneID                    string
	OfferingID                string
	VPCID                     string
	Name                      string
	Topology                  string
	DHCP4Enabled              *bool
	DHCP6Enabled              *bool
	RAEnabled                 *bool
	IPv4CIDR                  string
	IPv4Gateway               string
	IPv6Prefix                string
	IPv6Gateway               string
	ProviderNetworkID         string
	ExternalProviderNetworkID string
}

type NetworkCatalog interface {
	ListNetworks(context.Context, string) ([]Network, error)
	CreateNetwork(context.Context, NetworkSpec) (Network, error)
	DeleteNetwork(context.Context, string, string) (Network, error)
}

type Port struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	NetworkID   string    `json:"network_id"`
	OwnerType   string    `json:"owner_type"`
	OwnerID     string    `json:"owner_id"`
	MAC         string    `json:"mac_address"`
	IPAddresses []string  `json:"ip_addresses,omitempty"`
	FloatingIP  string    `json:"floating_ip,omitempty"`
	State       string    `json:"state"`
	Generation  int64     `json:"desired_generation"`
	CreatedAt   time.Time `json:"created_at"`
}

type PortSpec struct {
	ProjectID string
	NetworkID string
	OwnerType string
	OwnerID   string
	MAC       string
}

type IPAllocation struct {
	NetworkID string    `json:"network_id"`
	ProjectID string    `json:"project_id"`
	PortID    string    `json:"port_id"`
	Address   string    `json:"address"`
	Type      string    `json:"allocation_type"`
	CreatedAt time.Time `json:"created_at"`
}

type NetworkPorts interface {
	ListPorts(context.Context, string, string) ([]Port, error)
	CreatePort(context.Context, PortSpec) (Port, error)
	AllocateIP(context.Context, string, string, string, string) (IPAllocation, error)
}

type Job struct {
	ID              string     `json:"id"`
	ProjectID       string     `json:"project_id"`
	ResourceType    string     `json:"resource_type"`
	ResourceID      string     `json:"resource_id"`
	Action          string     `json:"action"`
	Status          string     `json:"status"`
	Attempts        int        `json:"attempts"`
	MaxAttempts     int        `json:"max_attempts"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	RetryAt         *time.Time `json:"retry_at,omitempty"`
	FailureCategory string     `json:"failure_category,omitempty"`
	FailureReason   string     `json:"failure_reason,omitempty"`
}

type VMDataDiskSpec struct {
	Name          string `json:"name,omitempty"`
	SizeBytes     int64  `json:"size_bytes"`
	Format        string `json:"format,omitempty"`
	StoragePoolID string `json:"storage_pool_id,omitempty"`
}

type VMCreateSpec struct {
	Name                 string
	TemplateID           string
	ISOID                string
	OfferingID           string
	RootDiskBytes        int64
	DataDisks            []VMDataDiskSpec
	NetworkID            string
	AdditionalNetworkIDs []string
	PCIDeviceIDs         []string
	StoragePoolID        string
	Firmware             string
	TPMEnabled           *bool
	CloudInitUserData    string
	SSHKeyIDs            []string
	IdempotencyKey       string
}

type VMResizeSpec struct {
	OfferingID string
}

type VMNICAttachSpec struct {
	NetworkID string
}

type VMDay2Store interface {
	ResizeVM(ctx context.Context, actor Principal, projectID, vmID string, spec VMResizeSpec) (VM, error)
	ListVMNICs(ctx context.Context, projectID, vmID string) ([]Port, error)
	AttachVMNIC(ctx context.Context, actor Principal, projectID, vmID string, spec VMNICAttachSpec) (Port, error)
	DetachVMNIC(ctx context.Context, actor Principal, projectID, vmID, portID string) error
}

type VM struct {
	ID                     string    `json:"id"`
	ProjectID              string    `json:"project_id"`
	Name                   string    `json:"name"`
	TemplateID             string    `json:"template_id,omitempty"`
	ISOID                  string    `json:"iso_id,omitempty"`
	OfferingID             string    `json:"offering_id"`
	Runtime                string    `json:"runtime"`
	Firmware               string    `json:"firmware,omitempty"`
	TPMEnabled             bool      `json:"tpm_enabled,omitempty"`
	State                  string    `json:"state"`
	CPUs                   int       `json:"cpus"`
	MemoryBytes            int64     `json:"memory_bytes"`
	RootDiskBytes          int64     `json:"root_disk_bytes"`
	HostID                 string    `json:"host_id,omitempty"`
	StoragePoolID          string    `json:"storage_pool_id,omitempty"`
	PreferredStoragePoolID string    `json:"preferred_storage_pool_id,omitempty"`
	RootDiskID             string    `json:"root_disk_id,omitempty"`
	CPUPercent             *float64  `json:"cpu_percent,omitempty"`
	MemoryUsedBytes        *int64    `json:"memory_used_bytes,omitempty"`
	IPAddresses            []string  `json:"ip_addresses,omitempty"`
	FloatingIPs            []string  `json:"floating_ips,omitempty"`
	K3sClusterID           string    `json:"k3s_cluster_id,omitempty"`
	K3sClusterName         string    `json:"k3s_cluster_name,omitempty"`
	DesiredGeneration      int64     `json:"desired_generation"`
	ObservedGeneration     int64     `json:"observed_generation"`
	CreatedAt              time.Time `json:"created_at"`
}

type HostVMVolume struct {
	VolumeID      string `json:"volume_id"`
	Name          string `json:"name"`
	DeviceName    string `json:"device_name"`
	SizeBytes     int64  `json:"size_bytes"`
	Format        string `json:"format"`
	StoragePoolID string `json:"storage_pool_id"`
	PoolPath      string `json:"pool_path"`
}

type HostVMInterface struct {
	PortID     string `json:"port_id"`
	MACAddress string `json:"mac_address"`
	Bridge     string `json:"bridge"`
	OVNPort    string `json:"ovn_port"`
}

type HostVMCloudInit struct {
	InstanceID    string `json:"instance_id"`
	Hostname      string `json:"hostname"`
	UserData      string `json:"user_data,omitempty"`
	NetworkConfig string `json:"network_config,omitempty"`
}

type HostVMTask struct {
	JobID          string            `json:"job_id"`
	Action         string            `json:"action"`
	ProjectID      string            `json:"project_id,omitempty"`
	VMID           string            `json:"vm_id"`
	VMName         string            `json:"vm_name"`
	Runtime        string            `json:"runtime,omitempty"`
	Architecture   string            `json:"architecture"`
	Firmware       string            `json:"firmware,omitempty"`
	TPMEnabled     bool              `json:"tpm_enabled,omitempty"`
	CPUs           int               `json:"cpus"`
	MemoryBytes    int64             `json:"memory_bytes"`
	RootDiskBytes  int64             `json:"root_disk_bytes"`
	DiskID         string            `json:"disk_id"`
	StoragePoolID  string            `json:"storage_pool_id"`
	PoolPath       string            `json:"pool_path"`
	TemplateID     string            `json:"template_id,omitempty"`
	TemplateFormat string            `json:"template_format,omitempty"`
	RawSizeBytes   int64             `json:"raw_size_bytes,omitempty"`
	RawSHA256      string            `json:"raw_sha256,omitempty"`
	KernelVersion    string            `json:"kernel_version,omitempty"`
	KernelSHA256     string            `json:"kernel_sha256,omitempty"`
	BootISOID        string            `json:"boot_iso_id,omitempty"`
	BootISOSHA256    string            `json:"boot_iso_sha256,omitempty"`
	BootISOSizeBytes int64             `json:"boot_iso_size_bytes,omitempty"`
	BootFromISO      bool              `json:"boot_from_iso,omitempty"`
	Interfaces       []HostVMInterface `json:"interfaces,omitempty"`
	DataVolumes      []HostVMVolume    `json:"data_volumes,omitempty"`
	PCIDevices       []HostVMPCIDevice `json:"pci_devices,omitempty"`
	CloudInit      *HostVMCloudInit  `json:"cloud_init,omitempty"`
	MMDSJSON       string            `json:"mmds_json,omitempty"`
	BootArgs       string            `json:"boot_args,omitempty"`
	FencingToken   int64             `json:"fencing_token"`
	VMGeneration   int64             `json:"vm_generation"`
	DiskGeneration         int64             `json:"disk_generation,omitempty"`
	DiskHostID             string            `json:"disk_host_id,omitempty"`
	LeaseSeconds           int               `json:"lease_seconds"`
	MigrationTargetHostID  string            `json:"migration_target_host_id,omitempty"`
	MigrationTargetAddress string            `json:"migration_target_address,omitempty"`
	MigrationLive          bool              `json:"migration_live,omitempty"`
	Storage                *HostStorageTask  `json:"storage,omitempty"`
}

type HostStorageDisk struct {
	Kind          string `json:"kind"`
	DiskID        string `json:"disk_id,omitempty"`
	VolumeID      string `json:"volume_id,omitempty"`
	DeviceName    string `json:"device_name,omitempty"`
	Format        string `json:"format"`
	SizeBytes     int64  `json:"size_bytes"`
	StoragePoolID string `json:"storage_pool_id"`
	PoolPath      string `json:"pool_path"`
}

type HostStorageTask struct {
	Kind             string            `json:"kind"`
	ProjectID        string            `json:"project_id"`
	SourceVMID       string            `json:"source_vm_id,omitempty"`
	VMID             string            `json:"vm_id,omitempty"`
	VMName           string            `json:"vm_name,omitempty"`
	Runtime          string            `json:"runtime,omitempty"`
	VolumeID         string            `json:"volume_id,omitempty"`
	DeviceName       string            `json:"device_name,omitempty"`
	Format           string            `json:"format,omitempty"`
	SizeBytes        int64             `json:"size_bytes,omitempty"`
	StoragePoolID    string            `json:"storage_pool_id,omitempty"`
	PoolPath         string            `json:"pool_path,omitempty"`
	SnapshotID       string            `json:"snapshot_id,omitempty"`
	SourceSnapshotID string            `json:"source_snapshot_id,omitempty"`
	SnapshotFormat   string            `json:"snapshot_format,omitempty"`
	TemplateID       string            `json:"template_id,omitempty"`
	RootDiskID       string            `json:"root_disk_id,omitempty"`
	Quiesce          bool              `json:"quiesce,omitempty"`
	PauseVM          bool              `json:"pause_vm,omitempty"`
	WasRunning       bool                    `json:"was_running,omitempty"`
	Disks            []HostStorageDisk       `json:"disks,omitempty"`
	TargetDisks      []HostStorageDisk       `json:"target_disks,omitempty"`
	Interfaces       []HostVMInterface       `json:"interfaces,omitempty"`
	BackupID         string                  `json:"backup_id,omitempty"`
	BackupTargetID   string                  `json:"backup_target_id,omitempty"`
	BackupSourceType string                  `json:"backup_source_type,omitempty"`
	BackupObjectKey  string                  `json:"backup_object_key,omitempty"`
	BackupSHA256     string                  `json:"backup_sha256,omitempty"`
	BackupTarget     *HostBackupTargetConfig `json:"backup_target,omitempty"`
}

// HostBackupTargetConfig carries decrypted target settings over verified mTLS
// when a host agent claims a backup task. It is never persisted in jobs.request.
type HostBackupTargetConfig struct {
	Kind                 string `json:"kind"`
	S3Endpoint           string `json:"s3_endpoint,omitempty"`
	S3Region             string `json:"s3_region,omitempty"`
	S3Bucket             string `json:"s3_bucket,omitempty"`
	S3Prefix             string `json:"s3_prefix,omitempty"`
	S3AccessKeyID        string `json:"s3_access_key_id,omitempty"`
	S3SecretAccessKey    string `json:"s3_secret_access_key,omitempty"`
	S3ForcePathStyle     bool   `json:"s3_force_path_style"`
	S3InsecureSkipVerify bool   `json:"s3_insecure_skip_verify"`
	S3CACertPEM          string `json:"s3_ca_cert_pem,omitempty"`
	NFSServer            string `json:"nfs_server,omitempty"`
	NFSExportPath        string `json:"nfs_export_path,omitempty"`
	NFSMountOptions      string `json:"nfs_mount_options,omitempty"`
	NFSLocalPath         string `json:"nfs_local_path,omitempty"`
}

// HostBackupResult reports size, digest, and optional manifest returned by the
// host agent when a backup_create task finishes.
type HostBackupResult struct {
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

type HostTasks interface {
	VerifyHostCertificate(context.Context, string, []byte) error
	HostCanDownloadTemplate(context.Context, string, []byte, string) error
	ClaimHostVMTask(context.Context, string, []byte, time.Duration) (HostVMTask, bool, error)
	RenewHostVMTask(context.Context, string, []byte, string, int64, time.Duration) error
	CompleteHostVMTask(context.Context, string, []byte, string, int64) error
	FailHostVMTask(context.Context, string, []byte, string, int64, error, time.Duration) error
}

type RawTemplateRecorder interface {
	RecordVerifiedRawTemplate(context.Context, string, int64, [32]byte, string, string) error
}

type AgentCARecord struct {
	Fingerprint    string    `json:"fingerprint"`
	CertificatePEM string    `json:"certificate_pem"`
	State          string    `json:"state"`
	NotAfter       time.Time `json:"not_after"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type AgentCABundle struct {
	ActiveFingerprint string `json:"active_fingerprint"`
	BundlePEM         string `json:"bundle_pem"`
}

type AgentCARotation interface {
	ListAgentCAs(context.Context) ([]AgentCARecord, error)
	StageAgentCA(context.Context, []byte, []byte, time.Time) (AgentCARecord, error)
	PromoteAgentCA(context.Context, []byte) (AgentCARecord, error)
	RetireAgentCA(context.Context, []byte) (AgentCARecord, error)
	TrustedAgentCABundle(context.Context) (AgentCABundle, error)
}

type K3sCluster struct {
	ID                     string     `json:"id"`
	ProjectID              string     `json:"project_id"`
	NetworkID              string     `json:"network_id"`
	StoragePoolID          string     `json:"storage_pool_id,omitempty"`
	Name                   string     `json:"name"`
	Runtime                string     `json:"runtime"`
	Architecture           string     `json:"architecture"`
	CNI                    string     `json:"cni"`
	K3sVersion             string     `json:"k3s_version"`
	TemplateID             string     `json:"template_id"`
	ControlPlaneOfferingID string     `json:"control_plane_offering_id"`
	WorkerOfferingID       string     `json:"worker_offering_id"`
	ControlPlaneCount      int        `json:"control_plane_count"`
	WorkerCount            int        `json:"worker_count"`
	AutoscaleEnabled       bool       `json:"autoscale_enabled"`
	MinWorkers             int        `json:"min_workers"`
	MaxWorkers             int        `json:"max_workers"`
	ScaleUpCPUPercent      int        `json:"scale_up_cpu_percent"`
	ScaleDownCPUPercent    int        `json:"scale_down_cpu_percent"`
	CooldownSeconds        int        `json:"cooldown_seconds"`
	LastScaledAt           *time.Time `json:"last_scaled_at,omitempty"`
	LastScaleReason        string     `json:"last_scale_reason,omitempty"`
	AutoUpgradeEnabled     bool       `json:"auto_upgrade_enabled"`
	UpgradeChannel         string     `json:"upgrade_channel"`
	LastUpgradedAt         *time.Time `json:"last_upgraded_at,omitempty"`
	AutoHealEnabled        bool       `json:"auto_heal_enabled"`
	LastHealedAt           *time.Time `json:"last_healed_at,omitempty"`
	APIEndpoint            string     `json:"api_endpoint,omitempty"`
	KubeconfigReady        bool       `json:"kubeconfig_ready"`
	State                  string     `json:"state"`
	DesiredGeneration      int64      `json:"desired_generation"`
	ObservedGeneration     int64      `json:"observed_generation"`
	LastError              string     `json:"last_error,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

type K3sNode struct {
	ID         string    `json:"id"`
	ClusterID  string    `json:"cluster_id"`
	ProjectID  string    `json:"project_id"`
	Role       string    `json:"role"`
	Ordinal    int       `json:"ordinal"`
	NodeName   string    `json:"node_name,omitempty"`
	VMID       string    `json:"vm_id,omitempty"`
	PortID     string    `json:"port_id,omitempty"`
	NodeIP     string    `json:"node_ip,omitempty"`
	K3sVersion string    `json:"k3s_version"`
	State              string     `json:"state"`
	VMState            string     `json:"vm_state,omitempty"`
	HealthState        string     `json:"health_state,omitempty"`
	HealthReason       string     `json:"health_reason,omitempty"`
	HealthCheckedAt    *time.Time `json:"health_checked_at,omitempty"`
	NodePoolID         string     `json:"node_pool_id,omitempty"`
	NodePoolName       string     `json:"node_pool_name,omitempty"`
	ReplaceRequestedAt *time.Time `json:"replace_requested_at,omitempty"`
	ReplaceReason      string     `json:"replace_reason,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type K3sClusterCreateSpec struct {
	ProjectID              string
	NetworkID              string
	StoragePoolID          string
	Name                   string
	Runtime                string
	Architecture           string
	CNI                    string
	K3sVersion             string
	TemplateID             string
	ControlPlaneOfferingID string
	WorkerOfferingID       string
	ControlPlaneCount      int
	WorkerCount            int
	AutoscaleEnabled       bool
	MinWorkers             *int
	MaxWorkers             *int
	ScaleUpCPUPercent      *int
	ScaleDownCPUPercent    *int
	CooldownSeconds        *int
	AutoUpgradeEnabled     bool
	UpgradeChannel         string
	AutoHealEnabled        bool
	SSHAuthorizedKeys      []string
	SSHKeyIDs              []string
}

type K3sClusterScaleSpec struct {
	ControlPlaneCount   *int
	WorkerCount         *int
	K3sVersion          string
	TemplateID          string
	AutoscaleEnabled    *bool
	MinWorkers          *int
	MaxWorkers          *int
	ScaleUpCPUPercent   *int
	ScaleDownCPUPercent *int
	CooldownSeconds     *int
	AutoUpgradeEnabled  *bool
	UpgradeChannel      string
	AutoHealEnabled     *bool
}

type K3sNodeReplacer interface {
	ReplaceK3sNode(ctx context.Context, actor Principal, projectID, clusterID, nodeID, reason string) (K3sNode, error)
}

type K3sNodeTaint struct {
	Key    string `json:"key"`
	Value  string `json:"value,omitempty"`
	Effect string `json:"effect"`
}

type K3sNodePool struct {
	ID               string            `json:"id"`
	ClusterID        string            `json:"cluster_id"`
	ProjectID        string            `json:"project_id"`
	Name             string            `json:"name"`
	OfferingID       string            `json:"offering_id"`
	Architecture     string            `json:"architecture"`
	TemplateID       string            `json:"template_id,omitempty"`
	StoragePoolID    string            `json:"storage_pool_id,omitempty"`
	DesiredCount     int               `json:"desired_count"`
	ReadyCount       int               `json:"ready_count"`
	AutoscaleEnabled bool              `json:"autoscale_enabled"`
	MinNodes         int               `json:"min_nodes"`
	MaxNodes         int               `json:"max_nodes"`
	LastScaledAt     *time.Time        `json:"last_scaled_at,omitempty"`
	LastScaleReason  string            `json:"last_scale_reason,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
	Taints           []K3sNodeTaint    `json:"taints,omitempty"`
	State            string            `json:"state"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

type K3sNodePoolCreateSpec struct {
	Name             string
	OfferingID       string
	Architecture     string
	TemplateID       string
	StoragePoolID    string
	DesiredCount     int
	AutoscaleEnabled bool
	MinNodes         *int
	MaxNodes         *int
	Labels           map[string]string
	Taints           []K3sNodeTaint
}

type K3sNodePoolUpdateSpec struct {
	DesiredCount     *int
	AutoscaleEnabled *bool
	MinNodes         *int
	MaxNodes         *int
	Labels           map[string]string
	LabelsSet        bool
	Taints           []K3sNodeTaint
	TaintsSet        bool
}

type K3sNodePools interface {
	ListK3sNodePools(ctx context.Context, projectID, clusterID string) ([]K3sNodePool, error)
	GetK3sNodePool(ctx context.Context, projectID, clusterID, poolID string) (K3sNodePool, error)
	CreateK3sNodePool(ctx context.Context, actor Principal, projectID, clusterID string, spec K3sNodePoolCreateSpec) (K3sNodePool, error)
	UpdateK3sNodePool(ctx context.Context, actor Principal, projectID, clusterID, poolID string, spec K3sNodePoolUpdateSpec) (K3sNodePool, error)
	DeleteK3sNodePool(ctx context.Context, actor Principal, projectID, clusterID, poolID string) (K3sNodePool, error)
}

type K3sClusters interface {
	ListK3sClusters(context.Context, string) ([]K3sCluster, error)
	GetK3sCluster(context.Context, string, string) (K3sCluster, error)
	CreateK3sCluster(context.Context, Principal, K3sClusterCreateSpec) (K3sCluster, string, error)
	ScaleOrUpgradeK3sCluster(context.Context, Principal, string, string, K3sClusterScaleSpec) (K3sCluster, error)
	DeleteK3sCluster(context.Context, Principal, string, string) (K3sCluster, error)
	ListK3sNodes(context.Context, string, string) ([]K3sNode, error)
	RecordK3sKubeconfig(context.Context, string, string, string) error
	GetK3sKubeconfig(context.Context, string, string) (string, error)
}

type K3sEtcdSnapshotMember struct {
	NodeID       string `json:"node_id"`
	VMID         string `json:"vm_id"`
	VMSnapshotID string `json:"vm_snapshot_id"`
	Ordinal      int    `json:"ordinal"`
}

type K3sEtcdSnapshot struct {
	ID                string                  `json:"id"`
	ClusterID         string                  `json:"cluster_id"`
	ProjectID         string                  `json:"project_id"`
	Name              string                  `json:"name"`
	Description       string                  `json:"description,omitempty"`
	K3sVersion        string                  `json:"k3s_version"`
	ControlPlaneCount int                     `json:"control_plane_count"`
	VMSnapshots       []K3sEtcdSnapshotMember `json:"vm_snapshots"`
	SizeBytes         int64                   `json:"size_bytes"`
	State             string                  `json:"state"`
	LastError         string                  `json:"last_error,omitempty"`
	CreatedBySubject  string                  `json:"created_by_subject,omitempty"`
	CreatedAt         time.Time               `json:"created_at"`
	UpdatedAt         time.Time               `json:"updated_at"`
}

type K3sEtcdSnapshotCreateSpec struct {
	Name        string
	Description string
}

type K3sEtcdSnapshots interface {
	ListK3sEtcdSnapshots(ctx context.Context, projectID, clusterID string) ([]K3sEtcdSnapshot, error)
	CreateK3sEtcdSnapshot(ctx context.Context, actor Principal, projectID, clusterID string, spec K3sEtcdSnapshotCreateSpec) (K3sEtcdSnapshot, error)
	RestoreK3sEtcdSnapshot(ctx context.Context, actor Principal, projectID, clusterID, snapshotID string) (K3sEtcdSnapshot, error)
	DeleteK3sEtcdSnapshot(ctx context.Context, actor Principal, projectID, clusterID, snapshotID string) error
}

type K3sLoadBalancers interface {
	ListK3sLoadBalancers(ctx context.Context, projectID, clusterID string) ([]LoadBalancer, error)
	SyncK3sClusterLoadBalancerPort(ctx context.Context, clusterID, serviceNamespace, serviceName, portName, protocol string, vipPort int, backends []LoadBalancerBackend) (LoadBalancer, error)
	PruneK3sClusterLoadBalancers(ctx context.Context, clusterID string, keepIDs []string) error
}

type SecurityGroup struct {
	ID                 string              `json:"id"`
	ProjectID          string              `json:"project_id"`
	Name               string              `json:"name"`
	Description        string              `json:"description,omitempty"`
	State              string              `json:"state"`
	DesiredGeneration  int64               `json:"desired_generation"`
	ObservedGeneration int64               `json:"observed_generation"`
	Rules              []SecurityGroupRule `json:"rules,omitempty"`
	PortIDs            []string            `json:"port_ids,omitempty"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
}

type SecurityGroupRule struct {
	ID              string    `json:"id"`
	ProjectID       string    `json:"project_id"`
	SecurityGroupID string    `json:"security_group_id"`
	Direction       string    `json:"direction"`
	Priority        int       `json:"priority"`
	Action          string    `json:"action"`
	Protocol        string    `json:"protocol"`
	RemoteCIDR      string    `json:"remote_cidr"`
	PortStart       *int      `json:"port_start,omitempty"`
	PortEnd         *int      `json:"port_end,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

type SecurityGroupSpec struct {
	ProjectID   string
	Name        string
	Description string
}

type SecurityGroupRuleSpec struct {
	ProjectID       string
	SecurityGroupID string
	Direction       string
	Priority        int
	Action          string
	Protocol        string
	RemoteCIDR      string
	PortStart       *int
	PortEnd         *int
}

type SecurityGroups interface {
	ListSecurityGroups(context.Context, string) ([]SecurityGroup, error)
	GetSecurityGroup(context.Context, string, string) (SecurityGroup, error)
	CreateSecurityGroup(context.Context, SecurityGroupSpec) (SecurityGroup, error)
	DeleteSecurityGroup(context.Context, string, string) (SecurityGroup, error)
	AddSecurityGroupRule(context.Context, SecurityGroupRuleSpec) (SecurityGroupRule, error)
	DeleteSecurityGroupRule(context.Context, string, string, string) error
	AttachPortSecurityGroup(context.Context, string, string, string) error
	DetachPortSecurityGroup(context.Context, string, string, string) error
}

type FloatingIP struct {
	ID                 string    `json:"id"`
	ProjectID          string    `json:"project_id"`
	ZoneID             string    `json:"zone_id"`
	ProviderNetworkID  string    `json:"provider_network_id"`
	NetworkID          string    `json:"network_id,omitempty"`
	Address            string    `json:"address"`
	PortID             string    `json:"port_id,omitempty"`
	FixedIP            string    `json:"fixed_ip,omitempty"`
	State              string    `json:"state"`
	DesiredGeneration  int64     `json:"desired_generation"`
	ObservedGeneration int64     `json:"observed_generation"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type FloatingIPCreateSpec struct {
	ProjectID         string
	ZoneID            string
	ProviderNetworkID string
	Address           string
	PortID            string
}

type FloatingIPs interface {
	ListFloatingIPs(context.Context, string) ([]FloatingIP, error)
	CreateFloatingIP(context.Context, FloatingIPCreateSpec) (FloatingIP, error)
	AssociateFloatingIP(context.Context, string, string, string) (FloatingIP, error)
	DisassociateFloatingIP(context.Context, string, string) (FloatingIP, error)
	DeleteFloatingIP(context.Context, string, string) (FloatingIP, error)
}

type ProjectCatalog interface {
	ListProjectTemplates(context.Context, string) ([]Template, error)
	CreateProjectTemplate(context.Context, TemplateSpec) (Template, error)
	TemplateOwnedByProject(context.Context, string, string) (bool, error)
	ListProjectVMOfferings(context.Context, string) ([]VMOffering, error)
	CreateProjectVMOffering(context.Context, VMOfferingSpec) (VMOffering, error)
	ListProjectNetworkOfferings(context.Context, string) ([]NetworkOffering, error)
	CreateProjectNetworkOffering(context.Context, NetworkOfferingSpec) (NetworkOffering, error)
}

type VPC struct {
	ID                        string    `json:"id"`
	ProjectID                 string    `json:"project_id"`
	ZoneID                    string    `json:"zone_id"`
	Name                      string    `json:"name"`
	CIDR                      string    `json:"cidr"`
	ExternalProviderNetworkID string    `json:"external_provider_network_id,omitempty"`
	SNATIP                    string    `json:"snat_ip,omitempty"`
	State                     string    `json:"state"`
	DesiredGeneration         int64     `json:"desired_generation"`
	ObservedGeneration        int64     `json:"observed_generation"`
	CreatedAt                 time.Time `json:"created_at"`
	UpdatedAt                 time.Time `json:"updated_at"`
}

type VPCSpec struct {
	ProjectID                 string
	ZoneID                    string
	Name                      string
	CIDR                      string
	ExternalProviderNetworkID string
}

type VPCRoute struct {
	ID              string    `json:"id"`
	VPCID           string    `json:"vpc_id"`
	ProjectID       string    `json:"project_id"`
	DestinationCIDR string    `json:"destination_cidr"`
	NextHop         string    `json:"next_hop"`
	CreatedAt       time.Time `json:"created_at"`
}

type VPCRouteSpec struct {
	ProjectID       string
	VPCID           string
	DestinationCIDR string
	NextHop         string
}

type VPCPeering struct {
	ID                 string    `json:"id"`
	ProjectID          string    `json:"project_id"`
	ZoneID             string    `json:"zone_id"`
	Name               string    `json:"name"`
	VPCAID             string    `json:"vpc_a_id"`
	VPCBID             string    `json:"vpc_b_id"`
	TransitCIDR        string    `json:"transit_cidr"`
	State              string    `json:"state"`
	DesiredGeneration  int64     `json:"desired_generation"`
	ObservedGeneration int64     `json:"observed_generation"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type VPCPeeringSpec struct {
	ProjectID string
	ZoneID    string
	Name      string
	VPCAID    string
	VPCBID    string
}

type LoadBalancerBackend struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type LoadBalancer struct {
	ID                  string                `json:"id"`
	ProjectID           string                `json:"project_id"`
	ZoneID              string                `json:"zone_id"`
	VPCID               string                `json:"vpc_id,omitempty"`
	NetworkID           string                `json:"network_id,omitempty"`
	K3sClusterID        string                `json:"k3s_cluster_id,omitempty"`
	K3sServiceNamespace string                `json:"k3s_service_namespace,omitempty"`
	K3sServiceName      string                `json:"k3s_service_name,omitempty"`
	K3sPortName         string                `json:"k3s_port_name,omitempty"`
	Name                string                `json:"name"`
	VIP                 string                `json:"vip"`
	Protocol            string                `json:"protocol"`
	VIPPort             int                   `json:"vip_port"`
	Backends            []LoadBalancerBackend `json:"backends"`
	State               string                `json:"state"`
	OVNError            string                `json:"ovn_error,omitempty"`
	DesiredGeneration   int64                 `json:"desired_generation"`
	ObservedGeneration  int64                 `json:"observed_generation"`
	CreatedAt           time.Time             `json:"created_at"`
	UpdatedAt           time.Time             `json:"updated_at"`
}

type LoadBalancerSpec struct {
	ProjectID string
	VPCID     string
	Name      string
	VIP       string
	Protocol  string
	VIPPort   int
	Backends  []LoadBalancerBackend
}

type VPCDNSRecord struct {
	ID          string    `json:"id"`
	VPCID       string    `json:"vpc_id"`
	ProjectID   string    `json:"project_id"`
	Hostname    string    `json:"hostname"`
	IPAddresses []string  `json:"ip_addresses"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type VPCDNSRecordSpec struct {
	ProjectID   string
	VPCID       string
	Hostname    string
	IPAddresses []string
}

type AutoDNSRecord struct {
	Hostname    string   `json:"hostname"`
	IPAddresses []string `json:"ip_addresses"`
	SourceType  string   `json:"source_type"`
	SourceID    string   `json:"source_id"`
	SourceName  string   `json:"source_name"`
	Overridden  bool     `json:"overridden"`
}

type VPCDetail struct {
	VPC           VPC            `json:"vpc"`
	Subnets       []Network      `json:"subnets"`
	Routes        []VPCRoute     `json:"routes"`
	Peerings      []VPCPeering   `json:"peerings"`
	LoadBalancers []LoadBalancer `json:"load_balancers"`
	DNSRecords    []VPCDNSRecord `json:"dns_records,omitempty"`
}

type VPCDNS interface {
	ListVPCDNSRecords(ctx context.Context, projectID, vpcID string) ([]VPCDNSRecord, []AutoDNSRecord, error)
	CreateVPCDNSRecord(ctx context.Context, spec VPCDNSRecordSpec) (VPCDNSRecord, error)
	DeleteVPCDNSRecord(ctx context.Context, projectID, vpcID, recordID string) error
}

type VPCs interface {
	ListVPCs(context.Context, string) ([]VPC, error)
	GetVPC(context.Context, string, string) (VPCDetail, error)
	CreateVPC(context.Context, VPCSpec) (VPC, error)
	UpdateVPC(ctx context.Context, projectID, vpcID, name string) (VPC, error)
	DeleteVPC(context.Context, string, string) (VPC, error)
	AddVPCRoute(context.Context, VPCRouteSpec) (VPCRoute, error)
	DeleteVPCRoute(context.Context, string, string, string) error
	ListVPCPeerings(context.Context, string) ([]VPCPeering, error)
	CreateVPCPeering(context.Context, VPCPeeringSpec) (VPCPeering, error)
	DeleteVPCPeering(context.Context, string, string) (VPCPeering, error)
	ListLoadBalancers(context.Context, string) ([]LoadBalancer, error)
	CreateLoadBalancer(context.Context, LoadBalancerSpec) (LoadBalancer, error)
	UpdateLoadBalancerBackends(context.Context, string, string, []LoadBalancerBackend) (LoadBalancer, error)
	DeleteLoadBalancer(context.Context, string, string) (LoadBalancer, error)
}

type QuotaUsage struct {
	Resource string `json:"resource"`
	Used     int64  `json:"used"`
	Limit    *int64 `json:"limit,omitempty"`
}

type SSHKey struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	Name        string    `json:"name"`
	PublicKey   string    `json:"public_key"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"created_at"`
}

type SSHKeySpec struct {
	ProjectID string
	Name      string
	PublicKey string
}

type Invite struct {
	ID                string    `json:"id"`
	Scope             string    `json:"scope"`
	AccountID         string    `json:"account_id,omitempty"`
	ProjectID         string    `json:"project_id,omitempty"`
	Email             string    `json:"email"`
	Role              string    `json:"role"`
	State             string    `json:"state"`
	ExpiresAt         time.Time `json:"expires_at"`
	InvitedBySubject  string    `json:"invited_by_subject"`
	AcceptedBySubject string    `json:"accepted_by_subject,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type InviteSpec struct {
	Scope          string
	ScopeID        string
	Email          string
	Role           string
	ExpiresInHours int
}

type PlatformExtras interface {
	GetProjectQuotas(context.Context, string) ([]QuotaUsage, error)
	ListSSHKeys(context.Context, string) ([]SSHKey, error)
	CreateSSHKey(context.Context, SSHKeySpec) (SSHKey, string, error)
	DeleteSSHKey(context.Context, string, string) error
	ListInvites(context.Context, string, string) ([]Invite, error)
	CreateInvite(context.Context, Principal, InviteSpec) (Invite, string, error)
	RevokeInvite(context.Context, string, string, string) error
	AcceptInvite(context.Context, Principal, string) (Invite, Member, error)
}

type Event struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id,omitempty"`
	ActorIssuer  string    `json:"actor_issuer"`
	ActorSubject string    `json:"actor_subject"`
	Category     string    `json:"category"`
	Action       string    `json:"action"`
	ResourceType string    `json:"resource_type"`
	ResourceID   string    `json:"resource_id,omitempty"`
	Level        string    `json:"level"`
	Message      string    `json:"message,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type EventSpec struct {
	ProjectID    string
	ActorIssuer  string
	ActorSubject string
	Category     string
	Action       string
	ResourceType string
	ResourceID   string
	Level        string
	Message      string
}

type Alert struct {
	ID             string    `json:"id"`
	ZoneID         string    `json:"zone_id,omitempty"`
	Severity       string    `json:"severity"`
	Category       string    `json:"category"`
	Title          string    `json:"title"`
	Message        string    `json:"message,omitempty"`
	ResourceType   string    `json:"resource_type,omitempty"`
	ResourceID     string    `json:"resource_id,omitempty"`
	State          string    `json:"state"`
	AcknowledgedBy string    `json:"acknowledged_by,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type AlertSpec struct {
	ZoneID       string
	Severity     string
	Category     string
	Title        string
	Message      string
	ResourceType string
	ResourceID   string
}

type APIKey struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	KeyPrefix     string     `json:"key_prefix"`
	Issuer        string     `json:"issuer"`
	Subject       string     `json:"subject"`
	PrincipalType string     `json:"principal_type"`
	State         string     `json:"state"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

type APIKeySpec struct {
	Name          string
	ExpiresInDays int
}

type OpsStore interface {
	ListEvents(ctx context.Context, projectID string, limit int) ([]Event, error)
	RecordEvent(ctx context.Context, spec EventSpec) error
	ListAlerts(ctx context.Context, state string) ([]Alert, error)
	CreateAlert(ctx context.Context, spec AlertSpec) (Alert, error)
	UpdateAlertState(ctx context.Context, alertID, state, actor string) (Alert, error)
	ListAPIKeys(ctx context.Context, issuer, subject string) ([]APIKey, error)
	CreateAPIKey(ctx context.Context, principal Principal, spec APIKeySpec) (APIKey, string, error)
	RevokeAPIKey(ctx context.Context, issuer, subject, keyID string) error
	AuthenticateAPIKey(ctx context.Context, rawKey string) (Principal, error)
}

type Volume struct {
	ID            string    `json:"id"`
	ProjectID     string    `json:"project_id"`
	ZoneID        string    `json:"zone_id"`
	StoragePoolID string    `json:"storage_pool_id,omitempty"`
	Name          string    `json:"name"`
	SizeBytes     int64     `json:"size_bytes"`
	Format        string    `json:"format"`
	State         string    `json:"state"`
	AttachedVMID  string    `json:"attached_vm_id,omitempty"`
	DeviceName    string    `json:"device_name,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type VolumeSpec struct {
	ProjectID        string
	ZoneID           string
	StoragePoolID    string
	SourceSnapshotID string
	Name             string
	SizeBytes        int64
	Format           string
}

type VolumeSnapshot struct {
	ID            string    `json:"id"`
	ProjectID     string    `json:"project_id"`
	VolumeID      string    `json:"volume_id"`
	PolicyID      string    `json:"policy_id,omitempty"`
	Name          string    `json:"name"`
	Description   string    `json:"description,omitempty"`
	SizeBytes     int64     `json:"size_bytes"`
	Format        string    `json:"format,omitempty"`
	HostID        string    `json:"host_id,omitempty"`
	StoragePoolID string    `json:"storage_pool_id,omitempty"`
	Error         string    `json:"error,omitempty"`
	State         string    `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
}

type VolumeSnapshotSpec struct {
	ProjectID   string
	VolumeID    string
	PolicyID    string
	Name        string
	Description string
}

type VMSnapshotDisk struct {
	Kind          string `json:"kind"`
	DiskID        string `json:"disk_id,omitempty"`
	VolumeID      string `json:"volume_id,omitempty"`
	DeviceName    string `json:"device_name,omitempty"`
	Format        string `json:"format"`
	SizeBytes     int64  `json:"size_bytes"`
	StoragePoolID string `json:"storage_pool_id"`
}

type VMSnapshot struct {
	ID            string           `json:"id"`
	ProjectID     string           `json:"project_id"`
	VMID          string           `json:"vm_id"`
	PolicyID      string           `json:"policy_id,omitempty"`
	Name          string           `json:"name"`
	Description   string           `json:"description,omitempty"`
	IncludeMemory bool             `json:"include_memory"`
	Quiesce       bool             `json:"quiesce"`
	SizeBytes     int64            `json:"size_bytes"`
	HostID        string           `json:"host_id,omitempty"`
	Disks         []VMSnapshotDisk `json:"disks,omitempty"`
	Error         string           `json:"error,omitempty"`
	State         string           `json:"state"`
	CreatedAt     time.Time        `json:"created_at"`
}

type VMSnapshotSpec struct {
	ProjectID     string
	VMID          string
	PolicyID      string
	Name          string
	Description   string
	IncludeMemory bool
	Quiesce       bool
}

type StorageStore interface {
	ListVolumes(ctx context.Context, projectID string) ([]Volume, error)
	CreateVolume(ctx context.Context, spec VolumeSpec) (Volume, error)
	AttachVolume(ctx context.Context, projectID, volumeID, vmID, deviceName string) (Volume, error)
	DetachVolume(ctx context.Context, projectID, volumeID string) (Volume, error)
	ResizeVolume(ctx context.Context, projectID, volumeID string, sizeBytes int64) (Volume, error)
	DeleteVolume(ctx context.Context, projectID, volumeID string) error

	ListVolumeSnapshots(ctx context.Context, projectID string) ([]VolumeSnapshot, error)
	CreateVolumeSnapshot(ctx context.Context, spec VolumeSnapshotSpec) (VolumeSnapshot, error)
	DeleteVolumeSnapshot(ctx context.Context, projectID, snapshotID string) error

	ListVMSnapshots(ctx context.Context, projectID string) ([]VMSnapshot, error)
	CreateVMSnapshot(ctx context.Context, spec VMSnapshotSpec) (VMSnapshot, error)
	RevertVMSnapshot(ctx context.Context, projectID, snapshotID string) (VMSnapshot, error)
	DeleteVMSnapshot(ctx context.Context, projectID, snapshotID string) error
}

type InstanceGroup struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	VMIDs       []string  `json:"vm_ids"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type InstanceGroupSpec struct {
	ProjectID   string
	Name        string
	Description string
}

type AffinityGroup struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Description string    `json:"description,omitempty"`
	VMIDs       []string  `json:"vm_ids"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AffinityGroupSpec struct {
	ProjectID   string
	Name        string
	Type        string
	Description string
}

type AutoScaleGroup struct {
	ID                  string     `json:"id"`
	ProjectID           string     `json:"project_id"`
	Name                string     `json:"name"`
	TemplateID          string     `json:"template_id"`
	OfferingID          string     `json:"offering_id"`
	NetworkID           string     `json:"network_id,omitempty"`
	StoragePoolID       string     `json:"storage_pool_id,omitempty"`
	MinMembers          int        `json:"min_members"`
	MaxMembers          int        `json:"max_members"`
	DesiredMembers      int        `json:"desired_members"`
	CurrentMembers      int        `json:"current_members"`
	VMIDs               []string   `json:"vm_ids"`
	CooldownSeconds     int        `json:"cooldown_seconds"`
	ScaleUpCPUPercent   int        `json:"scale_up_cpu_percent"`
	ScaleDownCPUPercent int        `json:"scale_down_cpu_percent"`
	LastAvgCPUPercent   *float64   `json:"last_avg_cpu_percent,omitempty"`
	LastScaledAt        *time.Time `json:"last_scaled_at,omitempty"`
	LastScaleAction     string     `json:"last_scale_action,omitempty"`
	State               string     `json:"state"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

type AutoScaleGroupSpec struct {
	ProjectID           string
	Name                string
	TemplateID          string
	OfferingID          string
	NetworkID           string
	StoragePoolID       string
	MinMembers          int
	MaxMembers          int
	DesiredMembers      int
	CooldownSeconds     int
	ScaleUpCPUPercent   int
	ScaleDownCPUPercent int
}

type AutoScaleUpdateSpec struct {
	MinMembers     *int
	MaxMembers     *int
	DesiredMembers *int
	State          string
}

type ISO struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id,omitempty"`
	Name         string    `json:"name"`
	URL          string    `json:"url,omitempty"`
	OSType       string    `json:"os_type"`
	Architecture string    `json:"architecture,omitempty"`
	Firmware     string    `json:"firmware,omitempty"`
	TPMEnabled   bool      `json:"tpm_enabled,omitempty"`
	Bootable     bool      `json:"bootable"`
	SizeBytes    int64     `json:"size_bytes"`
	RawSHA256    string    `json:"raw_sha256,omitempty"`
	Stored       bool      `json:"stored,omitempty"`
	Importing    bool      `json:"importing,omitempty"`
	ImportError  string    `json:"import_error,omitempty"`
	SourceURL    string    `json:"-"`
	SourceSHA256 string    `json:"-"`
	State        string    `json:"state"`
	AttachedVMID string    `json:"attached_vm_id,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (i ISO) MarshalJSON() ([]byte, error) {
	type isoAlias ISO
	out := isoAlias(i)
	out.Importing = i.State == "preparing" && (i.Importing || strings.TrimSpace(i.SourceURL) != "")
	out.Stored = i.Stored || strings.TrimSpace(i.RawSHA256) != ""
	return json.Marshal(out)
}

type ISOSpec struct {
	ProjectID     string
	Name          string
	URL           string
	SourceURL     string
	SourceSHA256  string
	OSType        string
	Architecture  string
	Firmware      string
	TPMEnabled    bool
	Bootable      *bool
	SizeBytes     int64
	UploadPending bool
}

type ISOImport struct {
	ISOID        string
	ProjectID    string
	SourceURL    string
	SourceSHA256 string
}

type CreateTemplateFromVMSpec struct {
	ProjectID          string
	VMID               string
	Name               string
	OSType             string
	Architecture       string
	MinimumCPUs        int
	MinimumMemoryBytes int64
	Global             bool
}

type VMCloneSpec struct {
	ProjectID         string
	SourceVMID        string
	Name              string
	OfferingID        string
	NetworkID         string
	SSHAuthorizedKeys []string
	SSHKeyIDs         []string
	IncludeVolumes    bool
	Quiesce           bool
}

type CreateTemplateFromSnapshotSpec struct {
	ProjectID          string
	SnapshotID         string
	Name               string
	OSType             string
	Architecture       string
	MinimumCPUs        int
	MinimumMemoryBytes int64
	Global             bool
}

type ComputeGroupsStore interface {
	ListInstanceGroups(ctx context.Context, projectID string) ([]InstanceGroup, error)
	CreateInstanceGroup(ctx context.Context, spec InstanceGroupSpec) (InstanceGroup, error)
	AddInstanceGroupVM(ctx context.Context, projectID, groupID, vmID string) error
	RemoveInstanceGroupVM(ctx context.Context, projectID, groupID, vmID string) error
	DeleteInstanceGroup(ctx context.Context, projectID, groupID string) error

	ListAffinityGroups(ctx context.Context, projectID string) ([]AffinityGroup, error)
	CreateAffinityGroup(ctx context.Context, spec AffinityGroupSpec) (AffinityGroup, error)
	AddAffinityGroupVM(ctx context.Context, projectID, groupID, vmID string) error
	RemoveAffinityGroupVM(ctx context.Context, projectID, groupID, vmID string) error
	DeleteAffinityGroup(ctx context.Context, projectID, groupID string) error

	ListAutoScaleGroups(ctx context.Context, projectID string) ([]AutoScaleGroup, error)
	CreateAutoScaleGroup(ctx context.Context, spec AutoScaleGroupSpec) (AutoScaleGroup, error)
	ScaleAutoScaleGroup(ctx context.Context, projectID, groupID string, spec AutoScaleUpdateSpec) (AutoScaleGroup, error)
	DeleteAutoScaleGroup(ctx context.Context, projectID, groupID string) error

	ListISOs(ctx context.Context, projectID string) ([]ISO, error)
	CreateISO(ctx context.Context, spec ISOSpec) (ISO, error)
	AttachISO(ctx context.Context, projectID, isoID, vmID string) (ISO, error)
	DetachISO(ctx context.Context, projectID, isoID string) (ISO, error)
	DeleteISO(ctx context.Context, projectID, isoID string) error
}

type PortForwardingRule struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id"`
	FloatingIPID string    `json:"floating_ip_id"`
	Name         string    `json:"name"`
	Protocol     string    `json:"protocol"`
	PublicPort   int       `json:"public_port"`
	TargetIP     string    `json:"target_ip"`
	PrivatePort  int       `json:"private_port"`
	State        string    `json:"state"`
	CreatedAt    time.Time `json:"created_at"`
}

type PortForwardingRuleSpec struct {
	ProjectID    string
	FloatingIPID string
	Name         string
	Protocol     string
	PublicPort   int
	TargetIP     string
	PrivatePort  int
}

type VPNTunnel struct {
	ID            string    `json:"id"`
	ProjectID     string    `json:"project_id"`
	VPCID         string    `json:"vpc_id"`
	Name          string    `json:"name"`
	Protocol      string    `json:"protocol"`
	PeerGatewayIP string    `json:"peer_gateway_ip"`
	PeerCIDR      string    `json:"peer_cidr"`
	IKEPolicy     string    `json:"ike_policy"`
	ESPPolicy     string    `json:"esp_policy"`
	HasPSK        bool      `json:"has_psk"`
	State         string    `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type VPNTunnelSpec struct {
	ProjectID     string
	VPCID         string
	Name          string
	Protocol      string
	PeerGatewayIP string
	PeerCIDR      string
	IKEPolicy     string
	ESPPolicy     string
	PreSharedKey  string
}

type BGPPeer struct {
	ID               string    `json:"id"`
	ProjectID        string    `json:"project_id"`
	VPCID            string    `json:"vpc_id"`
	Name             string    `json:"name"`
	LocalASN         int64     `json:"local_asn"`
	PeerASN          int64     `json:"peer_asn"`
	PeerIP           string    `json:"peer_ip"`
	HoldTimeSeconds  int       `json:"hold_time_seconds"`
	AdvertiseSubnets bool      `json:"advertise_subnets"`
	State            string    `json:"state"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type BGPPeerSpec struct {
	ProjectID        string
	VPCID            string
	Name             string
	LocalASN         int64
	PeerASN          int64
	PeerIP           string
	HoldTimeSeconds  int
	AdvertiseSubnets *bool
}

type UsageRecord struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id"`
	ResourceType string    `json:"resource_type"`
	Metric       string    `json:"metric"`
	Quantity     int64     `json:"quantity"`
	Unit         string    `json:"unit"`
	PeriodStart  time.Time `json:"period_start"`
	PeriodEnd    time.Time `json:"period_end"`
	CreatedAt    time.Time `json:"created_at"`
}

type AdvancedNetworkStore interface {
	ListPortForwardingRules(ctx context.Context, projectID string) ([]PortForwardingRule, error)
	CreatePortForwardingRule(ctx context.Context, spec PortForwardingRuleSpec) (PortForwardingRule, error)
	DeletePortForwardingRule(ctx context.Context, projectID, ruleID string) error

	ListVPNTunnels(ctx context.Context, projectID string) ([]VPNTunnel, error)
	CreateVPNTunnel(ctx context.Context, spec VPNTunnelSpec) (VPNTunnel, error)
	DeleteVPNTunnel(ctx context.Context, projectID, tunnelID string) error

	ListBGPPeers(ctx context.Context, projectID string) ([]BGPPeer, error)
	CreateBGPPeer(ctx context.Context, spec BGPPeerSpec) (BGPPeer, error)
	DeleteBGPPeer(ctx context.Context, projectID, peerID string) error

	ListUsageRecords(ctx context.Context, projectID string) ([]UsageRecord, error)
	CaptureUsageSnapshot(ctx context.Context, projectID string) ([]UsageRecord, error)
}

type OIDCProvider struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	DisplayName     string    `json:"display_name"`
	Preset          string    `json:"preset"`
	Issuer          string    `json:"issuer"`
	ClientID        string    `json:"client_id"`
	HasClientSecret bool      `json:"has_client_secret"`
	RedirectURL     string    `json:"redirect_url"`
	AuthURL         string    `json:"auth_url,omitempty"`
	TokenURL        string    `json:"token_url,omitempty"`
	JWKSURL         string    `json:"jwks_url,omitempty"`
	Scopes          []string  `json:"scopes"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type OIDCProviderSpec struct {
	Name         string
	DisplayName  string
	Preset       string
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AuthURL      string
	AuthURLSet   bool
	TokenURL     string
	TokenURLSet  bool
	JWKSURL      string
	JWKSURLSet   bool
	Scopes       []string
	Enabled      *bool
}

type OIDCDiscoveryResult struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type OIDCProviders interface {
	ListOIDCProviders(context.Context) ([]OIDCProvider, error)
	CreateOIDCProvider(context.Context, OIDCProviderSpec) (OIDCProvider, error)
	UpdateOIDCProvider(context.Context, string, OIDCProviderSpec) (OIDCProvider, error)
	DeleteOIDCProvider(context.Context, string) error
}

type includeDeletedKey struct{}

// WithIncludeDeleted returns a child context that requests deleted resources
// outside the default visibility window from list queries.
func WithIncludeDeleted(ctx context.Context, include bool) context.Context {
	return context.WithValue(ctx, includeDeletedKey{}, include)
}

// IncludeDeleted reports whether the context opted into listing all deleted resources.
func IncludeDeleted(ctx context.Context) bool {
	v, _ := ctx.Value(includeDeletedKey{}).(bool)
	return v
}

type SMTPSettings struct {
	Enabled          bool       `json:"enabled"`
	Host             string     `json:"host"`
	Port             int        `json:"port"`
	TLSMode          string     `json:"tls_mode"`
	Username         string     `json:"username"`
	HasPassword      bool       `json:"has_password"`
	FromAddress      string     `json:"from_address"`
	FromName         string     `json:"from_name"`
	NotifyInvites    bool       `json:"notify_invites"`
	NotifyAlerts     bool       `json:"notify_alerts"`
	AlertRecipients  []string   `json:"alert_recipients"`
	MinAlertSeverity string     `json:"min_alert_severity"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
}

type SMTPSettingsUpdateSpec struct {
	Enabled          bool     `json:"enabled"`
	Host             string   `json:"host"`
	Port             int      `json:"port"`
	TLSMode          string   `json:"tls_mode"`
	Username         string   `json:"username"`
	Password         *string  `json:"password,omitempty"`
	FromAddress      string   `json:"from_address"`
	FromName         string   `json:"from_name"`
	NotifyInvites    bool     `json:"notify_invites"`
	NotifyAlerts     bool     `json:"notify_alerts"`
	AlertRecipients  []string `json:"alert_recipients"`
	MinAlertSeverity string   `json:"min_alert_severity"`
}

type SMTPConfig struct {
	SMTPSettings
	Password string
}

type SMTPStore interface {
	GetSMTPSettings(ctx context.Context) (SMTPSettings, error)
	UpsertSMTPSettings(ctx context.Context, spec SMTPSettingsUpdateSpec) (SMTPSettings, error)
	LoadSMTPConfig(ctx context.Context) (SMTPConfig, error)
}

type VMMigration struct {
	ID           string     `json:"id"`
	ProjectID    string     `json:"project_id"`
	VMID         string     `json:"vm_id"`
	SourceHostID string     `json:"source_host_id"`
	TargetHostID string     `json:"target_host_id"`
	Mode         string     `json:"mode"`
	State        string     `json:"state"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

type VMMigrateSpec struct {
	ProjectID    string
	VMID         string
	TargetHostID string
	Mode         string // "auto", "live", "cold"
}

type VMCloneFromSnapshotSpec struct {
	ProjectID         string
	SnapshotID        string
	Name              string
	OfferingID        string
	NetworkID         string
	SSHAuthorizedKeys []string
	SSHKeyIDs         []string
}

type SnapshotPolicy struct {
	ID              string     `json:"id"`
	ProjectID       string     `json:"project_id"`
	Name            string     `json:"name"`
	TargetType      string     `json:"target_type"`
	TargetID        string     `json:"target_id"`
	IntervalMinutes int        `json:"interval_minutes"`
	RetentionCount  int        `json:"retention_count"`
	RetentionDays   int        `json:"retention_days"`
	Quiesce         bool       `json:"quiesce"`
	Enabled         bool       `json:"enabled"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	NextRunAt       time.Time  `json:"next_run_at"`
	LastError       string     `json:"last_error,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type SnapshotPolicySpec struct {
	ProjectID       string
	Name            string
	TargetType      string
	TargetID        string
	IntervalMinutes int
	RetentionCount  int
	RetentionDays   int
	Quiesce         bool
	Enabled         *bool
}

type SnapshotPolicyUpdateSpec struct {
	Name            *string
	IntervalMinutes *int
	RetentionCount  *int
	RetentionDays   *int
	Quiesce         *bool
	Enabled         *bool
}

type VMStorageMaturityStore interface {
	MigrateVM(ctx context.Context, actor Principal, spec VMMigrateSpec) (VM, VMMigration, error)
	ListVMMigrations(ctx context.Context, projectID, vmID string) ([]VMMigration, error)
	CloneVMFromSnapshot(ctx context.Context, actor Principal, spec VMCloneFromSnapshotSpec) (VM, error)
	ListSnapshotPolicies(ctx context.Context, projectID string) ([]SnapshotPolicy, error)
	CreateSnapshotPolicy(ctx context.Context, spec SnapshotPolicySpec) (SnapshotPolicy, error)
	UpdateSnapshotPolicy(ctx context.Context, projectID, policyID string, spec SnapshotPolicyUpdateSpec) (SnapshotPolicy, error)
	DeleteSnapshotPolicy(ctx context.Context, projectID, policyID string) error
	RunSnapshotPolicyNow(ctx context.Context, projectID, policyID string) (SnapshotPolicy, error)
}

type AlertWebhook struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	URL             string     `json:"url"`
	HasSecret       bool       `json:"has_secret"`
	MinSeverity     string     `json:"min_severity"`
	Categories      []string   `json:"categories"`
	Enabled         bool       `json:"enabled"`
	LastStatusCode  *int       `json:"last_status_code,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	LastDeliveredAt *time.Time `json:"last_delivered_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type AlertWebhookSpec struct {
	Name        string
	URL         string
	Secret      string
	MinSeverity string
	Categories  []string
	Enabled     *bool
}

type AlertWebhookUpdateSpec struct {
	Name        *string
	URL         *string
	Secret      *string
	MinSeverity *string
	Categories  []string
	Enabled     *bool
}

type AlertWebhookDeliveryConfig struct {
	AlertWebhook
	Secret string
}

type HostMetricSample struct {
	Name                string
	ZoneID              string
	State               string
	CPUs                int
	MemoryBytes         int64
	CPUPercent          float64
	MemoryUsedBytes     int64
	Load1m              float64
	HeartbeatAgeSeconds float64
}

type StoragePoolMetricSample struct {
	Name          string
	ZoneID        string
	State         string
	CapacityBytes int64
	ReservedBytes int64
}

type VMMetricSample struct {
	ID              string
	Name            string
	ProjectID       string
	CPUPercent      float64
	MemoryUsedBytes int64
}

type MetricsSnapshot struct {
	JobsByStatus       map[string]int
	AlertsOpenBySev    map[string]int
	HostsByState       map[string]int
	HostSamples        []HostMetricSample
	StoragePools       []StoragePoolMetricSample
	OVNNetworksByState map[string]int
	OVNLBsByState      map[string]int
	OVNSGsByState      map[string]int
	OVNPortsByState    map[string]int
	VMsByRuntimeState  map[string]int // key: runtime + "\x00" + state
	VMSamples          []VMMetricSample
	K3sByState         map[string]int
}

type ObservabilityStore interface {
	CollectMetricsSnapshot(ctx context.Context) (MetricsSnapshot, error)
	ListAlertWebhooks(ctx context.Context) ([]AlertWebhook, error)
	CreateAlertWebhook(ctx context.Context, spec AlertWebhookSpec) (AlertWebhook, error)
	UpdateAlertWebhook(ctx context.Context, id string, spec AlertWebhookUpdateSpec) (AlertWebhook, error)
	DeleteAlertWebhook(ctx context.Context, id string) error
	LoadEnabledAlertWebhooks(ctx context.Context) ([]AlertWebhookDeliveryConfig, error)
	RecordAlertWebhookDelivery(ctx context.Context, id string, statusCode int, errMsg string) error
	EnsureOpenAlert(ctx context.Context, spec AlertSpec) (Alert, bool, error)
	ResolveAlertsByKey(ctx context.Context, category, resourceType, resourceID string) error
}

type LocalUser struct {
	ID                 string     `json:"id"`
	PrincipalID        string     `json:"principal_id"`
	Username           string     `json:"username"`
	Email              string     `json:"email,omitempty"`
	DisplayName        string     `json:"display_name,omitempty"`
	State              string     `json:"state"`
	SystemRole         string     `json:"system_role,omitempty"`
	MustChangePassword bool       `json:"must_change_password"`
	FailedAttempts     int        `json:"failed_attempts"`
	LockedUntil        *time.Time `json:"locked_until,omitempty"`
	PasswordUpdatedAt  time.Time  `json:"password_updated_at"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type LocalUserCreateSpec struct {
	Username           string
	Password           string
	Email              string
	DisplayName        string
	SystemRole         string
	MustChangePassword bool
}

type LocalUserUpdateSpec struct {
	Email              *string
	DisplayName        *string
	State              *string
	SystemRole         *string
	Password           *string
	MustChangePassword *bool
	Unlock             bool
}

type LocalUsers interface {
	ListLocalUsers(ctx context.Context) ([]LocalUser, error)
	GetLocalUserBySubject(ctx context.Context, subject string) (LocalUser, error)
	CreateLocalUser(ctx context.Context, spec LocalUserCreateSpec) (LocalUser, error)
	UpdateLocalUser(ctx context.Context, userID string, spec LocalUserUpdateSpec) (LocalUser, error)
	DeleteLocalUser(ctx context.Context, userID string) error
	ChangeLocalUserPassword(ctx context.Context, username, currentPassword, newPassword string, keepSessionHash []byte) error
}

type BackupTarget struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	Description          string     `json:"description,omitempty"`
	Kind                 string     `json:"kind"`
	Enabled              bool       `json:"enabled"`
	IsDefault            bool       `json:"is_default"`
	S3Endpoint           string     `json:"s3_endpoint,omitempty"`
	S3Region             string     `json:"s3_region,omitempty"`
	S3Bucket             string     `json:"s3_bucket,omitempty"`
	S3Prefix             string     `json:"s3_prefix,omitempty"`
	S3AccessKeyID        string     `json:"s3_access_key_id,omitempty"`
	HasSecretKey         bool       `json:"has_secret_key"`
	S3ForcePathStyle     bool       `json:"s3_force_path_style"`
	S3InsecureSkipVerify bool       `json:"s3_insecure_skip_verify"`
	HasCACert            bool       `json:"has_ca_cert"`
	NFSServer            string     `json:"nfs_server,omitempty"`
	NFSExportPath        string     `json:"nfs_export_path,omitempty"`
	NFSMountOptions      string     `json:"nfs_mount_options,omitempty"`
	NFSLocalPath         string     `json:"nfs_local_path,omitempty"`
	LastTestedAt         *time.Time `json:"last_tested_at,omitempty"`
	LastTestOK           *bool      `json:"last_test_ok,omitempty"`
	LastTestMessage      string     `json:"last_test_message,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

type BackupTargetSpec struct {
	Name                 string
	Description          string
	Kind                 string
	Enabled              *bool
	IsDefault            bool
	S3Endpoint           string
	S3Region             string
	S3Bucket             string
	S3Prefix             string
	S3AccessKeyID        string
	S3SecretAccessKey    string
	S3ForcePathStyle     *bool
	S3InsecureSkipVerify bool
	S3CACertPEM          string
	NFSServer            string
	NFSExportPath        string
	NFSMountOptions      string
	NFSLocalPath         string
}

type BackupTargetUpdateSpec struct {
	Name                 *string
	Description          *string
	Enabled              *bool
	IsDefault            *bool
	S3Endpoint           *string
	S3Region             *string
	S3Bucket             *string
	S3Prefix             *string
	S3AccessKeyID        *string
	S3SecretAccessKey    *string
	S3ForcePathStyle     *bool
	S3InsecureSkipVerify *bool
	S3CACertPEM          *string
	S3CACertSet          bool
	NFSServer            *string
	NFSExportPath        *string
	NFSMountOptions      *string
	NFSLocalPath         *string
}

// BackupTargetCredentials carries decrypted target secrets for internal
// connectivity probes and backup/restore workers. Never serialize to HTTP JSON.
type BackupTargetCredentials struct {
	Target            BackupTarget
	S3SecretAccessKey string
	S3CACertPEM       string
}

type BackupTargets interface {
	ListBackupTargets(ctx context.Context) ([]BackupTarget, error)
	GetBackupTarget(ctx context.Context, targetID string) (BackupTarget, error)
	GetBackupTargetCredentials(ctx context.Context, targetID string) (BackupTargetCredentials, error)
	CreateBackupTarget(ctx context.Context, spec BackupTargetSpec) (BackupTarget, error)
	UpdateBackupTarget(ctx context.Context, targetID string, spec BackupTargetUpdateSpec) (BackupTarget, error)
	DeleteBackupTarget(ctx context.Context, targetID string) error
	RecordBackupTargetTest(ctx context.Context, targetID string, ok bool, message string) (BackupTarget, error)
}

type BackupPolicy struct {
	ID              string     `json:"id"`
	ProjectID       string     `json:"project_id"`
	Name            string     `json:"name"`
	SourceType      string     `json:"source_type"`
	SourceID        string     `json:"source_id"`
	BackupTargetID  string     `json:"backup_target_id"`
	IntervalMinutes int        `json:"interval_minutes"`
	RetentionCount  int        `json:"retention_count"`
	RetentionDays   int        `json:"retention_days"`
	Quiesce         bool       `json:"quiesce"`
	Enabled         bool       `json:"enabled"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	NextRunAt       time.Time  `json:"next_run_at"`
	LastError       string     `json:"last_error,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type BackupPolicySpec struct {
	ProjectID       string
	Name            string
	SourceType      string
	SourceID        string
	BackupTargetID  string
	IntervalMinutes int
	RetentionCount  int
	RetentionDays   int
	Quiesce         bool
	Enabled         *bool
}

type BackupPolicyUpdateSpec struct {
	Name            *string
	BackupTargetID  *string
	IntervalMinutes *int
	RetentionCount  *int
	RetentionDays   *int
	Quiesce         *bool
	Enabled         *bool
}

type Backup struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id"`
	PolicyID       string     `json:"policy_id,omitempty"`
	BackupTargetID string     `json:"backup_target_id"`
	SourceType     string     `json:"source_type"`
	SourceID       string     `json:"source_id"`
	SourceName     string     `json:"source_name,omitempty"`
	SourceZoneID   string     `json:"source_zone_id,omitempty"`
	SourceHostID   string     `json:"source_host_id,omitempty"`
	Name           string     `json:"name"`
	ObjectKey      string     `json:"object_key"`
	SizeBytes      int64      `json:"size_bytes"`
	SHA256         string     `json:"sha256,omitempty"`
	State          string     `json:"state"`
	Error          string     `json:"error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type BackupCreateSpec struct {
	ProjectID      string
	PolicyID       string
	BackupTargetID string
	SourceType     string
	SourceID       string
	Name           string
	Quiesce        bool
}

type BackupRestoreSpec struct {
	ProjectID     string
	BackupID      string
	Name          string
	ZoneID        string
	HostID        string
	StoragePoolID string
	NetworkID     string
	OfferingID    string
}

type BackupRestoreResult struct {
	Backup Backup  `json:"backup"`
	VM     *VM     `json:"vm,omitempty"`
	Volume *Volume `json:"volume,omitempty"`
	JobID  string  `json:"job_id,omitempty"`
}

type Backups interface {
	ListBackupPolicies(ctx context.Context, projectID string) ([]BackupPolicy, error)
	GetBackupPolicy(ctx context.Context, projectID, policyID string) (BackupPolicy, error)
	CreateBackupPolicy(ctx context.Context, spec BackupPolicySpec) (BackupPolicy, error)
	UpdateBackupPolicy(ctx context.Context, projectID, policyID string, spec BackupPolicyUpdateSpec) (BackupPolicy, error)
	DeleteBackupPolicy(ctx context.Context, projectID, policyID string) error
	RunBackupPolicyNow(ctx context.Context, actor Principal, projectID, policyID string) (Backup, error)
	ListBackups(ctx context.Context, projectID string) ([]Backup, error)
	GetBackup(ctx context.Context, projectID, backupID string) (Backup, error)
	CreateBackup(ctx context.Context, actor Principal, spec BackupCreateSpec) (Backup, error)
	RestoreBackup(ctx context.Context, actor Principal, spec BackupRestoreSpec) (BackupRestoreResult, error)
	DeleteBackup(ctx context.Context, actor Principal, projectID, backupID string) (Backup, error)
}

// APIIdempotencyRecord stores the request digest and optional cached response
// for an API Idempotency-Key header.
type APIIdempotencyRecord struct {
	RequestHash  []byte
	Completed    bool
	StatusCode   int
	ResponseBody []byte
}

// ValidUUID reports whether value is a canonical 36-character hexadecimal UUID string.
func ValidUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, r := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}
