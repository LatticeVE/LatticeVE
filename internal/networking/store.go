package networking

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/ovn"
)

var (
	ErrConflict                      = errors.New("network resource conflicts with existing state")
	ErrNotFound                      = errors.New("network resource not found")
	ErrInvalidSpecification          = errors.New("invalid network specification")
	ErrAddressOutsideNetwork         = errors.New("address is outside the network prefixes")
	ErrAddressReserved               = errors.New("address is reserved by the network")
	ErrAddressInUse                  = errors.New("address is already allocated")
	ErrPortDeleting                  = errors.New("port is not accepting new allocations")
	ErrCIDROverlap                   = errors.New("network CIDR overlaps an existing routed network")
	ErrOfferingUnavailable           = errors.New("network offering is unavailable or incompatible")
	ErrProviderUnavailable           = errors.New("provider network is unavailable or incompatible")
	ErrProviderAllocationUnsupported = errors.New("provider-network IP allocation is not implemented")
	ErrQuotaExceeded                 = errors.New("project public IPv4 quota exceeded")
	ErrAddressOutsideAllocationRange = errors.New("address is outside provider allocation range")
)

type NetworkSpec struct {
	ID                        string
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
	Generation                int64     `json:"desired_generation"`
	CreatedAt                 time.Time `json:"created_at"`
}

type PortSpec struct {
	ID        string
	ProjectID string
	NetworkID string
	OwnerType string
	OwnerID   string
	MAC       string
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

type Allocation struct {
	NetworkID string    `json:"network_id"`
	ProjectID string    `json:"project_id"`
	PortID    string    `json:"port_id"`
	Address   string    `json:"address"`
	Type      string    `json:"allocation_type"`
	CreatedAt time.Time `json:"created_at"`
}

type Store struct{ pool *pgxpool.Pool }

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

func (s *Store) ListNetworks(ctx context.Context, projectID string) ([]Network, error) {
	if !catalog.ValidUUID(projectID) {
		return nil, errors.New("project ID must be a UUID")
	}
	rows, err := s.pool.Query(ctx, `SELECT n.id::text, n.project_id::text, n.zone_id::text, coalesce(n.offering_id::text, ''), coalesce(n.vpc_id::text, ''), n.name,
		n.topology, n.ipv4_enabled, n.ipv6_enabled, n.dhcp4_enabled, n.dhcp6_enabled, n.ra_enabled,
		coalesce(n.ipv4_cidr::text, ''), coalesce(host(n.ipv4_gateway), ''), coalesce(n.ipv6_prefix::text, ''), coalesce(host(n.ipv6_gateway), ''),
		coalesce(b.provider_network_id::text, ''), coalesce(n.external_provider_network_id::text, ''), coalesce(host(n.snat_ip), ''), n.state, n.desired_generation, n.created_at
		FROM latticeve.networks n LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		WHERE n.project_id = $1 AND ($2::bool OR n.state <> 'deleting') ORDER BY n.name, n.id`, projectID, catalog.IncludeDeleting(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Network, 0)
	for rows.Next() {
		var item Network
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.ZoneID, &item.OfferingID, &item.VPCID, &item.Name,
			&item.Topology, &item.IPv4Enabled, &item.IPv6Enabled, &item.DHCP4Enabled, &item.DHCP6Enabled, &item.RAEnabled,
			&item.IPv4CIDR, &item.IPv4Gateway, &item.IPv6Prefix, &item.IPv6Gateway, &item.ProviderNetworkID, &item.ExternalProviderNetworkID, &item.SNATIP, &item.State, &item.Generation, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Store) CreateNetwork(ctx context.Context, spec NetworkSpec) (Network, error) {
	if !catalog.ValidUUID(spec.ID) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.ZoneID) {
		return Network{}, fmt.Errorf("%w: network, project, and zone IDs must be UUIDs", ErrInvalidSpecification)
	}
	if spec.OfferingID != "" && !catalog.ValidUUID(spec.OfferingID) {
		return Network{}, fmt.Errorf("%w: offering ID must be a UUID", ErrInvalidSpecification)
	}
	if spec.Topology != "" && spec.Topology != "routed" && spec.Topology != "l2" {
		return Network{}, fmt.Errorf("%w: topology must be routed or l2", ErrInvalidSpecification)
	}
	if spec.ProviderNetworkID != "" && !catalog.ValidUUID(spec.ProviderNetworkID) {
		return Network{}, fmt.Errorf("%w: provider network ID must be a UUID", ErrInvalidSpecification)
	}
	if spec.ExternalProviderNetworkID != "" && !catalog.ValidUUID(spec.ExternalProviderNetworkID) {
		return Network{}, fmt.Errorf("%w: external provider network ID must be a UUID", ErrInvalidSpecification)
	}
	if spec.VPCID != "" && !catalog.ValidUUID(spec.VPCID) {
		return Network{}, fmt.Errorf("%w: VPC ID must be a UUID", ErrInvalidSpecification)
	}
	if spec.ExternalProviderNetworkID != "" {
		return Network{}, fmt.Errorf("%w: external_provider_network_id must be configured on the parent VPC, not on individual networks", ErrInvalidSpecification)
	}
	if spec.VPCID != "" && spec.ProviderNetworkID != "" {
		return Network{}, fmt.Errorf("%w: VPC subnet cannot set provider_network_id", ErrInvalidSpecification)
	}
	if !utf8ValidName(spec.Name, 128) {
		return Network{}, fmt.Errorf("%w: network name must be 1-128 non-whitespace characters", ErrInvalidSpecification)
	}
	ipv4, gateway4, err := parseNetworkPrefix(spec.IPv4CIDR, spec.IPv4Gateway, 4)
	if err != nil {
		return Network{}, fmt.Errorf("%w: %v", ErrInvalidSpecification, err)
	}
	ipv6, gateway6, err := parseNetworkPrefix(spec.IPv6Prefix, spec.IPv6Gateway, 6)
	if err != nil {
		return Network{}, fmt.Errorf("%w: %v", ErrInvalidSpecification, err)
	}
	if ipv4 == nil && ipv6 == nil {
		return Network{}, fmt.Errorf("%w: at least one IP family is required", ErrInvalidSpecification)
	}
	if spec.DHCP4Enabled != nil && *spec.DHCP4Enabled && ipv4 == nil {
		return Network{}, fmt.Errorf("%w: dhcp4_enabled requires ipv4_cidr", ErrInvalidSpecification)
	}
	if spec.DHCP6Enabled != nil && *spec.DHCP6Enabled && ipv6 == nil {
		return Network{}, fmt.Errorf("%w: dhcp6_enabled requires ipv6_prefix", ErrInvalidSpecification)
	}
	if spec.RAEnabled != nil && *spec.RAEnabled && ipv6 == nil {
		return Network{}, fmt.Errorf("%w: ra_enabled requires ipv6_prefix", ErrInvalidSpecification)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Network{}, err
	}
	defer tx.Rollback(context.Background())
	var lockedZone string
	if err := tx.QueryRow(ctx, "SELECT id::text FROM latticeve.zones WHERE id = $1 AND state = 'enabled' FOR UPDATE", spec.ZoneID).Scan(&lockedZone); errors.Is(err, pgx.ErrNoRows) {
		return Network{}, ErrNotFound
	} else if err != nil {
		return Network{}, err
	}
	var lockedProject string
	if err := tx.QueryRow(ctx, `SELECT p.id::text FROM latticeve.projects p
		JOIN latticeve.accounts a ON a.id = p.account_id
		WHERE p.id = $1 AND p.state = 'enabled' AND a.state = 'enabled' FOR UPDATE OF p FOR SHARE OF a`, spec.ProjectID).Scan(&lockedProject); errors.Is(err, pgx.ErrNoRows) {
		return Network{}, ErrNotFound
	} else if err != nil {
		return Network{}, err
	}
	var topology string
	var dhcp4Enabled, dhcp6Enabled, raEnabled bool
	if spec.OfferingID != "" {
		var state string
		var v4Enabled, v6Enabled, offerDHCP4, offerDHCP6, offerRA bool
		if err := tx.QueryRow(ctx, `SELECT topology, state, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled
			FROM latticeve.network_offerings WHERE id = $1 AND (project_id IS NULL OR project_id = $2) FOR SHARE`, spec.OfferingID, spec.ProjectID).
			Scan(&topology, &state, &v4Enabled, &v6Enabled, &offerDHCP4, &offerDHCP6, &offerRA); errors.Is(err, pgx.ErrNoRows) {
			return Network{}, ErrOfferingUnavailable
		} else if err != nil {
			return Network{}, err
		}
		if spec.Topology != "" && spec.Topology != topology {
			return Network{}, fmt.Errorf("%w: topology %q conflicts with offering topology %q", ErrInvalidSpecification, spec.Topology, topology)
		}
		if state != "enabled" || (ipv4 != nil && !v4Enabled) || (ipv6 != nil && !v6Enabled) ||
			(spec.ProviderNetworkID != "" && topology != "l2") ||
			(spec.VPCID != "" && topology != "routed") {
			return Network{}, ErrOfferingUnavailable
		}
		dhcp4Enabled = offerDHCP4 && ipv4 != nil
		dhcp6Enabled = offerDHCP6 && ipv6 != nil
		raEnabled = offerRA && ipv6 != nil
		if spec.DHCP4Enabled != nil {
			dhcp4Enabled = *spec.DHCP4Enabled
		}
		if spec.DHCP6Enabled != nil {
			dhcp6Enabled = *spec.DHCP6Enabled
		}
		if spec.RAEnabled != nil {
			raEnabled = *spec.RAEnabled
		}
	} else {
		topology = spec.Topology
		if topology == "" {
			if spec.VPCID != "" {
				topology = "routed"
			} else {
				topology = "l2"
			}
		}
		if topology == "l2" && spec.VPCID != "" {
			return Network{}, fmt.Errorf("%w: l2 networks cannot belong to a VPC", ErrInvalidSpecification)
		}
		if topology == "routed" && spec.ProviderNetworkID != "" {
			return Network{}, fmt.Errorf("%w: routed networks cannot set provider_network_id", ErrInvalidSpecification)
		}
		if spec.DHCP4Enabled != nil {
			dhcp4Enabled = *spec.DHCP4Enabled
		} else {
			dhcp4Enabled = ipv4 != nil && spec.ProviderNetworkID == ""
		}
		if spec.DHCP6Enabled != nil {
			dhcp6Enabled = *spec.DHCP6Enabled
		} else {
			dhcp6Enabled = ipv6 != nil && spec.ProviderNetworkID == ""
		}
		if spec.RAEnabled != nil {
			raEnabled = *spec.RAEnabled
		} else {
			raEnabled = ipv6 != nil && topology == "routed"
		}
	}
	if topology == "routed" && spec.VPCID == "" {
		return Network{}, fmt.Errorf("%w: routed networks must belong to a VPC (vpc_id is required)", ErrInvalidSpecification)
	}
	ipv4Enabled := ipv4 != nil
	ipv6Enabled := ipv6 != nil
	if spec.VPCID != "" {
		var vpcCIDR, vpcState string
		if err := tx.QueryRow(ctx, `SELECT cidr::text, state FROM latticeve.vpcs
			WHERE id = $1 AND project_id = $2 AND zone_id = $3 FOR SHARE`, spec.VPCID, spec.ProjectID, spec.ZoneID).
			Scan(&vpcCIDR, &vpcState); errors.Is(err, pgx.ErrNoRows) {
			return Network{}, ErrNotFound
		} else if err != nil {
			return Network{}, err
		}
		if vpcState == "deleting" {
			return Network{}, ErrConflict
		}
		if ipv4 != nil {
			vpcPrefix, err := netip.ParsePrefix(vpcCIDR)
			if err != nil || !vpcPrefix.Contains(ipv4.Addr()) || ipv4.Bits() < vpcPrefix.Bits() {
				return Network{}, fmt.Errorf("%w: subnet IPv4 CIDR must fall inside VPC CIDR %s", ErrInvalidSpecification, vpcCIDR)
			}
		}
	}
	var snatIPText any
	if spec.ExternalProviderNetworkID != "" {
		snatAddr, err := allocateExternalSNATIP(ctx, tx, spec.ProjectID, spec.ZoneID, spec.ExternalProviderNetworkID)
		if err != nil {
			return Network{}, err
		}
		snatIPText = snatAddr.String()
	}
	if spec.ProviderNetworkID != "" {
		gateway4, gateway6, err = validateProviderNetwork(ctx, tx, spec.ProviderNetworkID, spec.ZoneID, ipv4, gateway4, ipv6, gateway6)
		if err != nil {
			return Network{}, err
		}
		var sharedWithOtherProject bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.network_provider_bindings b
			JOIN latticeve.networks n ON n.id = b.network_id
			WHERE b.provider_network_id = $1 AND b.project_id <> $2 AND n.state <> 'deleting'
		)`, spec.ProviderNetworkID, spec.ProjectID).Scan(&sharedWithOtherProject); err != nil {
			return Network{}, err
		}
		if sharedWithOtherProject {
			return Network{}, fmt.Errorf("%w: provider network is already bound to another project", ErrConflict)
		}
		overlap, err := providerNetworkOverlap(ctx, tx, spec.ID, spec.ProviderNetworkID, ipv4, ipv6)
		if err != nil {
			return Network{}, err
		}
		if overlap {
			return Network{}, ErrCIDROverlap
		}
	} else if spec.VPCID != "" {
		overlap, err := vpcSubnetOverlap(ctx, tx, spec.ID, spec.VPCID, ipv4, ipv6)
		if err != nil {
			return Network{}, err
		}
		if overlap {
			return Network{}, ErrCIDROverlap
		}
	} else if topology == "routed" {
		overlap, err := routedOverlap(ctx, tx, spec.ID, spec.ZoneID, ipv4, ipv6)
		if err != nil {
			return Network{}, err
		}
		if overlap {
			return Network{}, ErrCIDROverlap
		}
	}

	ipv4Text, gateway4Text := prefixText(ipv4), addrText(gateway4)
	ipv6Text, gateway6Text := prefixText(ipv6), addrText(gateway6)
	created, err := scanNetwork(tx.QueryRow(ctx, `INSERT INTO latticeve.networks
		(id, project_id, zone_id, offering_id, vpc_id, name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled, ipv4_cidr, ipv4_gateway, ipv6_prefix, ipv6_gateway, external_provider_network_id, snat_ip)
		VALUES ($1, $2, $3, $4::uuid, $5::uuid, $6, $7, $8, $9, $10, $11, $12, $13::cidr, $14::inet, $15::cidr, $16::inet, $17::uuid, $18::inet)
		ON CONFLICT (id) DO NOTHING
		RETURNING id::text, project_id::text, zone_id::text, coalesce(offering_id::text, ''), coalesce(vpc_id::text, ''), name,
			topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled,
			coalesce(ipv4_cidr::text, ''), coalesce(host(ipv4_gateway), ''),
			coalesce(ipv6_prefix::text, ''), coalesce(host(ipv6_gateway), ''),
			coalesce(external_provider_network_id::text, ''), coalesce(host(snat_ip), ''),
			state, desired_generation, created_at`, spec.ID, spec.ProjectID, spec.ZoneID,
		nullableTextVal(spec.OfferingID), nullableTextVal(spec.VPCID), spec.Name,
		topology, ipv4Enabled, ipv6Enabled, dhcp4Enabled, dhcp6Enabled, raEnabled,
		ipv4Text, gateway4Text, ipv6Text, gateway6Text,
		nullableTextVal(spec.ExternalProviderNetworkID), snatIPText))
	createdNew := err == nil
	if errors.Is(err, pgx.ErrNoRows) {
		created, err = scanNetwork(tx.QueryRow(ctx, `SELECT id::text, project_id::text, zone_id::text, coalesce(offering_id::text, ''), coalesce(vpc_id::text, ''), name,
			topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled,
			coalesce(ipv4_cidr::text, ''), coalesce(host(ipv4_gateway), ''),
			coalesce(ipv6_prefix::text, ''), coalesce(host(ipv6_gateway), ''),
			coalesce(external_provider_network_id::text, ''), coalesce(host(snat_ip), ''),
			state, desired_generation, created_at FROM latticeve.networks WHERE id = $1`, spec.ID))
		if err != nil {
			return Network{}, err
		}
		if !networkMatches(created, spec, topology, dhcp4Enabled, dhcp6Enabled, raEnabled, ipv4Text, gateway4Text, ipv6Text, gateway6Text) {
			return Network{}, fmt.Errorf("%w: existing network differs from requested spec (existing=%+v requested=%+v)", ErrConflict, created, spec)
		}
	} else if err != nil {
		return Network{}, mapConflict(err)
	}
	if !createdNew {
		var providerID pgtype.Text
		err := tx.QueryRow(ctx, `SELECT provider_network_id::text FROM latticeve.network_provider_bindings WHERE network_id = $1`, spec.ID).Scan(&providerID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return Network{}, err
		}
		if providerID.Valid != (spec.ProviderNetworkID != "") || providerID.Valid && !strings.EqualFold(providerID.String, spec.ProviderNetworkID) {
			return Network{}, ErrConflict
		}
		if providerID.Valid {
			created.ProviderNetworkID = providerID.String
		}
	}
	if createdNew && spec.ProviderNetworkID != "" {
		_, err = tx.Exec(ctx, `INSERT INTO latticeve.network_provider_bindings
			(network_id, zone_id, project_id, provider_network_id) VALUES ($1, $2, $3, $4)
			`, spec.ID, spec.ZoneID, spec.ProjectID, spec.ProviderNetworkID)
		if err != nil {
			return Network{}, mapConflict(err)
		}
		created.ProviderNetworkID = spec.ProviderNetworkID
	}
	if createdNew && spec.VPCID != "" {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.load_balancers
			SET desired_generation = desired_generation + 1, updated_at = clock_timestamp()
			WHERE vpc_id = $1 AND state <> 'deleting'`, spec.VPCID); err != nil {
			return Network{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Network{}, err
	}
	return created, nil
}

func (s *Store) DeleteNetwork(ctx context.Context, projectID, networkID string) (Network, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(networkID) {
		return Network{}, ErrInvalidSpecification
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Network{}, err
	}
	defer tx.Rollback(context.Background())

	var lockedID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM latticeve.networks WHERE id = $1 AND project_id = $2 AND state <> 'deleting' FOR UPDATE`, networkID, projectID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Network{}, ErrNotFound
	}
	if err != nil {
		return Network{}, err
	}

	var inUse bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.network_ports WHERE network_id = $1 AND state <> 'deleting'
		UNION ALL
		SELECT 1 FROM latticeve.k3s_clusters WHERE network_id = $1 AND state <> 'deleted'
		UNION ALL
		SELECT 1 FROM latticeve.load_balancers WHERE network_id = $1 AND state <> 'deleting'
	)`, networkID).Scan(&inUse); err != nil {
		return Network{}, err
	}
	if inUse {
		return Network{}, ErrConflict
	}
	item, err := scanNetwork(tx.QueryRow(ctx, `UPDATE latticeve.networks
		SET state = 'deleting', desired_generation = desired_generation + 1
		WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		RETURNING id::text, project_id::text, zone_id::text, coalesce(offering_id::text, ''), coalesce(vpc_id::text, ''), name,
			topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled,
			coalesce(ipv4_cidr::text, ''), coalesce(host(ipv4_gateway), ''),
			coalesce(ipv6_prefix::text, ''), coalesce(host(ipv6_gateway), ''),
			coalesce(external_provider_network_id::text, ''), coalesce(host(snat_ip), ''),
			state, desired_generation, created_at`, networkID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Network{}, ErrNotFound
	}
	if err != nil {
		return Network{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Network{}, err
	}
	return item, nil
}

func validatePortOwner(ctx context.Context, tx pgx.Tx, spec PortSpec) error {
	var exists bool
	var err error
	switch spec.OwnerType {
	case "vm":
		err = tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.virtual_machines
			WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting', 'deleted')
		)`, spec.OwnerID, spec.ProjectID).Scan(&exists)
	case "k3s_node":
		err = tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.k3s_nodes
			WHERE id = $1 AND project_id = $2 AND state NOT IN ('deleting', 'deleted')
		)`, spec.OwnerID, spec.ProjectID).Scan(&exists)
	case "load_balancer":
		err = tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.load_balancers
			WHERE id = $1 AND project_id = $2 AND state <> 'deleting'
		)`, spec.OwnerID, spec.ProjectID).Scan(&exists)
	default:
		return ErrInvalidSpecification
	}
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreatePort(ctx context.Context, spec PortSpec) (Port, error) {
	if !catalog.ValidUUID(spec.ID) || !catalog.ValidUUID(spec.ProjectID) || !catalog.ValidUUID(spec.NetworkID) || !catalog.ValidUUID(spec.OwnerID) {
		return Port{}, errors.New("port, project, network, and owner IDs must be UUIDs")
	}
	if spec.OwnerType != "vm" && spec.OwnerType != "k3s_node" && spec.OwnerType != "load_balancer" {
		return Port{}, errors.New("unsupported port owner type")
	}
	mac, err := net.ParseMAC(spec.MAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || isZeroMAC(mac) {
		return Port{}, errors.New("MAC address must be a nonzero unicast 48-bit address")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Port{}, err
	}
	defer tx.Rollback(context.Background())
	var networkState string
	if err := tx.QueryRow(ctx, `SELECT state FROM latticeve.networks
		WHERE id = $1 AND project_id = $2 FOR SHARE`, spec.NetworkID, spec.ProjectID).Scan(&networkState); errors.Is(err, pgx.ErrNoRows) {
		return Port{}, ErrNotFound
	} else if err != nil {
		return Port{}, err
	}
	if networkState == "deleting" || networkState == "error" {
		return Port{}, ErrConflict
	}
	if err := validatePortOwner(ctx, tx, spec); err != nil {
		return Port{}, err
	}
	port, err := scanPort(tx.QueryRow(ctx, `INSERT INTO latticeve.network_ports
		(id, project_id, network_id, owner_type, owner_id, mac_address)
		VALUES ($1, $2, $3, $4, $5, $6::macaddr)
		ON CONFLICT (id) DO NOTHING
		RETURNING id::text, project_id::text, network_id::text, owner_type, owner_id::text,
			mac_address::text, state, desired_generation, created_at`,
		spec.ID, spec.ProjectID, spec.NetworkID, spec.OwnerType, spec.OwnerID, mac.String()))
	if err == nil {
		if err := ensureProjectDefaultSecurityGroupForPortTx(ctx, tx, spec.ProjectID, port.ID); err != nil {
			return Port{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Port{}, err
		}
		return port, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Port{}, mapConflict(err)
	}
	port, err = scanPort(tx.QueryRow(ctx, `SELECT id::text, project_id::text, network_id::text, owner_type, owner_id::text,
		mac_address::text, state, desired_generation, created_at
		FROM latticeve.network_ports WHERE id = $1`, spec.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Port{}, ErrNotFound
	}
	if err != nil {
		return Port{}, err
	}
	if !strings.EqualFold(port.ProjectID, spec.ProjectID) || !strings.EqualFold(port.NetworkID, spec.NetworkID) || port.OwnerType != spec.OwnerType || !strings.EqualFold(port.OwnerID, spec.OwnerID) || !strings.EqualFold(port.MAC, mac.String()) {
		return Port{}, ErrConflict
	}
	if err := tx.Commit(ctx); err != nil {
		return Port{}, err
	}
	return port, nil
}

func (s *Store) ListPorts(ctx context.Context, projectID, networkID string) ([]Port, error) {
	if !catalog.ValidUUID(projectID) || !catalog.ValidUUID(networkID) {
		return nil, fmt.Errorf("%w: project and network IDs must be UUIDs", ErrInvalidSpecification)
	}
	rows, err := s.pool.Query(ctx, `SELECT p.id::text, p.project_id::text, p.network_id::text, p.owner_type, p.owner_id::text,
		p.mac_address::text, p.state, p.desired_generation, p.created_at,
		coalesce(array_agg(DISTINCT host(a.address)) FILTER (WHERE a.address IS NOT NULL), '{}'),
		coalesce(max(host(f.address)) FILTER (WHERE f.state <> 'deleting'), '')
		FROM latticeve.network_ports p
		LEFT JOIN latticeve.ip_allocations a ON a.port_id = p.id
		LEFT JOIN latticeve.floating_ips f ON f.port_id = p.id
		WHERE p.project_id = $1 AND p.network_id = $2
		GROUP BY p.id
		ORDER BY p.created_at, p.id`, projectID, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Port, 0)
	for rows.Next() {
		var port Port
		if err := rows.Scan(&port.ID, &port.ProjectID, &port.NetworkID, &port.OwnerType,
			&port.OwnerID, &port.MAC, &port.State, &port.Generation, &port.CreatedAt,
			&port.IPAddresses, &port.FloatingIP); err != nil {
			return nil, err
		}
		items = append(items, port)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Store) AllocateAddress(ctx context.Context, portID, addressText, allocationType string) (Allocation, error) {
	if !catalog.ValidUUID(portID) {
		return Allocation{}, fmt.Errorf("%w: port ID must be a UUID", ErrInvalidSpecification)
	}
	address, err := netip.ParseAddr(addressText)
	if err != nil || !address.IsValid() || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() || address.Is4In6() {
		return Allocation{}, fmt.Errorf("%w: address must be a valid unicast IPv4 or IPv6 host address", ErrInvalidSpecification)
	}
	if allocationType != "private" && allocationType != "public" {
		return Allocation{}, fmt.Errorf("%w: allocation_type must be private or public", ErrInvalidSpecification)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Allocation{}, err
	}
	defer tx.Rollback(context.Background())
	if allocationType == "public" && address.Is4() {
		var projIDForLock string
		err := tx.QueryRow(ctx, `SELECT project_id::text FROM latticeve.network_ports WHERE id = $1`, portID).Scan(&projIDForLock)
		if errors.Is(err, pgx.ErrNoRows) {
			return Allocation{}, ErrNotFound
		}
		if err != nil {
			return Allocation{}, err
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM latticeve.projects WHERE id = $1 FOR UPDATE`, projIDForLock); err != nil {
			return Allocation{}, err
		}
	}
	if err := lockProviderNetworkForPort(ctx, tx, portID); err != nil {
		return Allocation{}, err
	}
	var networkID, projectID, state, networkState, providerNetworkID string
	var providerBound, dhcp4Enabled bool
	var ipv4, gw4, ipv6, gw6, pnState, pnStart, pnEnd pgtype.Text
	err = tx.QueryRow(ctx, `SELECT p.network_id::text, p.project_id::text, p.state,
		n.ipv4_cidr::text, host(n.ipv4_gateway), n.ipv6_prefix::text, host(n.ipv6_gateway), n.state, n.dhcp4_enabled,
		b.provider_network_id IS NOT NULL, coalesce(b.provider_network_id::text, ''), pn.state, host(pn.ipv4_allocation_start), host(pn.ipv4_allocation_end)
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		LEFT JOIN latticeve.provider_networks pn ON pn.id = b.provider_network_id
		WHERE p.id = $1 FOR UPDATE OF p, n`, portID).
		Scan(&networkID, &projectID, &state, &ipv4, &gw4, &ipv6, &gw6, &networkState, &dhcp4Enabled, &providerBound, &providerNetworkID, &pnState, &pnStart, &pnEnd)
	if errors.Is(err, pgx.ErrNoRows) {
		return Allocation{}, ErrNotFound
	}
	if err != nil {
		return Allocation{}, err
	}
	if state == "deleting" || state == "error" || networkState == "deleting" || networkState == "error" {
		return Allocation{}, ErrPortDeleting
	}
	if providerBound {
		if allocationType != "public" || providerNetworkID == "" {
			return Allocation{}, ErrProviderAllocationUnsupported
		}
		if !pnState.Valid || pnState.String != "enabled" {
			return Allocation{}, ErrProviderUnavailable
		}
	} else if allocationType != "private" {
		return Allocation{}, ErrProviderUnavailable
	}
	if !prefixContains(ipv4, ipv6, address) {
		return Allocation{}, ErrAddressOutsideNetwork
	}
	if isReservedAddress(ipv4, gw4, ipv6, gw6, dhcp4Enabled, address) {
		return Allocation{}, ErrAddressReserved
	}
	if providerBound && address.Is4() {
		if !pnStart.Valid || !pnEnd.Valid {
			return Allocation{}, ErrProviderUnavailable
		}
		if !withinIPv4Range(address, pnStart.String, pnEnd.String) {
			return Allocation{}, ErrAddressOutsideAllocationRange
		}
	}

	// Check idempotency before enforcing public_ipv4 quota.
	existing, err := scanAllocation(tx.QueryRow(ctx, `SELECT network_id::text, project_id::text, port_id::text,
		host(address), allocation_type, created_at FROM latticeve.ip_allocations
		WHERE network_id = $1 AND address = $2::inet`, networkID, address.String()))
	if err == nil {
		if !strings.EqualFold(existing.PortID, portID) || existing.Type != allocationType {
			return Allocation{}, ErrAddressInUse
		}
		if err := tx.Commit(ctx); err != nil {
			return Allocation{}, err
		}
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Allocation{}, err
	}

	if allocationType == "public" && address.Is4() {
		if err := checkPublicIPv4Quota(ctx, tx, projectID); err != nil {
			return Allocation{}, err
		}
		inUse, err := publicIPv4InUse(ctx, tx, providerNetworkID, address)
		if err != nil {
			return Allocation{}, err
		}
		if inUse {
			return Allocation{}, ErrAddressInUse
		}
	} else if address.Is4() {
		var lbInUse bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM latticeve.load_balancers lb
			LEFT JOIN latticeve.networks n ON n.id = $1
			WHERE lb.vip = $2::inet
				AND (lb.network_id = $1 OR (n.vpc_id IS NOT NULL AND lb.vpc_id = n.vpc_id))
		)`, networkID, address.String()).Scan(&lbInUse); err != nil {
			return Allocation{}, err
		}
		if lbInUse {
			return Allocation{}, ErrAddressInUse
		}
	}

	allocation, err := scanAllocation(tx.QueryRow(ctx, `INSERT INTO latticeve.ip_allocations
		(network_id, project_id, port_id, address, allocation_type)
		VALUES ($1, $2, $3, $4::inet, $5)
		RETURNING network_id::text, project_id::text, port_id::text, host(address), allocation_type, created_at`,
		networkID, projectID, portID, address.String(), allocationType))
	if err != nil {
		return Allocation{}, mapConflict(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET desired_generation = desired_generation + 1, updated_at = now() WHERE id = $1`, portID); err != nil {
		return Allocation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Allocation{}, err
	}
	return allocation, nil
}

func (s *Store) AllocateNextPublicIPv4(ctx context.Context, portID string) (Allocation, error) {
	if !catalog.ValidUUID(portID) {
		return Allocation{}, fmt.Errorf("%w: port ID must be a UUID", ErrInvalidSpecification)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Allocation{}, err
	}
	defer tx.Rollback(context.Background())
	var projIDForLock string
	err = tx.QueryRow(ctx, `SELECT project_id::text FROM latticeve.network_ports WHERE id = $1`, portID).Scan(&projIDForLock)
	if errors.Is(err, pgx.ErrNoRows) {
		return Allocation{}, ErrNotFound
	}
	if err != nil {
		return Allocation{}, err
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM latticeve.projects WHERE id = $1 FOR UPDATE`, projIDForLock); err != nil {
		return Allocation{}, err
	}
	if err := lockProviderNetworkForPort(ctx, tx, portID); err != nil {
		return Allocation{}, err
	}

	var networkID, projectID, state, networkState, providerNetworkID string
	var providerBound, dhcp4Enabled bool
	var ipv4, gw4, ipv6, gw6, pnState, pnStart, pnEnd pgtype.Text
	err = tx.QueryRow(ctx, `SELECT p.network_id::text, p.project_id::text, p.state,
		n.ipv4_cidr::text, host(n.ipv4_gateway), n.ipv6_prefix::text, host(n.ipv6_gateway), n.state, n.dhcp4_enabled,
		b.provider_network_id IS NOT NULL, coalesce(b.provider_network_id::text, ''), pn.state, host(pn.ipv4_allocation_start), host(pn.ipv4_allocation_end)
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		LEFT JOIN latticeve.provider_networks pn ON pn.id = b.provider_network_id
		WHERE p.id = $1 FOR UPDATE OF p, n`, portID).
		Scan(&networkID, &projectID, &state, &ipv4, &gw4, &ipv6, &gw6, &networkState, &dhcp4Enabled, &providerBound, &providerNetworkID, &pnState, &pnStart, &pnEnd)
	if errors.Is(err, pgx.ErrNoRows) {
		return Allocation{}, ErrNotFound
	}
	if err != nil {
		return Allocation{}, err
	}
	if state == "deleting" || state == "error" || networkState == "deleting" || networkState == "error" {
		return Allocation{}, ErrPortDeleting
	}
	if !providerBound || providerNetworkID == "" || !ipv4.Valid {
		return Allocation{}, ErrProviderUnavailable
	}
	if !pnState.Valid || pnState.String != "enabled" || !pnStart.Valid || !pnEnd.Valid {
		return Allocation{}, ErrProviderUnavailable
	}
	if err := checkPublicIPv4Quota(ctx, tx, projectID); err != nil {
		return Allocation{}, err
	}

	used := make(map[netip.Addr]struct{})
	if err := collectProviderNetworkUsedIPv4(ctx, tx, providerNetworkID, used); err != nil {
		return Allocation{}, err
	}

	start, err1 := netip.ParseAddr(pnStart.String)
	end, err2 := netip.ParseAddr(pnEnd.String)
	if err1 != nil || err2 != nil {
		return Allocation{}, ErrProviderUnavailable
	}
	var chosen netip.Addr
	for cur := start; cur.IsValid() && cur.Compare(end) <= 0; cur = cur.Next() {
		if _, taken := used[cur]; taken {
			continue
		}
		if !prefixContains(ipv4, ipv6, cur) || isReservedAddress(ipv4, gw4, ipv6, gw6, dhcp4Enabled, cur) {
			continue
		}
		chosen = cur
		break
	}
	if !chosen.IsValid() {
		return Allocation{}, ErrAddressInUse
	}

	allocation, err := scanAllocation(tx.QueryRow(ctx, `INSERT INTO latticeve.ip_allocations
		(network_id, project_id, port_id, address, allocation_type)
		VALUES ($1, $2, $3, $4::inet, 'public')
		RETURNING network_id::text, project_id::text, port_id::text, host(address), allocation_type, created_at`,
		networkID, projectID, portID, chosen.String()))
	if err != nil {
		return Allocation{}, mapConflict(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET desired_generation = desired_generation + 1, updated_at = now() WHERE id = $1`, portID); err != nil {
		return Allocation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Allocation{}, err
	}
	return allocation, nil
}

func checkPublicIPv4Quota(ctx context.Context, tx pgx.Tx, projectID string) error {
	var lockedProject string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM latticeve.projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&lockedProject); err != nil {
		return err
	}
	var hardLimit int64
	err := tx.QueryRow(ctx, `SELECT hard_limit FROM latticeve.project_quotas WHERE project_id = $1 AND resource = 'public_ipv4'`, projectID).Scan(&hardLimit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var used int64
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM latticeve.ip_allocations WHERE project_id = $1 AND allocation_type = 'public' AND family(address) = 4) +
		(SELECT count(*) FROM latticeve.floating_ips WHERE project_id = $1 AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.networks WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting') +
		(SELECT count(*) FROM latticeve.vpcs WHERE project_id = $1 AND snat_ip IS NOT NULL AND state <> 'deleting')`, projectID).Scan(&used); err != nil {
		return err
	}
	if used >= hardLimit {
		return ErrQuotaExceeded
	}
	return nil
}

func lockProviderNetworkForPort(ctx context.Context, tx pgx.Tx, portID string) error {
	var providerNetworkID string
	err := tx.QueryRow(ctx, `SELECT coalesce(b.provider_network_id::text, '')
		FROM latticeve.network_ports p
		JOIN latticeve.networks n ON n.id = p.network_id
		LEFT JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		WHERE p.id = $1`, portID).Scan(&providerNetworkID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || providerNetworkID == "" {
		return err
	}
	var state string
	var start, end pgtype.Text
	err = tx.QueryRow(ctx, `SELECT state, host(ipv4_allocation_start), host(ipv4_allocation_end)
		FROM latticeve.provider_networks WHERE id = $1 FOR UPDATE`, providerNetworkID).Scan(&state, &start, &end)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrProviderUnavailable
	}
	return err
}

func publicIPv4InUse(ctx context.Context, tx pgx.Tx, providerNetworkID string, address netip.Addr) (bool, error) {
	var inUse bool
	err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM latticeve.ip_allocations a
			JOIN latticeve.network_provider_bindings b ON b.network_id = a.network_id
			WHERE b.provider_network_id = $1 AND a.allocation_type = 'public' AND a.address = $2::inet)
		OR EXISTS (SELECT 1 FROM latticeve.floating_ips WHERE provider_network_id = $1 AND address = $2::inet)
		OR EXISTS (SELECT 1 FROM latticeve.networks WHERE external_provider_network_id = $1 AND snat_ip = $2::inet)
		OR EXISTS (SELECT 1 FROM latticeve.vpcs WHERE external_provider_network_id = $1 AND snat_ip = $2::inet)
		OR EXISTS (SELECT 1 FROM latticeve.load_balancers lb
			JOIN latticeve.network_provider_bindings b ON b.network_id = lb.network_id
			WHERE b.provider_network_id = $1 AND lb.vip = $2::inet)`,
		providerNetworkID, address.String()).Scan(&inUse)
	return inUse, err
}

func collectProviderNetworkUsedIPv4(ctx context.Context, tx pgx.Tx, providerNetworkID string, used map[netip.Addr]struct{}) error {
	for _, q := range []string{
		`SELECT host(a.address) FROM latticeve.ip_allocations a
			JOIN latticeve.network_provider_bindings b ON b.network_id = a.network_id
			WHERE b.provider_network_id = $1 AND a.allocation_type = 'public' AND family(a.address) = 4`,
		`SELECT host(address) FROM latticeve.floating_ips WHERE provider_network_id = $1`,
		`SELECT host(snat_ip) FROM latticeve.networks WHERE external_provider_network_id = $1 AND snat_ip IS NOT NULL`,
		`SELECT host(snat_ip) FROM latticeve.vpcs WHERE external_provider_network_id = $1 AND snat_ip IS NOT NULL`,
		`SELECT host(lb.vip) FROM latticeve.load_balancers lb
			JOIN latticeve.network_provider_bindings b ON b.network_id = lb.network_id
			WHERE b.provider_network_id = $1 AND lb.vip IS NOT NULL AND family(lb.vip) = 4`,
	} {
		rows, err := tx.Query(ctx, q, providerNetworkID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var text string
			if err := rows.Scan(&text); err != nil {
				rows.Close()
				return err
			}
			if addr, err := netip.ParseAddr(text); err == nil {
				used[addr.Unmap()] = struct{}{}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}
	return nil
}

func withinIPv4Range(addr netip.Addr, startText, endText string) bool {
	start, err1 := netip.ParseAddr(startText)
	end, err2 := netip.ParseAddr(endText)
	if err1 != nil || err2 != nil || !addr.Is4() || !start.Is4() || !end.Is4() {
		return false
	}
	return addr.Compare(start) >= 0 && addr.Compare(end) <= 0
}

// ReleaseAddress is idempotent and can only delete the specified port's row.
func (s *Store) ReleaseAddress(ctx context.Context, portID, addressText string) error {
	if !catalog.ValidUUID(portID) {
		return errors.New("port ID must be a UUID")
	}
	address, err := netip.ParseAddr(addressText)
	if err != nil || !address.IsValid() || address.Zone() != "" || address.Is4In6() {
		return errors.New("invalid IP address")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	tag, err := tx.Exec(ctx, `DELETE FROM latticeve.ip_allocations WHERE port_id = $1 AND address = $2::inet`, portID, address.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		if _, err := tx.Exec(ctx, `UPDATE latticeve.network_ports SET desired_generation = desired_generation + 1, updated_at = now() WHERE id = $1`, portID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) MarkPortDeleting(ctx context.Context, portID, ownerType, ownerID string) error {
	if !catalog.ValidUUID(portID) || !catalog.ValidUUID(ownerID) || (ownerType != "vm" && ownerType != "k3s_node" && ownerType != "load_balancer") {
		return errors.New("valid port ownership is required")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE latticeve.network_ports SET state = 'deleting', updated_at = now()
		WHERE id = $1 AND owner_type = $2 AND owner_id = $3 AND state <> 'deleting'`, portID, ownerType, ownerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var deleting bool
		err := s.pool.QueryRow(ctx, `SELECT state = 'deleting' FROM latticeve.network_ports
			WHERE id = $1 AND owner_type = $2 AND owner_id = $3`, portID, ownerType, ownerID).Scan(&deleting)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !deleting {
			return ErrConflict
		}
	}
	return nil
}

// FinalizePortDeletion must only be called after dataplane cleanup is verified.
// Ownership is checked so stale lifecycle cleanup cannot remove another owner's port.
func (s *Store) FinalizePortDeletion(ctx context.Context, portID, ownerType, ownerID string) error {
	if !catalog.ValidUUID(portID) || !catalog.ValidUUID(ownerID) || (ownerType != "vm" && ownerType != "k3s_node" && ownerType != "load_balancer") {
		return errors.New("valid port ownership is required")
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM latticeve.network_ports
		WHERE id = $1 AND owner_type = $2 AND owner_id = $3 AND state = 'deleting'`, portID, ownerType, ownerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface{ Scan(...any) error }

func scanPort(row rowScanner) (Port, error) {
	var port Port
	err := row.Scan(&port.ID, &port.ProjectID, &port.NetworkID, &port.OwnerType,
		&port.OwnerID, &port.MAC, &port.State, &port.Generation, &port.CreatedAt)
	return port, err
}

func scanAllocation(row rowScanner) (Allocation, error) {
	var allocation Allocation
	err := row.Scan(&allocation.NetworkID, &allocation.ProjectID, &allocation.PortID,
		&allocation.Address, &allocation.Type, &allocation.CreatedAt)
	return allocation, err
}

func scanNetwork(row rowScanner) (Network, error) {
	var network Network
	err := row.Scan(&network.ID, &network.ProjectID, &network.ZoneID, &network.OfferingID,
		&network.VPCID, &network.Name,
		&network.Topology, &network.IPv4Enabled, &network.IPv6Enabled, &network.DHCP4Enabled, &network.DHCP6Enabled, &network.RAEnabled,
		&network.IPv4CIDR, &network.IPv4Gateway, &network.IPv6Prefix,
		&network.IPv6Gateway, &network.ExternalProviderNetworkID, &network.SNATIP,
		&network.State, &network.Generation, &network.CreatedAt)
	return network, err
}

func nullableTextVal(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func allocateExternalSNATIP(ctx context.Context, tx pgx.Tx, projectID, zoneID, providerID string) (netip.Addr, error) {
	var state string
	var gwText, startText, endText pgtype.Text
	err := tx.QueryRow(ctx, `SELECT state, host(ipv4_gateway), host(ipv4_allocation_start), host(ipv4_allocation_end)
		FROM latticeve.provider_networks WHERE id = $1 AND zone_id = $2 FOR UPDATE`, providerID, zoneID).
		Scan(&state, &gwText, &startText, &endText)
	if errors.Is(err, pgx.ErrNoRows) {
		return netip.Addr{}, ErrNotFound
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if state != "enabled" || !gwText.Valid || !startText.Valid || !endText.Valid {
		return netip.Addr{}, ErrProviderUnavailable
	}
	startAddr, err := netip.ParseAddr(startText.String)
	if err != nil || !startAddr.Is4() {
		return netip.Addr{}, ErrProviderUnavailable
	}
	endAddr, err := netip.ParseAddr(endText.String)
	if err != nil || !endAddr.Is4() {
		return netip.Addr{}, ErrProviderUnavailable
	}
	if err := checkPublicIPv4Quota(ctx, tx, projectID); err != nil {
		return netip.Addr{}, err
	}
	used := make(map[netip.Addr]struct{})
	if err := collectProviderNetworkUsedIPv4(ctx, tx, providerID, used); err != nil {
		return netip.Addr{}, err
	}
	if startAddr.Compare(endAddr) > 0 {
		return netip.Addr{}, ErrProviderUnavailable
	}
	for cur := startAddr; cur.IsValid() && cur.Compare(endAddr) <= 0; cur = cur.Next() {
		if _, busy := used[cur]; !busy {
			return cur, nil
		}
	}
	return netip.Addr{}, ErrConflict
}

func networkMatches(network Network, spec NetworkSpec, topology string, dhcp4Enabled, dhcp6Enabled, raEnabled bool, ipv4, gateway4, ipv6, gateway6 any) bool {
	return strings.EqualFold(network.ProjectID, spec.ProjectID) && strings.EqualFold(network.ZoneID, spec.ZoneID) &&
		strings.EqualFold(network.OfferingID, spec.OfferingID) && strings.EqualFold(network.VPCID, spec.VPCID) &&
		network.Name == spec.Name &&
		network.Topology == topology &&
		network.DHCP4Enabled == dhcp4Enabled && network.DHCP6Enabled == dhcp6Enabled && network.RAEnabled == raEnabled &&
		network.IPv4CIDR == stringValue(ipv4) && network.IPv4Gateway == stringValue(gateway4) &&
		network.IPv6Prefix == stringValue(ipv6) && network.IPv6Gateway == stringValue(gateway6)
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	return value.(string)
}

func prefixText(prefix *netip.Prefix) any {
	if prefix == nil {
		return nil
	}
	return prefix.String()
}

func addrText(address *netip.Addr) any {
	if address == nil {
		return nil
	}
	return address.String()
}

func parseNetworkPrefix(prefixText, gatewayText string, family int) (*netip.Prefix, *netip.Addr, error) {
	if prefixText == "" {
		if gatewayText != "" {
			return nil, nil, errors.New("gateway requires its network prefix")
		}
		return nil, nil, nil
	}
	prefix, err := netip.ParsePrefix(prefixText)
	if err != nil || prefix != prefix.Masked() {
		return nil, nil, errors.New("network prefix must be valid and canonical")
	}
	if family == 4 && !prefix.Addr().Is4() || family == 6 && (!prefix.Addr().Is6() || prefix.Addr().Is4In6()) {
		return nil, nil, errors.New("network prefix address family mismatch")
	}
	if family == 6 && prefix.Bits() != 64 {
		return nil, nil, errors.New("IPv6 networks must use a /64 prefix")
	}
	if gatewayText == "" {
		return &prefix, nil, nil
	}
	gateway, err := netip.ParseAddr(gatewayText)
	if err != nil || gateway.Zone() != "" || gateway.IsUnspecified() || gateway.IsMulticast() ||
		family == 4 && !gateway.Is4() || family == 6 && (!gateway.Is6() || gateway.Is4In6()) || !prefix.Contains(gateway) {
		return nil, nil, errors.New("gateway must be a unicast address inside its network prefix")
	}
	return &prefix, &gateway, nil
}

func validateProviderNetwork(ctx context.Context, tx pgx.Tx, providerID, zoneID string, ipv4 *netip.Prefix, gateway4 *netip.Addr, ipv6 *netip.Prefix, gateway6 *netip.Addr) (*netip.Addr, *netip.Addr, error) {
	var v4, v6, providerGateway4, providerGateway6 pgtype.Text
	var state string
	err := tx.QueryRow(ctx, `SELECT ipv4_cidr::text, ipv6_prefix::text,
		host(ipv4_gateway), host(ipv6_gateway), state
		FROM latticeve.provider_networks WHERE id = $1 AND zone_id = $2 FOR UPDATE`, providerID, zoneID).Scan(&v4, &v6, &providerGateway4, &providerGateway6, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrProviderUnavailable
	}
	if err != nil {
		return nil, nil, err
	}
	if state != "enabled" || !prefixWithin(v4, ipv4) || !prefixWithin(v6, ipv6) {
		return nil, nil, ErrProviderUnavailable
	}
	provider4, err := parseProviderGateway(providerGateway4, ipv4)
	if err != nil || gateway4 != nil && (provider4 == nil || *gateway4 != *provider4) {
		return nil, nil, ErrProviderUnavailable
	}
	provider6, err := parseProviderGateway(providerGateway6, ipv6)
	if err != nil || gateway6 != nil && (provider6 == nil || *gateway6 != *provider6) {
		return nil, nil, ErrProviderUnavailable
	}
	return provider4, provider6, nil
}

func parseProviderGateway(value pgtype.Text, prefix *netip.Prefix) (*netip.Addr, error) {
	if prefix == nil || !value.Valid {
		return nil, nil
	}
	addr, err := netip.ParseAddr(value.String)
	if err != nil || !prefix.Contains(addr) {
		return nil, ErrProviderUnavailable
	}
	return &addr, nil
}

func prefixWithin(parentText pgtype.Text, child *netip.Prefix) bool {
	if child == nil {
		return true
	}
	if !parentText.Valid {
		return false
	}
	parent, err := netip.ParsePrefix(parentText.String)
	return err == nil && parent.Addr().Is4() == child.Addr().Is4() && parent.Bits() <= child.Bits() && parent.Contains(child.Addr())
}

func routedOverlap(ctx context.Context, tx pgx.Tx, networkID, zoneID string, ipv4, ipv6 *netip.Prefix) (bool, error) {
	var overlap bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.networks n
		WHERE n.zone_id = $1 AND n.id <> $2 AND n.vpc_id IS NULL AND n.state <> 'deleting' AND n.topology = 'routed'
			AND (($3::cidr IS NOT NULL AND n.ipv4_cidr && $3::cidr)
				OR ($4::cidr IS NOT NULL AND n.ipv6_prefix && $4::cidr))
		UNION ALL
		SELECT 1 FROM latticeve.provider_networks p
		WHERE p.zone_id = $1 AND p.state = 'enabled'
			AND (($3::cidr IS NOT NULL AND p.ipv4_cidr && $3::cidr)
				OR ($4::cidr IS NOT NULL AND p.ipv6_prefix && $4::cidr))
	)`, zoneID, networkID, prefixText(ipv4), prefixText(ipv6)).Scan(&overlap)
	return overlap, err
}

func vpcSubnetOverlap(ctx context.Context, tx pgx.Tx, networkID, vpcID string, ipv4, ipv6 *netip.Prefix) (bool, error) {
	var overlap bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.networks n
		WHERE n.vpc_id = $1 AND n.id <> $2 AND n.state <> 'deleting'
			AND (($3::cidr IS NOT NULL AND n.ipv4_cidr && $3::cidr)
				OR ($4::cidr IS NOT NULL AND n.ipv6_prefix && $4::cidr))
	)`, vpcID, networkID, prefixText(ipv4), prefixText(ipv6)).Scan(&overlap)
	return overlap, err
}

func providerNetworkOverlap(ctx context.Context, tx pgx.Tx, networkID, providerID string, ipv4, ipv6 *netip.Prefix) (bool, error) {
	var overlap bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM latticeve.networks n
		JOIN latticeve.network_provider_bindings b ON b.network_id = n.id
		WHERE b.provider_network_id = $1 AND n.id <> $2 AND n.state <> 'deleting'
			AND (($3::cidr IS NOT NULL AND n.ipv4_cidr && $3::cidr)
				OR ($4::cidr IS NOT NULL AND n.ipv6_prefix && $4::cidr))
	)`, providerID, networkID, prefixText(ipv4), prefixText(ipv6)).Scan(&overlap)
	return overlap, err
}

func utf8ValidName(name string, max int) bool {
	return utf8.ValidString(name) && !strings.ContainsRune(name, '\x00') && strings.TrimSpace(name) != "" && len([]rune(name)) <= max
}

func prefixContains(ipv4, ipv6 pgtype.Text, address netip.Addr) bool {
	value := address.Unmap()
	if value.Is4() && ipv4.Valid {
		prefix, err := netip.ParsePrefix(ipv4.String)
		return err == nil && prefix.Contains(value)
	}
	if value.Is6() && ipv6.Valid {
		prefix, err := netip.ParsePrefix(ipv6.String)
		return err == nil && prefix.Contains(value)
	}
	return false
}

func isReservedAddress(ipv4, gw4, ipv6, gw6 pgtype.Text, dhcp4Enabled bool, address netip.Addr) bool {
	value := address.Unmap()
	if value.Is4() && ipv4.Valid {
		gw4Str := ""
		if gw4.Valid {
			gw4Str = strings.TrimSpace(gw4.String)
			if gw, err := netip.ParseAddr(gw4Str); err == nil && gw == value {
				return true
			}
		}
		prefix, err := netip.ParsePrefix(ipv4.String)
		if err == nil {
			if prefix.Bits() < 31 && (value == prefix.Addr() || value == lastIPv4Addr(prefix)) {
				return true
			}
			if dhcpIP, ok := ovn.DHCPv4ReservedServerIP(prefix, gw4Str, dhcp4Enabled); ok && value == dhcpIP {
				return true
			}
		}
	}
	if value.Is6() && ipv6.Valid {
		if gw6.Valid {
			if gw, err := netip.ParseAddr(gw6.String); err == nil && gw == value {
				return true
			}
		}
		prefix, err := netip.ParsePrefix(ipv6.String)
		if err == nil {
			return value == prefix.Addr()
		}
	}
	return false
}

func lastIPv4Addr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr().As4()
	for bit := prefix.Bits(); bit < 32; bit++ {
		addr[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(addr)
}

func mapConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrConflict
		case "23503":
			return ErrNotFound
		}
	}
	return err
}

func isZeroMAC(mac net.HardwareAddr) bool {
	for _, b := range mac {
		if b != 0 {
			return false
		}
	}
	return true
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func ensureProjectDefaultSecurityGroupForPortTx(ctx context.Context, tx pgx.Tx, projectID, portID string) error {
	newSGID, err := newUUID()
	if err != nil {
		return err
	}
	insTag, err := tx.Exec(ctx, `INSERT INTO latticeve.security_groups (id, project_id, name, description)
		VALUES ($1, $2, 'default', 'Default project security group (allow egress, deny ingress)')
		ON CONFLICT (project_id, name) DO NOTHING`, newSGID, projectID)
	if err != nil {
		return err
	}
	var sgID, sgState string
	if err := tx.QueryRow(ctx, `SELECT id::text, state FROM latticeve.security_groups
		WHERE project_id = $1 AND name = 'default' FOR UPDATE`, projectID).Scan(&sgID, &sgState); err != nil {
		return err
	}
	if sgState == "deleting" {
		return nil
	}
	if insTag.RowsAffected() > 0 {
		for _, rule := range []struct {
			prio int
			cidr string
		}{
			{2, "0.0.0.0/0"},
			{3, "::/0"},
		} {
			rID, err := newUUID()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO latticeve.security_group_rules
				(id, project_id, security_group_id, direction, priority, action, protocol, remote_cidr, managed)
				VALUES ($1, $2, $3, 'egress', $4, 'allow', 'any', $5::cidr, true)
				ON CONFLICT (security_group_id, direction, priority) DO NOTHING`,
				rID, projectID, sgID, rule.prio, rule.cidr); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO latticeve.port_security_groups (port_id, security_group_id, project_id)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, portID, sgID, projectID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE latticeve.security_groups SET desired_generation = desired_generation + 1, updated_at = clock_timestamp() WHERE id = $1`, sgID)
	return err
}
