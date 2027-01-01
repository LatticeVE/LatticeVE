package ovn

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	defaultDHCPLeaseTime             = "3600"
	defaultDHCPv4DNS                 = "{1.1.1.1,8.8.8.8}"
	defaultDHCPv6DNS                 = "{2606:4700:4700::1111,2001:4860:4860::8888}"
	defaultIPv6RDNSS                 = "2606:4700:4700::1111"
	defaultSecurityGroupDenyPriority       = 0
	defaultSecurityGroupInfraAllowPriority = 1
)

type Runner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

type CLI struct {
	db string
}

func NewCLI(db string) (*CLI, error) {
	db = strings.TrimSpace(db)
	if db == "" || strings.ContainsAny(db, " \t\r\n\x00") ||
		(!strings.HasPrefix(db, "unix:") && !strings.HasPrefix(db, "ssl:") && !strings.HasPrefix(db, "tcp:")) {
		return nil, errors.New("OVN northbound DB address must start with unix:, ssl:, or tcp:")
	}
	return &CLI{db: db}, nil
}

func (c *CLI) Run(ctx context.Context, args ...string) ([]byte, error) {
	cmdArgs := append([]string{"--db=" + c.db, "--timeout=5"}, args...)
	cmd := exec.CommandContext(ctx, "ovn-nbctl", cmdArgs...)
	return cmd.CombinedOutput()
}

type NetworkDesiredState struct {
	ID                        string
	ZoneID                    string
	VPCID                     string
	Topology                  string
	IPv4CIDR                  string
	IPv4Gateway               string
	IPv6Prefix                string
	IPv6Gateway               string
	DHCP4Enabled              bool
	DHCP6Enabled              bool
	RAEnabled                 bool
	PhysicalNetwork           string
	VLANID                    int
	MTU                       int
	ExternalProviderNetworkID string
	ExternalPhysicalNetwork   string
	ExternalVLANID            int
	ExternalIPv4CIDR          string
	ExternalIPv4Gateway       string
	SNATIP                    string
	GatewayChassis            []string
	State                     string
	Generation                int64
}

type PortDesiredState struct {
	ID               string
	NetworkID        string
	MAC              string
	State            string
	Addresses        []string
	SecurityGroupIDs []string
	DHCP4Enabled     bool
	DHCP6Enabled     bool
	RAEnabled        bool
	IPv6Prefix       string
	Generation       int64
}

type SecurityGroupRule struct {
	Direction  string
	Priority   int
	Action     string
	Protocol   string
	RemoteCIDR string
	PortStart  *int
	PortEnd    *int
}

type SecurityGroupDesiredState struct {
	ID         string
	State      string
	Rules      []SecurityGroupRule
	PortIDs    []string
	Generation int64
}

type FloatingIPDesiredState struct {
	ID         string
	NetworkID  string
	VPCID      string
	Address    string
	FixedIP    string
	State      string
	Generation int64
}

type VPCRouteDesiredState struct {
	DestinationCIDR string
	NextHop         string
}

type VPCDesiredState struct {
	ID                        string
	ZoneID                    string
	CIDR                      string
	ExternalProviderNetworkID string
	ExternalPhysicalNetwork   string
	ExternalVLANID            int
	ExternalIPv4CIDR          string
	ExternalIPv4Gateway       string
	SNATIP                    string
	GatewayChassis            []string
	Routes                    []VPCRouteDesiredState
	State                     string
	Generation                int64
}

type VPCPeeringDesiredState struct {
	ID          string
	VPCAID      string
	VPCBID      string
	VPCACIDR    string
	VPCBCIDR    string
	TransitCIDR string
	State       string
	Generation  int64
}

type LoadBalancerBackend struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type LoadBalancerDesiredState struct {
	ID         string
	VPCID      string
	RouterName string
	VIP        string
	Protocol   string
	VIPPort    int
	Backends   []LoadBalancerBackend
	SubnetIDs  []string
	State      string
	Generation int64
}

type PortForwardingRuleDesiredState struct {
	ID          string
	NetworkID   string
	VPCID       string
	PublicIP    string
	Protocol    string
	PublicPort  int
	TargetIP    string
	PrivatePort int
	State       string
	Generation  int64
}

func SwitchName(networkID string) string            { return "ls-" + strings.ToLower(networkID) }
func ExternalSwitchName(providerID string) string   { return "ls-ext-" + strings.ToLower(providerID) }
func ExternalLocalnetName(providerID string) string { return "ln-ext-" + strings.ToLower(providerID) }
func LocalnetPortName(networkID string) string      { return "ln-" + strings.ToLower(networkID) }
func RouterName(zoneID string) string               { return "lr-zone-" + strings.ToLower(zoneID) }
func TenantRouterName(networkID string) string      { return "lr-net-" + strings.ToLower(networkID) }
func VPCRouterName(vpcID string) string             { return "lr-vpc-" + strings.ToLower(vpcID) }
func VPCRouterExtPortName(vpcID string) string      { return "lrp-ext-vpc-" + strings.ToLower(vpcID) }
func VPCSwitchExtPortName(vpcID string) string      { return "lsp-ext-vpc-" + strings.ToLower(vpcID) }
func PeerPortAName(peeringID string) string         { return "lrp-peera-" + strings.ToLower(peeringID) }
func PeerPortBName(peeringID string) string         { return "lrp-peerb-" + strings.ToLower(peeringID) }
func LoadBalancerName(lbID string) string           { return "lb-" + strings.ToLower(lbID) }
func PortForwardingRuleName(ruleID string) string   { return "pf-" + strings.ToLower(ruleID) }
func RouterPortName(networkID string) string        { return "lrp-" + strings.ToLower(networkID) }
func RouterExtPortName(networkID string) string     { return "lrp-ext-" + strings.ToLower(networkID) }
func SwitchRouterPortName(networkID string) string  { return "lsp-rtr-" + strings.ToLower(networkID) }
func SwitchExtPortName(networkID string) string     { return "lsp-ext-" + strings.ToLower(networkID) }
func PortName(portID string) string                 { return strings.ToLower(portID) }
func PortGroupName(sgID string) string {
	return "pg_" + strings.ReplaceAll(strings.ToLower(sgID), "-", "_")
}

type Client struct {
	runner Runner
}

func NewClient(runner Runner) (*Client, error) {
	if runner == nil {
		return nil, errors.New("OVN runner is required")
	}
	return &Client{runner: runner}, nil
}

func validateChassisName(name string) error {
	if len(name) == 0 || len(name) > 253 {
		return errors.New("invalid OVN gateway chassis name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlnum {
				return errors.New("invalid OVN gateway chassis name")
			}
			continue
		}
		if !isAlnum && c != '.' && c != '_' && c != '-' {
			return errors.New("invalid OVN gateway chassis name")
		}
	}
	return nil
}

func validatePhysicalNetworkName(name string) error {
	if len(name) == 0 || len(name) > 128 {
		return errors.New("invalid physical network name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-' {
			continue
		}
		return errors.New("invalid physical network name")
	}
	return nil
}

func (c *Client) EnsureNetwork(ctx context.Context, net NetworkDesiredState) error {
	if !catalog.ValidUUID(net.ID) || !catalog.ValidUUID(net.ZoneID) {
		return errors.New("invalid network or zone UUID")
	}
	if net.ExternalProviderNetworkID != "" && net.SNATIP != "" {
		if !catalog.ValidUUID(net.ExternalProviderNetworkID) {
			return errors.New("invalid external provider network configuration")
		}
		if err := validatePhysicalNetworkName(net.ExternalPhysicalNetwork); err != nil {
			return err
		}
	}
	ls := SwitchName(net.ID)
	if err := c.run(ctx, "--may-exist", "ls-add", ls); err != nil {
		return err
	}
	if net.PhysicalNetwork != "" {
		if err := validatePhysicalNetworkName(net.PhysicalNetwork); err != nil {
			return err
		}
		ln := LocalnetPortName(net.ID)
		if err := c.run(ctx, "--may-exist", "lsp-add", ls, ln); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-type", ln, "localnet"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-addresses", ln, "unknown"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-options", ln, "network_name="+net.PhysicalNetwork); err != nil {
			return err
		}
		if net.VLANID > 0 {
			if err := c.run(ctx, "set", "Logical_Switch_Port", ln, "tag="+strconv.Itoa(net.VLANID)); err != nil {
				return err
			}
		}
	}
	if net.Topology == "routed" && (net.IPv4Gateway != "" || net.IPv6Gateway != "") {
		lr := TenantRouterName(net.ID)
		if net.VPCID != "" {
			lr = VPCRouterName(net.VPCID)
		}
		if err := c.run(ctx, "--may-exist", "lr-add", lr); err != nil {
			return err
		}
		lrp := RouterPortName(net.ID)
		lrpArgs := []string{"--may-exist", "lrp-add", lr, lrp, deterministicRouterMAC(net.ID)}
		if net.IPv4Gateway != "" && net.IPv4CIDR != "" {
			if prefix, err := netip.ParsePrefix(net.IPv4CIDR); err == nil {
				lrpArgs = append(lrpArgs, fmt.Sprintf("%s/%d", net.IPv4Gateway, prefix.Bits()))
			}
		}
		if net.IPv6Gateway != "" && net.IPv6Prefix != "" {
			if prefix, err := netip.ParsePrefix(net.IPv6Prefix); err == nil {
				lrpArgs = append(lrpArgs, fmt.Sprintf("%s/%d", net.IPv6Gateway, prefix.Bits()))
			}
		}
		if err := c.run(ctx, lrpArgs...); err != nil {
			return err
		}
		if err := c.run(ctx, "clear", "Logical_Router_Port", lrp, "ipv6_ra_configs"); err != nil {
			return err
		}
		if net.RAEnabled && net.IPv6Prefix != "" && net.IPv6Gateway != "" {
			addressMode := "slaac"
			if net.DHCP6Enabled {
				addressMode = "dhcpv6_stateful"
			}
			raArgs := []string{
				"set", "Logical_Router_Port", lrp,
				"ipv6_ra_configs:address_mode=" + addressMode,
				"ipv6_ra_configs:send_periodic=true",
				"ipv6_ra_configs:min_interval=30",
				"ipv6_ra_configs:max_interval=60",
				"ipv6_ra_configs:rdnss=" + defaultIPv6RDNSS,
			}
			if net.MTU >= 1280 {
				raArgs = append(raArgs, "ipv6_ra_configs:mtu="+strconv.Itoa(net.MTU))
			}
			if err := c.run(ctx, raArgs...); err != nil {
				return err
			}
		}
		lspRtr := SwitchRouterPortName(net.ID)
		if err := c.run(ctx, "--may-exist", "lsp-add", ls, lspRtr); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-type", lspRtr, "router"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-addresses", lspRtr, "router"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-options", lspRtr, "router-port="+lrp); err != nil {
			return err
		}
		if net.VPCID == "" && net.ExternalProviderNetworkID != "" && net.SNATIP != "" {
			if err := c.ensureExternalGateway(ctx, lr, net); err != nil {
				return err
			}
		}
	}
	if net.DHCP4Enabled && net.IPv4CIDR != "" {
		opts, err := buildDHCPv4Options(net)
		if err != nil {
			return err
		}
		if _, err := c.ensureDHCPOptions(ctx, net.ID, "v4", net.IPv4CIDR, opts); err != nil {
			return err
		}
	} else {
		if err := c.deleteDHCPOptions(ctx, net.ID, "v4"); err != nil {
			return err
		}
	}
	if net.DHCP6Enabled && net.IPv6Prefix != "" {
		opts, err := buildDHCPv6Options(net)
		if err != nil {
			return err
		}
		if _, err := c.ensureDHCPOptions(ctx, net.ID, "v6", net.IPv6Prefix, opts); err != nil {
			return err
		}
	} else {
		if err := c.deleteDHCPOptions(ctx, net.ID, "v6"); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) ensureExternalGateway(ctx context.Context, lr string, net NetworkDesiredState) error {
	if !catalog.ValidUUID(net.ExternalProviderNetworkID) {
		return errors.New("invalid external provider network configuration")
	}
	if err := validatePhysicalNetworkName(net.ExternalPhysicalNetwork); err != nil {
		return err
	}
	extLS := ExternalSwitchName(net.ExternalProviderNetworkID)
	if err := c.run(ctx, "--may-exist", "ls-add", extLS); err != nil {
		return err
	}
	ln := ExternalLocalnetName(net.ExternalProviderNetworkID)
	if err := c.run(ctx, "--may-exist", "lsp-add", extLS, ln); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-type", ln, "localnet"); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-addresses", ln, "unknown"); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-options", ln, "network_name="+net.ExternalPhysicalNetwork); err != nil {
		return err
	}
	if net.ExternalVLANID > 0 {
		if err := c.run(ctx, "set", "Logical_Switch_Port", ln, "tag="+strconv.Itoa(net.ExternalVLANID)); err != nil {
			return err
		}
	}

	extPrefixBits := 24
	if prefix, err := netip.ParsePrefix(net.ExternalIPv4CIDR); err == nil {
		extPrefixBits = prefix.Bits()
	}
	lrpExt := RouterExtPortName(net.ID)
	if err := c.run(ctx, "--may-exist", "lrp-add", lr, lrpExt, deterministicRouterMAC("ext-"+net.ID),
		fmt.Sprintf("%s/%d", net.SNATIP, extPrefixBits)); err != nil {
		return err
	}
	desiredChassis := make(map[string]struct{}, len(net.GatewayChassis))
	for i, chassis := range net.GatewayChassis {
		if err := validateChassisName(chassis); err != nil {
			return err
		}
		desiredChassis[chassis] = struct{}{}
		prio := len(net.GatewayChassis) - i
		if prio < 1 {
			prio = 1
		}
		if err := c.run(ctx, "lrp-set-gateway-chassis", lrpExt, chassis, strconv.Itoa(prio)); err != nil {
			return err
		}
	}
	if err := c.pruneStaleGatewayChassis(ctx, lrpExt, desiredChassis); err != nil {
		return err
	}
	lspExt := SwitchExtPortName(net.ID)
	if err := c.run(ctx, "--may-exist", "lsp-add", extLS, lspExt); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-type", lspExt, "router"); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-addresses", lspExt, "router"); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-options", lspExt, "router-port="+lrpExt); err != nil {
		return err
	}
	if net.ExternalIPv4Gateway != "" {
		if err := c.run(ctx, "--may-exist", "lr-route-add", lr, "0.0.0.0/0", net.ExternalIPv4Gateway); err != nil {
			return err
		}
	}
	if net.IPv4CIDR != "" {
		if err := c.run(ctx, "--may-exist", "lr-nat-add", lr, "snat", net.SNATIP, net.IPv4CIDR); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) DeleteNetwork(ctx context.Context, net NetworkDesiredState) error {
	if !catalog.ValidUUID(net.ID) {
		return errors.New("invalid network UUID")
	}
	if net.Topology == "routed" {
		if err := c.run(ctx, "--if-exists", "lrp-del", RouterPortName(net.ID)); err != nil {
			return err
		}
		if net.VPCID == "" {
			if net.ExternalProviderNetworkID != "" {
				if err := c.run(ctx, "--if-exists", "lsp-del", SwitchExtPortName(net.ID)); err != nil {
					return err
				}
			}
			if err := c.run(ctx, "--if-exists", "lr-del", TenantRouterName(net.ID)); err != nil {
				return err
			}
		}
	}
	if err := c.run(ctx, "--if-exists", "ls-del", SwitchName(net.ID)); err != nil {
		return err
	}
	if err := c.deleteDHCPOptions(ctx, net.ID, "v4"); err != nil {
		return err
	}
	if err := c.deleteDHCPOptions(ctx, net.ID, "v6"); err != nil {
		return err
	}
	if net.VPCID == "" {
		return c.DeleteDNSZone(ctx, "network:"+net.ID)
	}
	return nil
}

type fallbackACL struct {
	dir     string
	prio    string
	match   string
	verdict string
}

func defaultPortFallbackACLs(lsp string) []fallbackACL {
	infra := strconv.Itoa(defaultSecurityGroupInfraAllowPriority)
	deny := strconv.Itoa(defaultSecurityGroupDenyPriority)
	inMatch := `inport == "` + lsp + `"`
	outMatch := `outport == "` + lsp + `"`
	return []fallbackACL{
		{"from-lport", infra, inMatch + " && ip4 && udp.src == 68 && udp.dst == 67", "allow"},
		{"from-lport", infra, inMatch + " && ip6 && udp.src == 546 && udp.dst == 547", "allow"},
		{"from-lport", infra, inMatch + " && ip6 && (nd_rs || nd_ns || nd_na)", "allow"},
		{"to-lport", infra, outMatch + " && ip6 && (nd_ra || nd_ns || nd_na)", "allow"},
		{"from-lport", deny, inMatch + " && ip4", "drop"},
		{"from-lport", deny, inMatch + " && ip6", "drop"},
		{"to-lport", deny, outMatch + " && ip4", "drop"},
		{"to-lport", deny, outMatch + " && ip6", "drop"},
	}
}

func (c *Client) ensurePortFallbackACLs(ctx context.Context, ls, lsp string, install bool) error {
	for _, acl := range defaultPortFallbackACLs(lsp) {
		if install {
			if err := c.run(ctx, "--may-exist", "acl-add", ls, acl.dir, acl.prio, acl.match, acl.verdict); err != nil {
				return err
			}
		} else {
			if err := c.run(ctx, "--if-exists", "acl-del", ls, acl.dir, acl.prio, acl.match); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Client) EnsurePort(ctx context.Context, port PortDesiredState) error {
	if !catalog.ValidUUID(port.ID) || !catalog.ValidUUID(port.NetworkID) || strings.TrimSpace(port.MAC) == "" {
		return errors.New("invalid port specification")
	}
	ls := SwitchName(port.NetworkID)
	lsp := PortName(port.ID)
	if err := c.run(ctx, "--may-exist", "lsp-add", ls, lsp); err != nil {
		return err
	}
	addrs := append([]string(nil), port.Addresses...)
	hasV4 := hasIPFamily(addrs, false)
	hasV6 := hasIPFamily(addrs, true)
	if port.RAEnabled && !port.DHCP6Enabled && port.IPv6Prefix != "" && !hasV6 {
		if eui, err := EUI64IPv6(port.IPv6Prefix, port.MAC); err == nil {
			addrs = append(addrs, eui)
			hasV6 = true
		}
	}
	addrEntry := port.MAC
	if len(addrs) > 0 {
		addrEntry = port.MAC + " " + strings.Join(addrs, " ")
	}
	if err := c.run(ctx, "lsp-set-addresses", lsp, addrEntry); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-port-security", lsp, addrEntry); err != nil {
		return err
	}
	if err := c.ensurePortFallbackACLs(ctx, ls, lsp, true); err != nil {
		return err
	}
	if port.DHCP4Enabled && hasV4 {
		uuids, err := c.findDHCPOptions(ctx, port.NetworkID, "v4")
		if err != nil {
			return err
		}
		if len(uuids) == 0 {
			return fmt.Errorf("DHCPv4 options not provisioned for network %s", port.NetworkID)
		}
		if err := c.run(ctx, "lsp-set-dhcpv4-options", lsp, uuids[0]); err != nil {
			return err
		}
	} else {
		if err := c.run(ctx, "clear", "Logical_Switch_Port", lsp, "dhcpv4_options"); err != nil {
			return err
		}
	}
	if port.DHCP6Enabled && hasV6 {
		uuids, err := c.findDHCPOptions(ctx, port.NetworkID, "v6")
		if err != nil {
			return err
		}
		if len(uuids) == 0 {
			return fmt.Errorf("DHCPv6 options not provisioned for network %s", port.NetworkID)
		}
		if err := c.run(ctx, "lsp-set-dhcpv6-options", lsp, uuids[0]); err != nil {
			return err
		}
	} else {
		if err := c.run(ctx, "clear", "Logical_Switch_Port", lsp, "dhcpv6_options"); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) DeletePort(ctx context.Context, port PortDesiredState) error {
	if !catalog.ValidUUID(port.ID) {
		return errors.New("invalid port UUID")
	}
	if catalog.ValidUUID(port.NetworkID) {
		_ = c.ensurePortFallbackACLs(ctx, SwitchName(port.NetworkID), PortName(port.ID), false)
	}
	return c.run(ctx, "--if-exists", "lsp-del", PortName(port.ID))
}

func (c *Client) EnsureSecurityGroup(ctx context.Context, sg SecurityGroupDesiredState) error {
	if !catalog.ValidUUID(sg.ID) {
		return errors.New("invalid security group UUID")
	}
	pg := PortGroupName(sg.ID)
	type aclSpec struct {
		dir      string
		priority int
		match    string
		verdict  string
	}
	for _, pid := range sg.PortIDs {
		if !catalog.ValidUUID(pid) {
			return errors.New("invalid port UUID in security group")
		}
	}
	// Build every ACL before touching OVN so an invalid rule cannot remove
	// existing rules or leave the port group without default-deny rules.
	acls := make([]aclSpec, 0, len(sg.Rules)+8)
	for _, rule := range sg.Rules {
		dir, match, verdict, err := BuildACLMatch(pg, rule)
		if err != nil {
			return err
		}
		prio := rule.Priority
		if prio < 2 {
			prio = 2
		} else if prio > 32767 {
			prio = 32767
		}
		acls = append(acls, aclSpec{dir: dir, priority: prio, match: match, verdict: verdict})
	}
	// Allow DHCPv4, DHCPv6, and IPv6 Neighbor Discovery / Router Solicitation
	// above default-deny so ports remain reachable and can acquire leases.
	acls = append(acls,
		aclSpec{dir: "from-lport", priority: defaultSecurityGroupInfraAllowPriority, match: "inport == @" + pg + " && ip4 && udp.src == 68 && udp.dst == 67", verdict: "allow"},
		aclSpec{dir: "from-lport", priority: defaultSecurityGroupInfraAllowPriority, match: "inport == @" + pg + " && ip6 && udp.src == 546 && udp.dst == 547", verdict: "allow"},
		aclSpec{dir: "from-lport", priority: defaultSecurityGroupInfraAllowPriority, match: "inport == @" + pg + " && ip6 && (nd_rs || nd_ns || nd_na)", verdict: "allow"},
		aclSpec{dir: "to-lport", priority: defaultSecurityGroupInfraAllowPriority, match: "outport == @" + pg + " && ip6 && (nd_ra || nd_ns || nd_na)", verdict: "allow"},
	)
	// Default-deny IPv4 and IPv6 ingress and egress at the lowest priority.
	// Explicit rules with higher priorities override these defaults.
	for _, direction := range []string{"ingress", "egress"} {
		for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
			rule := SecurityGroupRule{
				Direction:  direction,
				Priority:   defaultSecurityGroupDenyPriority,
				Action:     "deny",
				Protocol:   "any",
				RemoteCIDR: cidr,
			}
			dir, match, verdict, err := BuildACLMatch(pg, rule)
			if err != nil {
				return err
			}
			acls = append(acls, aclSpec{dir: dir, priority: rule.Priority, match: match, verdict: verdict})
		}
	}
	// Check whether the Port_Group exists before calling pg-add; older OVN has
	// no --may-exist on pg-add and modern OVN rejects duplicates with a
	// "constraint violation" / "identical values" transaction error rather than
	// "already exists".
	existingPG, err := c.runner.Run(ctx, "--if-exists", "get", "Port_Group", pg, "_uuid")
	if err != nil {
		return fmt.Errorf("ovn-nbctl get Port_Group %s: %w (%s)", pg, err, strings.TrimSpace(string(existingPG)))
	}
	if strings.TrimSpace(string(existingPG)) == "" {
		if out, err := c.runner.Run(ctx, "pg-add", pg); err != nil {
			msg := strings.ToLower(string(out))
			if !strings.Contains(msg, "already exists") && !strings.Contains(msg, "constraint violation") && !strings.Contains(msg, "identical values") {
				return fmt.Errorf("ovn-nbctl pg-add: %w (%s)", err, strings.TrimSpace(string(out)))
			}
		}
	}
	// Update ports and replace all ACLs in one ovn-nbctl transaction (commands
	// separated by "--"). On failure the transaction rolls back, leaving the
	// previous ports and ACLs intact rather than exposing a default-allow gap.
	args := make([]string, 0, 4+len(sg.PortIDs)+len(acls)*10)
	if len(sg.PortIDs) == 0 {
		args = append(args, "clear", "Port_Group", pg, "ports")
	} else {
		args = append(args, "pg-set-ports", pg)
		for _, pid := range sg.PortIDs {
			args = append(args, PortName(pid))
		}
	}
	args = append(args, "--", "--type=port-group", "acl-del", pg)
	for _, acl := range acls {
		args = append(args, "--", "--type=port-group", "--may-exist", "acl-add", pg, acl.dir, strconv.Itoa(acl.priority), acl.match, acl.verdict)
	}
	if err := c.run(ctx, args...); err != nil {
		return err
	}
	return nil
}

func (c *Client) DeleteSecurityGroup(ctx context.Context, sgID string) error {
	if !catalog.ValidUUID(sgID) {
		return errors.New("invalid security group UUID")
	}
	if err := c.run(ctx, "pg-del", PortGroupName(sgID)); err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "no row") || strings.Contains(msg, "not found") || strings.Contains(msg, "does not exist") {
			return nil
		}
		return err
	}
	return nil
}

func (c *Client) EnsureFloatingIP(ctx context.Context, fip FloatingIPDesiredState) error {
	if !catalog.ValidUUID(fip.ID) || strings.TrimSpace(fip.Address) == "" {
		return errors.New("invalid floating IP specification")
	}
	if fip.NetworkID == "" && fip.VPCID == "" {
		return nil
	}
	lr := TenantRouterName(fip.NetworkID)
	if fip.VPCID != "" {
		lr = VPCRouterName(fip.VPCID)
	} else if !catalog.ValidUUID(fip.NetworkID) {
		return errors.New("invalid network UUID for floating IP")
	}
	if err := c.run(ctx, "--if-exists", "lr-nat-del", lr, "dnat_and_snat", fip.Address); err != nil {
		return err
	}
	if fip.FixedIP == "" {
		return nil
	}
	return c.run(ctx, "--may-exist", "lr-nat-add", lr, "dnat_and_snat", fip.Address, fip.FixedIP)
}

func (c *Client) DeleteFloatingIP(ctx context.Context, fip FloatingIPDesiredState) error {
	if !catalog.ValidUUID(fip.ID) {
		return errors.New("invalid floating IP UUID")
	}
	if (fip.NetworkID == "" && fip.VPCID == "") || strings.TrimSpace(fip.Address) == "" {
		return nil
	}
	lr := TenantRouterName(fip.NetworkID)
	if fip.VPCID != "" {
		lr = VPCRouterName(fip.VPCID)
	}
	return c.run(ctx, "--if-exists", "lr-nat-del", lr, "dnat_and_snat", fip.Address)
}

func (c *Client) EnsureVPC(ctx context.Context, vpc VPCDesiredState) error {
	if !catalog.ValidUUID(vpc.ID) || !catalog.ValidUUID(vpc.ZoneID) {
		return errors.New("invalid VPC or zone UUID")
	}
	if vpc.ExternalProviderNetworkID != "" && vpc.SNATIP != "" {
		if !catalog.ValidUUID(vpc.ExternalProviderNetworkID) {
			return errors.New("invalid external provider network configuration")
		}
		if err := validatePhysicalNetworkName(vpc.ExternalPhysicalNetwork); err != nil {
			return err
		}
	}
	lr := VPCRouterName(vpc.ID)
	if err := c.run(ctx, "--may-exist", "lr-add", lr); err != nil {
		return err
	}
	if vpc.ExternalProviderNetworkID != "" && vpc.SNATIP != "" {
		extLS := ExternalSwitchName(vpc.ExternalProviderNetworkID)
		if err := c.run(ctx, "--may-exist", "ls-add", extLS); err != nil {
			return err
		}
		ln := ExternalLocalnetName(vpc.ExternalProviderNetworkID)
		if err := c.run(ctx, "--may-exist", "lsp-add", extLS, ln); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-type", ln, "localnet"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-addresses", ln, "unknown"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-options", ln, "network_name="+vpc.ExternalPhysicalNetwork); err != nil {
			return err
		}
		if vpc.ExternalVLANID > 0 {
			if err := c.run(ctx, "set", "Logical_Switch_Port", ln, "tag="+strconv.Itoa(vpc.ExternalVLANID)); err != nil {
				return err
			}
		}
		extPrefixBits := 24
		if prefix, err := netip.ParsePrefix(vpc.ExternalIPv4CIDR); err == nil {
			extPrefixBits = prefix.Bits()
		}
		lrpExt := VPCRouterExtPortName(vpc.ID)
		if err := c.run(ctx, "--may-exist", "lrp-add", lr, lrpExt, deterministicRouterMAC("ext-vpc-"+vpc.ID),
			fmt.Sprintf("%s/%d", vpc.SNATIP, extPrefixBits)); err != nil {
			return err
		}
		desiredChassis := make(map[string]struct{}, len(vpc.GatewayChassis))
		for i, chassis := range vpc.GatewayChassis {
			if err := validateChassisName(chassis); err != nil {
				return err
			}
			desiredChassis[chassis] = struct{}{}
			prio := len(vpc.GatewayChassis) - i
			if prio < 1 {
				prio = 1
			}
			if err := c.run(ctx, "lrp-set-gateway-chassis", lrpExt, chassis, strconv.Itoa(prio)); err != nil {
				return err
			}
		}
		if err := c.pruneStaleGatewayChassis(ctx, lrpExt, desiredChassis); err != nil {
			return err
		}
		lspExt := VPCSwitchExtPortName(vpc.ID)
		if err := c.run(ctx, "--may-exist", "lsp-add", extLS, lspExt); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-type", lspExt, "router"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-addresses", lspExt, "router"); err != nil {
			return err
		}
		if err := c.run(ctx, "lsp-set-options", lspExt, "router-port="+lrpExt); err != nil {
			return err
		}
		if vpc.CIDR != "" {
			if err := c.run(ctx, "--may-exist", "lr-nat-add", lr, "snat", vpc.SNATIP, vpc.CIDR); err != nil {
				return err
			}
		}
	}
	desiredRoutes := make(map[string]string, len(vpc.Routes)+1)
	if vpc.ExternalProviderNetworkID != "" && vpc.ExternalIPv4Gateway != "" {
		desiredRoutes["0.0.0.0/0"] = vpc.ExternalIPv4Gateway
	}
	for _, r := range vpc.Routes {
		if prefix, err := netip.ParsePrefix(r.DestinationCIDR); err == nil {
			desiredRoutes[prefix.Masked().String()] = r.NextHop
		}
	}
	routeListOut, err := c.runner.Run(ctx, "lr-route-list", lr)
	if err != nil {
		msg := strings.TrimSpace(string(routeListOut))
		if msg == "" {
			return fmt.Errorf("ovn-nbctl lr-route-list %s: %w", lr, err)
		}
		return fmt.Errorf("ovn-nbctl lr-route-list %s: %w: %s", lr, err, msg)
	}
	for _, line := range strings.Split(string(routeListOut), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		prefix, err1 := netip.ParsePrefix(fields[0])
		nh, err2 := netip.ParseAddr(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		// Preserve transit routes managed by VPC peering (169.254.0.0/16).
		if nh.IsLinkLocalUnicast() {
			continue
		}
		key := prefix.Masked().String()
		if wantNH, ok := desiredRoutes[key]; !ok || wantNH != nh.String() {
			if err := c.run(ctx, "--if-exists", "lr-route-del", lr, key, nh.String()); err != nil {
				return err
			}
		}
	}
	if vpc.ExternalProviderNetworkID != "" && vpc.ExternalIPv4Gateway != "" {
		if err := c.run(ctx, "--may-exist", "lr-route-add", lr, "0.0.0.0/0", vpc.ExternalIPv4Gateway); err != nil {
			return err
		}
	}
	for _, r := range vpc.Routes {
		if err := c.run(ctx, "--may-exist", "lr-route-add", lr, r.DestinationCIDR, r.NextHop); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) DeleteVPC(ctx context.Context, vpc VPCDesiredState) error {
	if !catalog.ValidUUID(vpc.ID) {
		return errors.New("invalid VPC UUID")
	}
	if vpc.ExternalProviderNetworkID != "" {
		if err := c.run(ctx, "--if-exists", "lsp-del", VPCSwitchExtPortName(vpc.ID)); err != nil {
			return err
		}
	}
	if err := c.run(ctx, "--if-exists", "lr-del", VPCRouterName(vpc.ID)); err != nil {
		return err
	}
	return c.DeleteDNSZone(ctx, "vpc:"+vpc.ID)
}

func peeringHostIPs(transitCIDR string) (ipA, ipB string, bits int, err error) {
	prefix, err := netip.ParsePrefix(transitCIDR)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() != 30 {
		return "", "", 0, fmt.Errorf("invalid transit CIDR %q", transitCIDR)
	}
	a := prefix.Addr().Next()
	b := a.Next()
	return a.String(), b.String(), prefix.Bits(), nil
}

func (c *Client) EnsureVPCPeering(ctx context.Context, p VPCPeeringDesiredState) error {
	if !catalog.ValidUUID(p.ID) || !catalog.ValidUUID(p.VPCAID) || !catalog.ValidUUID(p.VPCBID) {
		return errors.New("invalid VPC peering UUIDs")
	}
	ipA, ipB, bits, err := peeringHostIPs(p.TransitCIDR)
	if err != nil {
		return err
	}
	lrA := VPCRouterName(p.VPCAID)
	lrB := VPCRouterName(p.VPCBID)
	lrpA := PeerPortAName(p.ID)
	lrpB := PeerPortBName(p.ID)
	if err := c.run(ctx, "--may-exist", "lrp-add", lrA, lrpA, deterministicRouterMAC("peera-"+p.ID), fmt.Sprintf("%s/%d", ipA, bits), "peer="+lrpB); err != nil {
		return err
	}
	if err := c.run(ctx, "--may-exist", "lrp-add", lrB, lrpB, deterministicRouterMAC("peerb-"+p.ID), fmt.Sprintf("%s/%d", ipB, bits), "peer="+lrpA); err != nil {
		return err
	}
	if p.VPCBCIDR != "" {
		if err := c.run(ctx, "--may-exist", "lr-route-add", lrA, p.VPCBCIDR, ipB); err != nil {
			return err
		}
	}
	if p.VPCACIDR != "" {
		if err := c.run(ctx, "--may-exist", "lr-route-add", lrB, p.VPCACIDR, ipA); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) DeleteVPCPeering(ctx context.Context, p VPCPeeringDesiredState) error {
	if !catalog.ValidUUID(p.ID) {
		return errors.New("invalid VPC peering UUID")
	}
	if strings.TrimSpace(p.TransitCIDR) != "" {
		ipA, ipB, _, err := peeringHostIPs(p.TransitCIDR)
		if err != nil {
			return err
		}
		if p.VPCBCIDR != "" {
			if err := c.run(ctx, "--if-exists", "lr-route-del", VPCRouterName(p.VPCAID), p.VPCBCIDR, ipB); err != nil {
				return err
			}
		}
		if p.VPCACIDR != "" {
			if err := c.run(ctx, "--if-exists", "lr-route-del", VPCRouterName(p.VPCBID), p.VPCACIDR, ipA); err != nil {
				return err
			}
		}
	}
	if err := c.run(ctx, "--if-exists", "lrp-del", PeerPortAName(p.ID)); err != nil {
		return err
	}
	return c.run(ctx, "--if-exists", "lrp-del", PeerPortBName(p.ID))
}

func (c *Client) EnsureLoadBalancer(ctx context.Context, lb LoadBalancerDesiredState) error {
	if !catalog.ValidUUID(lb.ID) || (!catalog.ValidUUID(lb.VPCID) && len(lb.SubnetIDs) == 0) || strings.TrimSpace(lb.VIP) == "" {
		return errors.New("invalid load balancer specification")
	}
	name := LoadBalancerName(lb.ID)
	if len(lb.Backends) == 0 {
		return c.run(ctx, "--if-exists", "lb-del", name)
	}
	vip := fmt.Sprintf("%s:%d", lb.VIP, lb.VIPPort)
	targets := make([]string, 0, len(lb.Backends))
	for _, b := range lb.Backends {
		targets = append(targets, fmt.Sprintf("%s:%d", b.IP, b.Port))
	}
	// Replace the load balancer and its attachments in one atomic ovn-nbctl
	// transaction so a transient failure never leaves the VIP removed.
	args := []string{
		"--if-exists", "lb-del", name,
		"--", "lb-add", name, vip, strings.Join(targets, ","), lb.Protocol,
	}
	router := strings.TrimSpace(lb.RouterName)
	if catalog.ValidUUID(lb.VPCID) {
		router = VPCRouterName(lb.VPCID)
	}
	if router != "" {
		args = append(args, "--", "lr-lb-add", router, name)
	}
	for _, subnetID := range lb.SubnetIDs {
		args = append(args, "--", "ls-lb-add", SwitchName(subnetID), name)
	}
	return c.run(ctx, args...)
}

func (c *Client) DeleteLoadBalancer(ctx context.Context, lb LoadBalancerDesiredState) error {
	if !catalog.ValidUUID(lb.ID) {
		return errors.New("invalid load balancer UUID")
	}
	return c.run(ctx, "--if-exists", "lb-del", LoadBalancerName(lb.ID))
}

func (c *Client) EnsurePortForwardingRule(ctx context.Context, pf PortForwardingRuleDesiredState) error {
	if !catalog.ValidUUID(pf.ID) || strings.TrimSpace(pf.PublicIP) == "" || strings.TrimSpace(pf.TargetIP) == "" ||
		(pf.Protocol != "tcp" && pf.Protocol != "udp") ||
		pf.PublicPort < 1 || pf.PublicPort > 65535 || pf.PrivatePort < 1 || pf.PrivatePort > 65535 {
		return errors.New("invalid port forwarding specification")
	}
	router := ""
	switch {
	case catalog.ValidUUID(pf.VPCID):
		router = VPCRouterName(pf.VPCID)
	case catalog.ValidUUID(pf.NetworkID):
		router = TenantRouterName(pf.NetworkID)
	default:
		return errors.New("floating IP is not associated with a routed network or VPC")
	}
	name := PortForwardingRuleName(pf.ID)
	vip := fmt.Sprintf("%s:%d", pf.PublicIP, pf.PublicPort)
	target := fmt.Sprintf("%s:%d", pf.TargetIP, pf.PrivatePort)
	return c.run(ctx,
		"--if-exists", "lb-del", name,
		"--", "lb-add", name, vip, target, pf.Protocol,
		"--", "lr-lb-add", router, name,
	)
}

func (c *Client) DeletePortForwardingRule(ctx context.Context, pf PortForwardingRuleDesiredState) error {
	if !catalog.ValidUUID(pf.ID) {
		return errors.New("invalid port forwarding rule UUID")
	}
	return c.run(ctx, "--if-exists", "lb-del", PortForwardingRuleName(pf.ID))
}

func BuildACLMatch(pgName string, rule SecurityGroupRule) (dir, match, verdict string, err error) {
	prefix, err := netip.ParsePrefix(rule.RemoteCIDR)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid remote CIDR %q: %w", rule.RemoteCIDR, err)
	}
	ipField := "ip4"
	if prefix.Addr().Is6() {
		ipField = "ip6"
	}
	var clauses []string
	switch rule.Direction {
	case "ingress":
		dir = "to-lport"
		clauses = append(clauses, "outport == @"+pgName, ipField+".src == "+prefix.Masked().String())
	case "egress":
		dir = "from-lport"
		clauses = append(clauses, "inport == @"+pgName, ipField+".dst == "+prefix.Masked().String())
	default:
		return "", "", "", fmt.Errorf("unsupported rule direction %q", rule.Direction)
	}
	switch rule.Protocol {
	case "any":
	case "tcp", "udp":
		clauses = append(clauses, rule.Protocol)
		if rule.PortStart != nil && rule.PortEnd != nil {
			if *rule.PortStart == *rule.PortEnd {
				clauses = append(clauses, fmt.Sprintf("%s.dst == %d", rule.Protocol, *rule.PortStart))
			} else {
				clauses = append(clauses, fmt.Sprintf("%s.dst >= %d && %s.dst <= %d", rule.Protocol, *rule.PortStart, rule.Protocol, *rule.PortEnd))
			}
		}
	case "icmp":
		if !prefix.Addr().Is4() {
			return "", "", "", fmt.Errorf("icmp requires an IPv4 remote CIDR")
		}
		clauses = append(clauses, "icmp4")
	case "icmpv6":
		if !prefix.Addr().Is6() {
			return "", "", "", fmt.Errorf("icmpv6 requires an IPv6 remote CIDR")
		}
		clauses = append(clauses, "icmp6")
	default:
		return "", "", "", fmt.Errorf("unsupported rule protocol %q", rule.Protocol)
	}
	switch rule.Action {
	case "allow":
		verdict = "allow-related"
	case "deny":
		verdict = "drop"
	default:
		return "", "", "", fmt.Errorf("unsupported rule action %q", rule.Action)
	}
	return dir, strings.Join(clauses, " && "), verdict, nil
}

func (c *Client) pruneStaleGatewayChassis(ctx context.Context, lrpExt string, desired map[string]struct{}) error {
	out, err := c.runner.Run(ctx, "--if-exists", "lrp-get-gateway-chassis", lrpExt)
	if err != nil {
		return fmt.Errorf("ovn-nbctl lrp-get-gateway-chassis: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	prefix := lrpExt + "_"
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		chassis := strings.TrimPrefix(fields[0], prefix)
		if chassis == "" {
			continue
		}
		if _, keep := desired[chassis]; keep {
			continue
		}
		if err := c.run(ctx, "--if-exists", "lrp-del-gateway-chassis", lrpExt, chassis); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) run(ctx context.Context, args ...string) error {
	out, err := c.runner.Run(ctx, args...)
	if err != nil {
		return fmt.Errorf("ovn-nbctl %s: %w (%s)", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func deterministicRouterMAC(networkID string) string {
	sum := sha256.Sum256([]byte("latticeve-lrp-" + strings.ToLower(networkID)))
	// Set locally-administered unicast bit.
	b0 := (sum[0] & 0xfe) | 0x02
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b0, sum[1], sum[2], sum[3], sum[4], sum[5])
}

// EUI64IPv6 computes the SLAAC EUI-64 IPv6 address for a /64 prefix and 6-byte MAC.
func EUI64IPv6(prefixText, macText string) (string, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(prefixText))
	if err != nil || !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() != 64 {
		return "", fmt.Errorf("invalid IPv6 /64 prefix %q", prefixText)
	}
	hw, err := net.ParseMAC(strings.TrimSpace(macText))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("invalid 6-byte MAC %q", macText)
	}
	ip := prefix.Masked().Addr().As16()
	ip[8] = hw[0] ^ 0x02
	ip[9] = hw[1]
	ip[10] = hw[2]
	ip[11] = 0xff
	ip[12] = 0xfe
	ip[13] = hw[3]
	ip[14] = hw[4]
	ip[15] = hw[5]
	return netip.AddrFrom16(ip).String(), nil
}

// LastUsableIPv4 returns the last usable host address in an IPv4 prefix
// (matching OVN DHCPv4 fallback server_id selection).
func LastUsableIPv4(prefix netip.Prefix) netip.Addr {
	ip4 := prefix.Masked().Addr().As4()
	u := binary.BigEndian.Uint32(ip4[:])
	hostMask := (uint64(1) << (32 - prefix.Bits())) - 1
	bcast := uint64(u) | hostMask
	var target uint32
	switch {
	case prefix.Bits() == 32:
		target = u
	case prefix.Bits() == 31:
		target = uint32(bcast)
	default:
		target = uint32(bcast - 1)
	}
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], target)
	return netip.AddrFrom4(out)
}

// DHCPv4ReservedServerIP returns the extra IPv4 address OVN uses as the
// DHCPv4 server_id when a DHCPv4-enabled subnet has no IPv4 gateway.
func DHCPv4ReservedServerIP(prefix netip.Prefix, gateway string, dhcp4Enabled bool) (netip.Addr, bool) {
	if !dhcp4Enabled || strings.TrimSpace(gateway) != "" || !prefix.IsValid() || !prefix.Addr().Is4() {
		return netip.Addr{}, false
	}
	return LastUsableIPv4(prefix), true
}

func lastUsableIPv4(prefix netip.Prefix) string {
	return LastUsableIPv4(prefix).String()
}

func hasIPFamily(addresses []string, wantV6 bool) bool {
	for _, raw := range addresses {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.IsValid() {
			continue
		}
		if wantV6 && addr.Is6() && !addr.Is4In6() {
			return true
		}
		if !wantV6 && addr.Is4() {
			return true
		}
	}
	return false
}

func buildDHCPv4Options(net NetworkDesiredState) ([]string, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(net.IPv4CIDR))
	if err != nil || !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix.Bits() > 32 {
		return nil, fmt.Errorf("invalid IPv4 CIDR %q for DHCPv4", net.IPv4CIDR)
	}
	gw := strings.TrimSpace(net.IPv4Gateway)
	serverID := gw
	if serverID == "" {
		serverID = lastUsableIPv4(prefix)
	} else {
		addr, err := netip.ParseAddr(serverID)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("invalid IPv4 gateway %q for DHCPv4", net.IPv4Gateway)
		}
	}
	opts := []string{
		"dns_server=" + defaultDHCPv4DNS,
		"lease_time=" + defaultDHCPLeaseTime,
	}
	if net.MTU > 0 {
		opts = append(opts, "mtu="+strconv.Itoa(net.MTU))
	}
	if gw != "" {
		opts = append(opts, "router="+gw)
	}
	opts = append(opts,
		"server_id="+serverID,
		"server_mac="+deterministicRouterMAC(net.ID),
	)
	return opts, nil
}

func buildDHCPv6Options(net NetworkDesiredState) ([]string, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(net.IPv6Prefix))
	if err != nil || !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return nil, fmt.Errorf("invalid IPv6 prefix %q for DHCPv6", net.IPv6Prefix)
	}
	return []string{
		"dns_server=" + defaultDHCPv6DNS,
		"server_id=" + deterministicRouterMAC(net.ID),
	}, nil
}

func (c *Client) findDHCPOptions(ctx context.Context, networkID, family string) ([]string, error) {
	out, err := c.runner.Run(ctx,
		"--bare", "--columns=_uuid", "find", "DHCP_Options",
		"external_ids:latticeve_network_id="+strings.ToLower(networkID),
		"external_ids:latticeve_ip_family="+family,
	)
	if err != nil {
		return nil, fmt.Errorf("ovn-nbctl find DHCP_Options: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	var uuids []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			uuids = append(uuids, line)
		}
	}
	return uuids, nil
}

func (c *Client) ensureDHCPOptions(ctx context.Context, networkID, family, cidr string, opts []string) (string, error) {
	uuids, err := c.findDHCPOptions(ctx, networkID, family)
	if err != nil {
		return "", err
	}
	var uuid string
	if len(uuids) == 0 {
		if err := c.run(ctx,
			"dhcp-options-create", cidr,
			"latticeve_network_id="+strings.ToLower(networkID),
			"latticeve_ip_family="+family,
		); err != nil {
			return "", err
		}
		uuids, err = c.findDHCPOptions(ctx, networkID, family)
		if err != nil {
			return "", err
		}
		if len(uuids) == 0 {
			return "", errors.New("ovn-nbctl dhcp-options-create did not create a DHCP_Options row")
		}
		uuid = uuids[0]
	} else {
		uuid = uuids[0]
		if err := c.run(ctx, "set", "DHCP_Options", uuid, fmt.Sprintf("cidr=%q", cidr)); err != nil {
			return "", err
		}
		for _, dup := range uuids[1:] {
			_ = c.run(ctx, "dhcp-options-del", dup)
		}
	}
	args := append([]string{"dhcp-options-set-options", uuid}, opts...)
	if err := c.run(ctx, args...); err != nil {
		return "", err
	}
	return uuid, nil
}

func (c *Client) deleteDHCPOptions(ctx context.Context, networkID, family string) error {
	uuids, err := c.findDHCPOptions(ctx, networkID, family)
	if err != nil {
		return err
	}
	for _, uuid := range uuids {
		if err := c.run(ctx, "dhcp-options-del", uuid); err != nil {
			return err
		}
	}
	return nil
}
