package ovn

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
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
	ID              string
	ZoneID          string
	Topology        string
	IPv4CIDR        string
	IPv4Gateway     string
	IPv6Prefix      string
	IPv6Gateway     string
	PhysicalNetwork string
	VLANID          int
	MTU             int
	State           string
	Generation      int64
}

type PortDesiredState struct {
	ID               string
	NetworkID        string
	MAC              string
	State            string
	Addresses        []string
	SecurityGroupIDs []string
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
	Rules      []SecurityGroupRule
	PortIDs    []string
	Generation int64
}

func SwitchName(networkID string) string          { return "ls-" + strings.ToLower(networkID) }
func LocalnetPortName(networkID string) string    { return "ln-" + strings.ToLower(networkID) }
func RouterName(zoneID string) string             { return "lr-zone-" + strings.ToLower(zoneID) }
func RouterPortName(networkID string) string      { return "lrp-" + strings.ToLower(networkID) }
func SwitchRouterPortName(networkID string) string { return "lsp-rtr-" + strings.ToLower(networkID) }
func PortName(portID string) string               { return strings.ToLower(portID) }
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

func (c *Client) EnsureNetwork(ctx context.Context, net NetworkDesiredState) error {
	if !catalog.ValidUUID(net.ID) || !catalog.ValidUUID(net.ZoneID) {
		return errors.New("invalid network or zone UUID")
	}
	ls := SwitchName(net.ID)
	if err := c.run(ctx, "--may-exist", "ls-add", ls); err != nil {
		return err
	}
	if net.PhysicalNetwork != "" {
		if strings.ContainsAny(net.PhysicalNetwork, " \t\r\n\x00=") {
			return errors.New("invalid physical network name")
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
		lr := RouterName(net.ZoneID)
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
	}
	return nil
}

func (c *Client) DeleteNetwork(ctx context.Context, net NetworkDesiredState) error {
	if !catalog.ValidUUID(net.ID) {
		return errors.New("invalid network UUID")
	}
	if net.Topology == "routed" {
		_ = c.run(ctx, "--if-exists", "lrp-del", RouterPortName(net.ID))
	}
	return c.run(ctx, "--if-exists", "ls-del", SwitchName(net.ID))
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
	addrEntry := port.MAC
	if len(port.Addresses) > 0 {
		addrEntry = port.MAC + " " + strings.Join(port.Addresses, " ")
	}
	if err := c.run(ctx, "lsp-set-addresses", lsp, addrEntry); err != nil {
		return err
	}
	if err := c.run(ctx, "lsp-set-port-security", lsp, addrEntry); err != nil {
		return err
	}
	return nil
}

func (c *Client) DeletePort(ctx context.Context, port PortDesiredState) error {
	if !catalog.ValidUUID(port.ID) {
		return errors.New("invalid port UUID")
	}
	return c.run(ctx, "--if-exists", "lsp-del", PortName(port.ID))
}

func (c *Client) EnsureSecurityGroup(ctx context.Context, sg SecurityGroupDesiredState) error {
	if !catalog.ValidUUID(sg.ID) {
		return errors.New("invalid security group UUID")
	}
	pg := PortGroupName(sg.ID)
	// pg-add has no --may-exist in older OVN; ignore "already exists" errors.
	if out, err := c.runner.Run(ctx, "pg-add", pg); err != nil {
		if !strings.Contains(strings.ToLower(string(out)), "already exists") {
			return fmt.Errorf("ovn-nbctl pg-add: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	if len(sg.PortIDs) == 0 {
		if err := c.run(ctx, "clear", "Port_Group", pg, "ports"); err != nil {
			return err
		}
	} else {
		args := make([]string, 0, 2+len(sg.PortIDs))
		args = append(args, "pg-set-ports", pg)
		for _, pid := range sg.PortIDs {
			args = append(args, PortName(pid))
		}
		if err := c.run(ctx, args...); err != nil {
			return err
		}
	}
	if err := c.run(ctx, "acl-del", pg); err != nil {
		return err
	}
	for _, rule := range sg.Rules {
		dir, match, verdict, err := BuildACLMatch(pg, rule)
		if err != nil {
			return err
		}
		if err := c.run(ctx, "--type=port-group", "acl-add", pg, dir, strconv.Itoa(rule.Priority), match, verdict); err != nil {
			return err
		}
	}
	return nil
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
		clauses = append(clauses, "icmp4")
	case "icmpv6":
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
