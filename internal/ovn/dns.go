package ovn

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

// DNSZoneDesiredState describes the OVN native DNS table row for a VPC or
// standalone network and the logical switches that should resolve from it.
type DNSZoneDesiredState struct {
	Scope     string
	SubnetIDs []string
	Records   map[string][]string
}

// DNSStore is an optional extension implemented by stores that compute OVN
// native DNS records for VPCs and standalone networks.
type DNSStore interface {
	ListDNSZonesToReconcile(ctx context.Context) ([]DNSZoneDesiredState, error)
}

func validateDNSScope(scope string) error {
	scope = strings.TrimSpace(scope)
	if strings.HasPrefix(scope, "vpc:") {
		if catalog.ValidUUID(strings.TrimPrefix(scope, "vpc:")) {
			return nil
		}
	} else if strings.HasPrefix(scope, "network:") {
		if catalog.ValidUUID(strings.TrimPrefix(scope, "network:")) {
			return nil
		}
	}
	return fmt.Errorf("invalid OVN DNS scope %q", scope)
}

func (c *Client) findDNSRows(ctx context.Context, scope string) ([]string, error) {
	out, err := c.runner.Run(ctx,
		"--bare", "--columns=_uuid", "find", "DNS",
		fmt.Sprintf("external_ids:latticeve_dns_scope=%q", strings.ToLower(scope)),
	)
	if err != nil {
		return nil, fmt.Errorf("ovn-nbctl find DNS: %w (%s)", err, strings.TrimSpace(string(out)))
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

// EnsureDNSZone reconciles a single scoped OVN DNS table row and attaches it
// to all provided logical switches. When Records is empty, any existing DNS
// row for the scope is removed after detaching it from the switches.
func (c *Client) EnsureDNSZone(ctx context.Context, zone DNSZoneDesiredState) error {
	scope := strings.ToLower(strings.TrimSpace(zone.Scope))
	if err := validateDNSScope(scope); err != nil {
		return err
	}
	uuids, err := c.findDNSRows(ctx, scope)
	if err != nil {
		return err
	}

	hosts := make([]string, 0, len(zone.Records))
	for host, ips := range zone.Records {
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "" || len(ips) == 0 {
			continue
		}
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	if len(hosts) == 0 {
		for _, subnetID := range zone.SubnetIDs {
			if !catalog.ValidUUID(subnetID) {
				continue
			}
			for _, uuid := range uuids {
				_ = c.run(ctx, "--if-exists", "remove", "Logical_Switch", SwitchName(subnetID), "dns_records", uuid)
			}
		}
		for _, uuid := range uuids {
			if err := c.run(ctx, "--if-exists", "destroy", "DNS", uuid); err != nil {
				return err
			}
		}
		return nil
	}

	var uuid string
	if len(uuids) == 0 {
		if err := c.run(ctx, "create", "DNS", fmt.Sprintf("external_ids:latticeve_dns_scope=%q", scope)); err != nil {
			return err
		}
		uuids, err = c.findDNSRows(ctx, scope)
		if err != nil {
			return err
		}
		if len(uuids) == 0 {
			return errors.New("ovn-nbctl create DNS did not create a DNS row")
		}
		uuid = uuids[0]
	} else {
		uuid = uuids[0]
		for _, dup := range uuids[1:] {
			for _, subnetID := range zone.SubnetIDs {
				if catalog.ValidUUID(subnetID) {
					_ = c.run(ctx, "--if-exists", "remove", "Logical_Switch", SwitchName(subnetID), "dns_records", dup)
				}
			}
			_ = c.run(ctx, "--if-exists", "destroy", "DNS", dup)
		}
	}

	txArgs := make([]string, 0, 8+len(hosts))
	txArgs = append(txArgs, "clear", "DNS", uuid, "records")
	setArgs := make([]string, 0, 3+len(hosts))
	setArgs = append(setArgs, "set", "DNS", uuid)
	for _, host := range hosts {
		rawIPs := zone.Records[host]
		if len(rawIPs) == 0 {
			// Handle callers that passed mixed-case keys in zone.Records.
			for k, v := range zone.Records {
				if strings.EqualFold(strings.TrimSpace(k), host) {
					rawIPs = v
					break
				}
			}
		}
		cleanIPs := make([]string, 0, len(rawIPs))
		for _, ip := range rawIPs {
			if trimmed := strings.TrimSpace(ip); trimmed != "" {
				cleanIPs = append(cleanIPs, trimmed)
			}
		}
		if len(cleanIPs) == 0 {
			continue
		}
		setArgs = append(setArgs, fmt.Sprintf("records:%q=%q", host, strings.Join(cleanIPs, " ")))
	}
	if len(setArgs) > 3 {
		txArgs = append(txArgs, "--")
		txArgs = append(txArgs, setArgs...)
	}
	if err := c.run(ctx, txArgs...); err != nil {
		return err
	}

	for _, subnetID := range zone.SubnetIDs {
		if !catalog.ValidUUID(subnetID) {
			continue
		}
		if err := c.run(ctx, "--if-exists", "set", "Logical_Switch", SwitchName(subnetID), "dns_records="+uuid); err != nil {
			return err
		}
	}
	return nil
}

// DeleteDNSZone removes all OVN DNS rows tagged with scope.
func (c *Client) DeleteDNSZone(ctx context.Context, scope string) error {
	scope = strings.ToLower(strings.TrimSpace(scope))
	if err := validateDNSScope(scope); err != nil {
		return err
	}
	uuids, err := c.findDNSRows(ctx, scope)
	if err != nil {
		return err
	}
	for _, uuid := range uuids {
		if err := c.run(ctx, "--if-exists", "destroy", "DNS", uuid); err != nil {
			return err
		}
	}
	return nil
}
