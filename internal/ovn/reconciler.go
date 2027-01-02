package ovn

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type Store interface {
	ListNetworksToReconcile(ctx context.Context) ([]NetworkDesiredState, error)
	MarkNetworkReconciled(ctx context.Context, id string, generation int64, deleted bool) error
	MarkNetworkError(ctx context.Context, id string, generation int64, message string) error

	ListPortsToReconcile(ctx context.Context) ([]PortDesiredState, error)
	MarkPortReconciled(ctx context.Context, id string, generation int64, deleted bool) error
	MarkPortError(ctx context.Context, id string, generation int64, message string) error

	ListSecurityGroupsToReconcile(ctx context.Context) ([]SecurityGroupDesiredState, error)
	MarkSecurityGroupReconciled(ctx context.Context, id string, generation int64, deleted bool) error

	ListFloatingIPsToReconcile(ctx context.Context) ([]FloatingIPDesiredState, error)
	MarkFloatingIPReconciled(ctx context.Context, id string, generation int64, deleted bool) error
	MarkFloatingIPError(ctx context.Context, id string, generation int64, message string) error

	ListVPCsToReconcile(ctx context.Context) ([]VPCDesiredState, error)
	MarkVPCReconciled(ctx context.Context, id string, generation int64, deleted bool) error
	MarkVPCError(ctx context.Context, id string, generation int64, message string) error

	ListVPCPeeringsToReconcile(ctx context.Context) ([]VPCPeeringDesiredState, error)
	MarkVPCPeeringReconciled(ctx context.Context, id string, generation int64, deleted bool) error
	MarkVPCPeeringError(ctx context.Context, id string, generation int64, message string) error

	ListLoadBalancersToReconcile(ctx context.Context) ([]LoadBalancerDesiredState, error)
	MarkLoadBalancerReconciled(ctx context.Context, id string, generation int64, deleted bool) error
	MarkLoadBalancerError(ctx context.Context, id string, generation int64, message string) error
}

// PortForwardingStore is an optional extension implemented by stores that
// persist OVN-reconciled floating-IP port forwarding rules.
type PortForwardingStore interface {
	ListPortForwardingRulesToReconcile(ctx context.Context) ([]PortForwardingRuleDesiredState, error)
	MarkPortForwardingRuleReconciled(ctx context.Context, id string, generation int64, deleted bool) error
	MarkPortForwardingRuleError(ctx context.Context, id string, generation int64, message string) error
}

const (
	defaultFullReconcileInterval = 5 * time.Minute
	minFullReconcileInterval     = 30 * time.Second
	maxFullReconcileInterval     = 24 * time.Hour
)

type fullReconcileContextKey struct{}

// WithFullReconcile marks a reconciliation context so database queries return
// all non-deleted OVN resources for drift repair, not only stale generations.
func WithFullReconcile(ctx context.Context) context.Context {
	return context.WithValue(ctx, fullReconcileContextKey{}, true)
}

// IsFullReconcile reports whether ctx requests a full OVN drift-repair pass.
func IsFullReconcile(ctx context.Context) bool {
	v, _ := ctx.Value(fullReconcileContextKey{}).(bool)
	return v
}

// ParseFullReconcileInterval parses LATTICEVE_OVN_FULL_RECONCILE_INTERVAL.
// Empty defaults to 5m; "0", "off", or "false" disables periodic full drift repair.
func ParseFullReconcileInterval(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultFullReconcileInterval, nil
	}
	switch strings.ToLower(trimmed) {
	case "0", "off", "false":
		return 0, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid LATTICEVE_OVN_FULL_RECONCILE_INTERVAL %q: %w", trimmed, err)
	}
	if d < minFullReconcileInterval || d > maxFullReconcileInterval {
		return 0, fmt.Errorf("LATTICEVE_OVN_FULL_RECONCILE_INTERVAL must be between %s and %s (or 0/off to disable)", minFullReconcileInterval, maxFullReconcileInterval)
	}
	return d, nil
}

type Reconciler struct {
	store                 Store
	client                *Client
	fullReconcileInterval time.Duration
	dnsHashes             map[string][sha256.Size]byte
}

func NewReconciler(store Store, client *Client) (*Reconciler, error) {
	if store == nil || client == nil {
		return nil, errors.New("OVN reconciler requires store and client")
	}
	return &Reconciler{
		store:                 store,
		client:                client,
		fullReconcileInterval: defaultFullReconcileInterval,
		dnsHashes:             make(map[string][sha256.Size]byte),
	}, nil
}

func hashDNSZone(zone DNSZoneDesiredState) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(zone.Scope))))
	_, _ = h.Write([]byte{0})

	subnets := append([]string(nil), zone.SubnetIDs...)
	sort.Strings(subnets)
	for _, s := range subnets {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{','})
	}
	_, _ = h.Write([]byte{0})

	keys := make([]string, 0, len(zone.Records))
	for k := range zone.Records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := append([]string(nil), zone.Records[k]...)
		sort.Strings(vals)
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{'='})
		_, _ = h.Write([]byte(strings.Join(vals, " ")))
		_, _ = h.Write([]byte{'\n'})
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// SetFullReconcileInterval configures how often Run executes a full OVN
// drift-repair pass across all resources. Zero disables periodic full sweeps.
func (r *Reconciler) SetFullReconcileInterval(d time.Duration) {
	if r == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	r.fullReconcileInterval = d
}

func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	var errs []error

	var deletingVPCs []VPCDesiredState
	if vpcs, err := r.store.ListVPCsToReconcile(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, vpc := range vpcs {
			if vpc.State == "deleting" {
				deletingVPCs = append(deletingVPCs, vpc)
				continue
			}
			if err := r.client.EnsureVPC(ctx, vpc); err != nil {
				_ = r.store.MarkVPCError(ctx, vpc.ID, vpc.Generation, err.Error())
				continue
			}
			if err := r.store.MarkVPCReconciled(ctx, vpc.ID, vpc.Generation, false); err != nil {
				errs = append(errs, err)
			}
		}
	}

	var deletingNetworks []NetworkDesiredState
	if networks, err := r.store.ListNetworksToReconcile(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, net := range networks {
			if net.State == "deleting" {
				deletingNetworks = append(deletingNetworks, net)
				continue
			}
			if err := r.client.EnsureNetwork(ctx, net); err != nil {
				_ = r.store.MarkNetworkError(ctx, net.ID, net.Generation, err.Error())
				continue
			}
			if err := r.store.MarkNetworkReconciled(ctx, net.ID, net.Generation, false); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if ports, err := r.store.ListPortsToReconcile(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, port := range ports {
			if port.State == "deleting" {
				if err := r.client.DeletePort(ctx, port); err != nil {
					_ = r.store.MarkPortError(ctx, port.ID, port.Generation, err.Error())
					continue
				}
				if err := r.store.MarkPortReconciled(ctx, port.ID, port.Generation, true); err != nil {
					errs = append(errs, err)
				}
				continue
			}
			if err := r.client.EnsurePort(ctx, port); err != nil {
				_ = r.store.MarkPortError(ctx, port.ID, port.Generation, err.Error())
				continue
			}
			if err := r.store.MarkPortReconciled(ctx, port.ID, port.Generation, false); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if sgs, err := r.store.ListSecurityGroupsToReconcile(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, sg := range sgs {
			if sg.State == "deleting" {
				if err := r.client.DeleteSecurityGroup(ctx, sg.ID); err != nil {
					errs = append(errs, err)
					continue
				}
				if err := r.store.MarkSecurityGroupReconciled(ctx, sg.ID, sg.Generation, true); err != nil {
					errs = append(errs, err)
				}
				continue
			}
			if err := r.client.EnsureSecurityGroup(ctx, sg); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := r.store.MarkSecurityGroupReconciled(ctx, sg.ID, sg.Generation, false); err != nil {
				errs = append(errs, err)
			}
		}
	}

	var deletingFIPs []FloatingIPDesiredState
	if fips, err := r.store.ListFloatingIPsToReconcile(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, fip := range fips {
			if fip.State == "deleting" {
				deletingFIPs = append(deletingFIPs, fip)
				continue
			}
			if err := r.client.EnsureFloatingIP(ctx, fip); err != nil {
				_ = r.store.MarkFloatingIPError(ctx, fip.ID, fip.Generation, err.Error())
				continue
			}
			if err := r.store.MarkFloatingIPReconciled(ctx, fip.ID, fip.Generation, false); err != nil {
				errs = append(errs, err)
			}
		}
	}

	pfStore, hasPF := r.store.(PortForwardingStore)
	var deletingPF []PortForwardingRuleDesiredState
	if hasPF {
		if pfRules, err := pfStore.ListPortForwardingRulesToReconcile(ctx); err != nil {
			errs = append(errs, err)
		} else {
			for _, pf := range pfRules {
				if pf.State == "deleting" {
					deletingPF = append(deletingPF, pf)
					continue
				}
				if err := r.client.EnsurePortForwardingRule(ctx, pf); err != nil {
					_ = pfStore.MarkPortForwardingRuleError(ctx, pf.ID, pf.Generation, err.Error())
					continue
				}
				if err := pfStore.MarkPortForwardingRuleReconciled(ctx, pf.ID, pf.Generation, false); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}

	var deletingPeerings []VPCPeeringDesiredState
	if peerings, err := r.store.ListVPCPeeringsToReconcile(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, p := range peerings {
			if p.State == "deleting" {
				deletingPeerings = append(deletingPeerings, p)
				continue
			}
			if err := r.client.EnsureVPCPeering(ctx, p); err != nil {
				_ = r.store.MarkVPCPeeringError(ctx, p.ID, p.Generation, err.Error())
				continue
			}
			if err := r.store.MarkVPCPeeringReconciled(ctx, p.ID, p.Generation, false); err != nil {
				errs = append(errs, err)
			}
		}
	}

	var deletingLBs []LoadBalancerDesiredState
	if lbs, err := r.store.ListLoadBalancersToReconcile(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, lb := range lbs {
			if lb.State == "deleting" {
				deletingLBs = append(deletingLBs, lb)
				continue
			}
			if err := r.client.EnsureLoadBalancer(ctx, lb); err != nil {
				_ = r.store.MarkLoadBalancerError(ctx, lb.ID, lb.Generation, err.Error())
				continue
			}
			if err := r.store.MarkLoadBalancerReconciled(ctx, lb.ID, lb.Generation, false); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if hasPF {
		for _, pf := range deletingPF {
			if err := r.client.DeletePortForwardingRule(ctx, pf); err != nil {
				_ = pfStore.MarkPortForwardingRuleError(ctx, pf.ID, pf.Generation, err.Error())
				continue
			}
			if err := pfStore.MarkPortForwardingRuleReconciled(ctx, pf.ID, pf.Generation, true); err != nil {
				errs = append(errs, err)
			}
		}
	}

	// Delete floating IPs only after dependent port-forwarding rules are
	// removed from OVN because deleting the floating_ips row cascades
	// port_forwarding_rules in PostgreSQL.
	for _, fip := range deletingFIPs {
		if err := r.client.DeleteFloatingIP(ctx, fip); err != nil {
			_ = r.store.MarkFloatingIPError(ctx, fip.ID, fip.Generation, err.Error())
			continue
		}
		if err := r.store.MarkFloatingIPReconciled(ctx, fip.ID, fip.Generation, true); err != nil {
			errs = append(errs, err)
		}
	}

	for _, lb := range deletingLBs {
		if err := r.client.DeleteLoadBalancer(ctx, lb); err != nil {
			_ = r.store.MarkLoadBalancerError(ctx, lb.ID, lb.Generation, err.Error())
			continue
		}
		if err := r.store.MarkLoadBalancerReconciled(ctx, lb.ID, lb.Generation, true); err != nil {
			errs = append(errs, err)
		}
	}

	if dnsStore, ok := r.store.(DNSStore); ok {
		if zones, err := dnsStore.ListDNSZonesToReconcile(ctx); err != nil {
			errs = append(errs, err)
		} else {
			if r.dnsHashes == nil {
				r.dnsHashes = make(map[string][sha256.Size]byte, len(zones))
			}
			full := IsFullReconcile(ctx)
			seen := make(map[string]struct{}, len(zones))
			for _, zone := range zones {
				seen[zone.Scope] = struct{}{}
				digest := hashDNSZone(zone)
				if !full {
					if prev, ok := r.dnsHashes[zone.Scope]; ok && prev == digest {
						continue
					}
				}
				if err := r.client.EnsureDNSZone(ctx, zone); err != nil {
					errs = append(errs, err)
					continue
				}
				r.dnsHashes[zone.Scope] = digest
			}
			for scope := range r.dnsHashes {
				if _, ok := seen[scope]; !ok {
					delete(r.dnsHashes, scope)
				}
			}
		}
	}

	for _, p := range deletingPeerings {
		if err := r.client.DeleteVPCPeering(ctx, p); err != nil {
			_ = r.store.MarkVPCPeeringError(ctx, p.ID, p.Generation, err.Error())
			continue
		}
		if err := r.store.MarkVPCPeeringReconciled(ctx, p.ID, p.Generation, true); err != nil {
			errs = append(errs, err)
		}
	}

	for _, net := range deletingNetworks {
		if err := r.client.DeleteNetwork(ctx, net); err != nil {
			_ = r.store.MarkNetworkError(ctx, net.ID, net.Generation, err.Error())
			continue
		}
		if err := r.store.MarkNetworkReconciled(ctx, net.ID, net.Generation, true); err != nil {
			errs = append(errs, err)
		}
	}

	for _, vpc := range deletingVPCs {
		if err := r.client.DeleteVPC(ctx, vpc); err != nil {
			_ = r.store.MarkVPCError(ctx, vpc.ID, vpc.Generation, err.Error())
			continue
		}
		if err := r.store.MarkVPCReconciled(ctx, vpc.ID, vpc.Generation, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *Reconciler) Run(ctx context.Context, interval time.Duration, reportError func(error)) error {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastFull := time.Now()
	for {
		full := r.fullReconcileInterval > 0 && time.Since(lastFull) >= r.fullReconcileInterval
		timeout := 30 * time.Second
		if full {
			timeout = 2 * time.Minute
		}
		reconcileCtx, cancel := context.WithTimeout(ctx, timeout)
		if full {
			reconcileCtx = WithFullReconcile(reconcileCtx)
		}
		err := r.ReconcileOnce(reconcileCtx)
		cancel()
		if full {
			lastFull = time.Now()
		}
		if ctx.Err() == nil && reportError != nil {
			reportError(err)
		}
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
