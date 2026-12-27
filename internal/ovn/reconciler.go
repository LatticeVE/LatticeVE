package ovn

import (
	"context"
	"errors"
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

type Reconciler struct {
	store  Store
	client *Client
}

func NewReconciler(store Store, client *Client) (*Reconciler, error) {
	if store == nil || client == nil {
		return nil, errors.New("OVN reconciler requires store and client")
	}
	return &Reconciler{store: store, client: client}, nil
}

func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	vpcs, err := r.store.ListVPCsToReconcile(ctx)
	if err != nil {
		return err
	}
	var deletingVPCs []VPCDesiredState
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
			return err
		}
	}

	networks, err := r.store.ListNetworksToReconcile(ctx)
	if err != nil {
		return err
	}
	var deletingNetworks []NetworkDesiredState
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
			return err
		}
	}

	ports, err := r.store.ListPortsToReconcile(ctx)
	if err != nil {
		return err
	}
	for _, port := range ports {
		if port.State == "deleting" {
			if err := r.client.DeletePort(ctx, port); err != nil {
				_ = r.store.MarkPortError(ctx, port.ID, port.Generation, err.Error())
				continue
			}
			if err := r.store.MarkPortReconciled(ctx, port.ID, port.Generation, true); err != nil {
				return err
			}
			continue
		}
		if err := r.client.EnsurePort(ctx, port); err != nil {
			_ = r.store.MarkPortError(ctx, port.ID, port.Generation, err.Error())
			continue
		}
		if err := r.store.MarkPortReconciled(ctx, port.ID, port.Generation, false); err != nil {
			return err
		}
	}

	sgs, err := r.store.ListSecurityGroupsToReconcile(ctx)
	if err != nil {
		return err
	}
	for _, sg := range sgs {
		if sg.State == "deleting" {
			if err := r.client.DeleteSecurityGroup(ctx, sg.ID); err != nil {
				continue
			}
			if err := r.store.MarkSecurityGroupReconciled(ctx, sg.ID, sg.Generation, true); err != nil {
				return err
			}
			continue
		}
		if err := r.client.EnsureSecurityGroup(ctx, sg); err != nil {
			continue
		}
		if err := r.store.MarkSecurityGroupReconciled(ctx, sg.ID, sg.Generation, false); err != nil {
			return err
		}
	}

	fips, err := r.store.ListFloatingIPsToReconcile(ctx)
	if err != nil {
		return err
	}
	for _, fip := range fips {
		if fip.State == "deleting" {
			if err := r.client.DeleteFloatingIP(ctx, fip); err != nil {
				_ = r.store.MarkFloatingIPError(ctx, fip.ID, fip.Generation, err.Error())
				continue
			}
			if err := r.store.MarkFloatingIPReconciled(ctx, fip.ID, fip.Generation, true); err != nil {
				return err
			}
			continue
		}
		if err := r.client.EnsureFloatingIP(ctx, fip); err != nil {
			_ = r.store.MarkFloatingIPError(ctx, fip.ID, fip.Generation, err.Error())
			continue
		}
		if err := r.store.MarkFloatingIPReconciled(ctx, fip.ID, fip.Generation, false); err != nil {
			return err
		}
	}

	peerings, err := r.store.ListVPCPeeringsToReconcile(ctx)
	if err != nil {
		return err
	}
	var deletingPeerings []VPCPeeringDesiredState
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
			return err
		}
	}

	lbs, err := r.store.ListLoadBalancersToReconcile(ctx)
	if err != nil {
		return err
	}
	var deletingLBs []LoadBalancerDesiredState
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
			return err
		}
	}

	for _, lb := range deletingLBs {
		if err := r.client.DeleteLoadBalancer(ctx, lb); err != nil {
			_ = r.store.MarkLoadBalancerError(ctx, lb.ID, lb.Generation, err.Error())
			continue
		}
		if err := r.store.MarkLoadBalancerReconciled(ctx, lb.ID, lb.Generation, true); err != nil {
			return err
		}
	}

	for _, p := range deletingPeerings {
		if err := r.client.DeleteVPCPeering(ctx, p); err != nil {
			_ = r.store.MarkVPCPeeringError(ctx, p.ID, p.Generation, err.Error())
			continue
		}
		if err := r.store.MarkVPCPeeringReconciled(ctx, p.ID, p.Generation, true); err != nil {
			return err
		}
	}

	for _, net := range deletingNetworks {
		if err := r.client.DeleteNetwork(ctx, net); err != nil {
			_ = r.store.MarkNetworkError(ctx, net.ID, net.Generation, err.Error())
			continue
		}
		if err := r.store.MarkNetworkReconciled(ctx, net.ID, net.Generation, true); err != nil {
			return err
		}
	}

	for _, vpc := range deletingVPCs {
		if err := r.client.DeleteVPC(ctx, vpc); err != nil {
			_ = r.store.MarkVPCError(ctx, vpc.ID, vpc.Generation, err.Error())
			continue
		}
		if err := r.store.MarkVPCReconciled(ctx, vpc.ID, vpc.Generation, true); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) Run(ctx context.Context, interval time.Duration, reportError func(error)) error {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		reconcileCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := r.ReconcileOnce(reconcileCtx)
		cancel()
		if err != nil && ctx.Err() == nil && reportError != nil {
			reportError(err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
