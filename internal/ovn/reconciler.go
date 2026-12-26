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
	MarkSecurityGroupReconciled(ctx context.Context, id string, generation int64) error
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
		if err := r.client.EnsureSecurityGroup(ctx, sg); err != nil {
			continue
		}
		if err := r.store.MarkSecurityGroupReconciled(ctx, sg.ID, sg.Generation); err != nil {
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
