package autoscale

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type MemberState struct {
	VMID       string
	State      string
	CPUPercent *float64
	CreatedAt  time.Time
}

type GroupState struct {
	ID                  string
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
	LastScaledAt        *time.Time
	Members             []MemberState
}

type Store interface {
	ListEnabledAutoScaleGroups(ctx context.Context) ([]GroupState, error)
	RecordAutoScaleDecision(ctx context.Context, groupID string, newDesired int, action string, avgCPU *float64) error
	ProvisionAutoScaleMember(ctx context.Context, group GroupState, index int) (string, error)
	StartAutoScaleMemberVM(ctx context.Context, projectID, vmID string) error
	DeleteAutoScaleMemberVM(ctx context.Context, projectID, vmID string) error
}

type Reconciler struct {
	store Store
	now   func() time.Time
}

func NewReconciler(store Store) (*Reconciler, error) {
	if store == nil {
		return nil, errors.New("autoscale reconciler requires a store")
	}
	return &Reconciler{store: store, now: time.Now}, nil
}

func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	groups, err := r.store.ListEnabledAutoScaleGroups(ctx)
	if err != nil {
		return err
	}
	nowFn := r.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	var groupErrs []error
	for _, g := range groups {
		if err := r.reconcileGroup(ctx, g, now); err != nil {
			groupErrs = append(groupErrs, fmt.Errorf("reconcile autoscale group %s: %w", g.ID, err))
		}
	}
	return errors.Join(groupErrs...)
}

func (r *Reconciler) reconcileGroup(ctx context.Context, g GroupState, now time.Time) error {
	active := make([]MemberState, 0, len(g.Members))
	var cpuSum float64
	var cpuCount int
	for _, m := range g.Members {
		if m.State == "deleted" || m.State == "deleting" {
			continue
		}
		active = append(active, m)
		if m.State == "running" && m.CPUPercent != nil {
			cpuSum += *m.CPUPercent
			cpuCount++
		}
	}

	var avgPtr *float64
	if cpuCount > 0 {
		avg := cpuSum / float64(cpuCount)
		avgPtr = &avg
	}

	desired := g.DesiredMembers
	if desired < g.MinMembers {
		desired = g.MinMembers
	}
	if desired > g.MaxMembers {
		desired = g.MaxMembers
	}

	cooldownElapsed := g.LastScaledAt == nil || now.Sub(*g.LastScaledAt) >= time.Duration(g.CooldownSeconds)*time.Second
	if len(active) == desired && cooldownElapsed && avgPtr != nil {
		avg := *avgPtr
		if avg >= float64(g.ScaleUpCPUPercent) && desired < g.MaxMembers {
			desired++
			if err := r.store.RecordAutoScaleDecision(ctx, g.ID, desired, "scale_up", avgPtr); err != nil {
				return err
			}
		} else if avg <= float64(g.ScaleDownCPUPercent) && desired > g.MinMembers {
			desired--
			if err := r.store.RecordAutoScaleDecision(ctx, g.ID, desired, "scale_down", avgPtr); err != nil {
				return err
			}
		} else {
			if err := r.store.RecordAutoScaleDecision(ctx, g.ID, desired, "", avgPtr); err != nil {
				return err
			}
		}
	} else if avgPtr != nil {
		if err := r.store.RecordAutoScaleDecision(ctx, g.ID, desired, "", avgPtr); err != nil {
			return err
		}
	}

	for len(active) < desired {
		vmID, err := r.store.ProvisionAutoScaleMember(ctx, g, len(active)+1)
		if errors.Is(err, catalog.ErrQuotaExceeded) {
			break
		}
		if err != nil {
			return fmt.Errorf("provision autoscale member for group %s: %w", g.ID, err)
		}
		active = append(active, MemberState{VMID: vmID, State: "queued"})
	}

	for len(active) > desired {
		victim := active[len(active)-1]
		if err := r.store.DeleteAutoScaleMemberVM(ctx, g.ProjectID, victim.VMID); err != nil {
			return fmt.Errorf("delete autoscale member %s: %w", victim.VMID, err)
		}
		active = active[:len(active)-1]
	}

	for _, m := range active {
		if m.State == "stopped" {
			if err := r.store.StartAutoScaleMemberVM(ctx, g.ProjectID, m.VMID); err != nil {
				return fmt.Errorf("start autoscale member %s: %w", m.VMID, err)
			}
		}
	}
	return nil
}

func (r *Reconciler) Run(ctx context.Context, interval time.Duration, reportError func(error)) error {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		reconcileCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := r.ReconcileOnce(reconcileCtx)
		cancel()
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
