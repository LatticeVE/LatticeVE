package observability

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/database"
)

type AlertEvalStore interface {
	ListUnreachableHostsForAlerts(ctx context.Context) ([]database.UnreachableHostInfo, error)
	ListQuotaPressureForAlerts(ctx context.Context) ([]database.QuotaPressureInfo, error)
	ListDegradedK3sClustersForAlerts(ctx context.Context) ([]database.DegradedK3sInfo, error)
	ListOpenAlertResourceIDs(ctx context.Context, category, resourceType string) ([]string, error)
	EnsureOpenAlert(ctx context.Context, spec catalog.AlertSpec) (catalog.Alert, bool, error)
	ResolveAlertsByKey(ctx context.Context, category, resourceType, resourceID string) error
}

type AlertEvaluator struct {
	store AlertEvalStore
}

func NewAlertEvaluator(store AlertEvalStore) (*AlertEvaluator, error) {
	if store == nil {
		return nil, errors.New("alert evaluator requires a store")
	}
	return &AlertEvaluator{store: store}, nil
}

func (e *AlertEvaluator) EvaluateOnce(ctx context.Context) error {
	// 1. Unreachable hosts
	hosts, err := e.store.ListUnreachableHostsForAlerts(ctx)
	if err != nil {
		return err
	}
	activeHostIDs := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		activeHostIDs[h.ID] = true
		if _, _, err := e.store.EnsureOpenAlert(ctx, catalog.AlertSpec{
			ZoneID:       h.ZoneID,
			Severity:     "critical",
			Category:     "host",
			Title:        fmt.Sprintf("Compute host %s is unreachable", h.Name),
			Message:      fmt.Sprintf("Host %s missed heartbeat window and is marked unreachable.", h.Name),
			ResourceType: "host",
			ResourceID:   h.ID,
		}); err != nil {
			return err
		}
	}
	openHosts, err := e.store.ListOpenAlertResourceIDs(ctx, "host", "host")
	if err != nil {
		return err
	}
	for _, id := range openHosts {
		if !activeHostIDs[id] {
			if err := e.store.ResolveAlertsByKey(ctx, "host", "host", id); err != nil {
				return err
			}
		}
	}

	// 2. Project quota pressure (>= 85% warning, >= 95% critical)
	quotas, err := e.store.ListQuotaPressureForAlerts(ctx)
	if err != nil {
		return err
	}
	activeQuotaKeys := make(map[string]bool, len(quotas))
	for _, q := range quotas {
		key := q.ProjectID + ":" + q.Resource
		activeQuotaKeys[key] = true
		pct := (q.Used * 100) / q.Limit
		sev := "warning"
		if pct >= 95 {
			sev = "critical"
		}
		if _, _, err := e.store.EnsureOpenAlert(ctx, catalog.AlertSpec{
			Severity:     sev,
			Category:     "quota",
			Title:        fmt.Sprintf("Project %s %s quota at %d%%", q.ProjectName, q.Resource, pct),
			Message:      fmt.Sprintf("Project %s is using %d of %d %s (%d%%).", q.ProjectName, q.Used, q.Limit, q.Resource, pct),
			ResourceType: "project_quota",
			ResourceID:   key,
		}); err != nil {
			return err
		}
	}
	openQuotas, err := e.store.ListOpenAlertResourceIDs(ctx, "quota", "project_quota")
	if err != nil {
		return err
	}
	for _, key := range openQuotas {
		if !activeQuotaKeys[key] {
			if err := e.store.ResolveAlertsByKey(ctx, "quota", "project_quota", key); err != nil {
				return err
			}
		}
	}

	// 3. Degraded / errored K3s clusters
	clusters, err := e.store.ListDegradedK3sClustersForAlerts(ctx)
	if err != nil {
		return err
	}
	activeClusterIDs := make(map[string]bool, len(clusters))
	for _, c := range clusters {
		activeClusterIDs[c.ID] = true
		msg := fmt.Sprintf("K3s cluster %s is degraded or in error state.", c.Name)
		if c.LastError != "" {
			msg = fmt.Sprintf("K3s cluster %s degraded: %s", c.Name, c.LastError)
		}
		if _, _, err := e.store.EnsureOpenAlert(ctx, catalog.AlertSpec{
			Severity:     "critical",
			Category:     "k3s",
			Title:        fmt.Sprintf("K3s cluster %s is degraded", c.Name),
			Message:      msg,
			ResourceType: "k3s_cluster",
			ResourceID:   c.ID,
		}); err != nil {
			return err
		}
	}
	openClusters, err := e.store.ListOpenAlertResourceIDs(ctx, "k3s", "k3s_cluster")
	if err != nil {
		return err
	}
	for _, id := range openClusters {
		if !activeClusterIDs[id] {
			if err := e.store.ResolveAlertsByKey(ctx, "k3s", "k3s_cluster", id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *AlertEvaluator) Run(ctx context.Context, interval time.Duration, onError func(error)) error {
	if interval <= 0 {
		interval = time.Minute
	}
	runTick := func() {
		tickCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		err := e.EvaluateOnce(tickCtx)
		if ctx.Err() == nil && onError != nil {
			onError(err)
		}
	}
	runTick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			runTick()
		}
	}
}
