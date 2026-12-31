package k3s

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

// UpgradePreflightCheck represents one preflight readiness or compatibility check
// evaluated before starting a rolling K3s upgrade.
type UpgradePreflightCheck struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Status  string `json:"status"` // "pass", "warn", "fail"
	Message string `json:"message"`
}

// UpgradeTargetOption describes a K3s version / template option available for
// upgrading a cluster.
type UpgradeTargetOption struct {
	K3sVersion    string `json:"k3s_version"`
	TemplateID    string `json:"template_id"`
	TemplateName  string `json:"template_name"`
	OfficialK3s   bool   `json:"official_k3s"`
	CiliumVersion string `json:"cilium_version,omitempty"`
	UpgradeValid  bool   `json:"upgrade_valid"`
	Reason        string `json:"reason,omitempty"`
}

// UpgradeNodeProgress reports one node's progress toward the target version.
type UpgradeNodeProgress struct {
	NodeID     string `json:"node_id"`
	Role       string `json:"role"`
	Ordinal    int    `json:"ordinal"`
	K3sVersion string `json:"k3s_version"`
	State      string `json:"state"`
	AtTarget   bool   `json:"at_target"`
}

// UpgradeProgress summarizes rolling upgrade phase and node completion.
type UpgradeProgress struct {
	Phase              string                `json:"phase"` // "idle", "control_plane", "workers", "complete"
	TargetVersion      string                `json:"target_version"`
	ControlPlaneReady  int                   `json:"control_plane_ready"`
	ControlPlaneTarget int                   `json:"control_plane_target"`
	WorkersReady       int                   `json:"workers_ready"`
	WorkersTarget      int                   `json:"workers_target"`
	Nodes              []UpgradeNodeProgress `json:"nodes"`
}

// UpgradePlan is returned by the guided K3s upgrade preflight endpoint.
type UpgradePlan struct {
	ClusterID         string                  `json:"cluster_id"`
	CurrentVersion    string                  `json:"current_version"`
	TargetVersion     string                  `json:"target_version,omitempty"`
	TargetTemplateID  string                  `json:"target_template_id,omitempty"`
	Runtime           string                  `json:"runtime"`
	CanUpgrade        bool                    `json:"can_upgrade"`
	Checks            []UpgradePreflightCheck `json:"checks"`
	AvailableVersions []UpgradeTargetOption   `json:"available_versions"`
	Progress          UpgradeProgress         `json:"progress"`
	EvaluatedAt       time.Time               `json:"evaluated_at"`
}

// UpgradePlanInput supplies cluster, live health/nodes, templates, and requested target.
type UpgradePlanInput struct {
	Cluster       catalog.K3sCluster
	Nodes         []catalog.K3sNode
	Templates     []catalog.Template
	LiveHealth    *ClusterLiveHealth
	LiveNodes     []LiveNode
	TargetVersion string
	TemplateID    string
	Now           time.Time
}

func isControlPlaneLiveNode(ln LiveNode) bool {
	for _, role := range ln.Roles {
		if role == "control-plane" || role == "master" {
			return true
		}
	}
	return false
}

func expectedTemplateFormatForRuntime(runtime string) string {
	if strings.EqualFold(strings.TrimSpace(runtime), "firecracker") {
		return "firecracker_ext4"
	}
	return "raw"
}

// EvaluateUpgradePlan computes preflight checks, available upgrade targets,
// and live rolling upgrade progress for a K3s cluster.
func EvaluateUpgradePlan(in UpgradePlanInput) UpgradePlan {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	targetVersion := strings.TrimSpace(in.TargetVersion)
	targetTemplateID := strings.TrimSpace(in.TemplateID)
	wantFormat := expectedTemplateFormatForRuntime(in.Cluster.Runtime)
	wantArch := strings.ToLower(strings.TrimSpace(in.Cluster.Architecture))
	if wantArch == "" {
		wantArch = "amd64"
	}
	archMatches := func(tpl catalog.Template) bool {
		a := strings.ToLower(strings.TrimSpace(tpl.Architecture))
		return a == "" || a == wantArch
	}

	plan := UpgradePlan{
		ClusterID:         in.Cluster.ID,
		CurrentVersion:    in.Cluster.K3sVersion,
		TargetVersion:     targetVersion,
		TargetTemplateID:  targetTemplateID,
		Runtime:           in.Cluster.Runtime,
		Checks:            make([]UpgradePreflightCheck, 0, 7),
		AvailableVersions: make([]UpgradeTargetOption, 0),
		EvaluatedAt:       now,
	}

	// 1. Build rolling upgrade progress.
	progress := UpgradeProgress{
		TargetVersion:      in.Cluster.K3sVersion,
		ControlPlaneTarget: in.Cluster.ControlPlaneCount,
		WorkersTarget:      in.Cluster.WorkerCount,
		Nodes:              make([]UpgradeNodeProgress, 0, len(in.Nodes)),
	}
	cpOutdated := 0
	workerOutdated := 0
	for _, n := range in.Nodes {
		if n.State == "deleted" {
			continue
		}
		atTarget := n.K3sVersion == in.Cluster.K3sVersion
		progress.Nodes = append(progress.Nodes, UpgradeNodeProgress{
			NodeID:     n.ID,
			Role:       n.Role,
			Ordinal:    n.Ordinal,
			K3sVersion: n.K3sVersion,
			State:      n.State,
			AtTarget:   atTarget,
		})
		if n.Role == "server" {
			if atTarget && n.State == "ready" {
				progress.ControlPlaneReady++
			} else if !atTarget {
				cpOutdated++
			}
		} else {
			if atTarget && n.State == "ready" {
				progress.WorkersReady++
			} else if !atTarget {
				workerOutdated++
			}
		}
	}
	switch {
	case in.Cluster.State != "upgrading":
		progress.Phase = "idle"
	case cpOutdated > 0 || progress.ControlPlaneReady < progress.ControlPlaneTarget:
		progress.Phase = "control_plane"
	case workerOutdated > 0 || progress.WorkersReady < progress.WorkersTarget:
		progress.Phase = "workers"
	default:
		progress.Phase = "complete"
	}
	plan.Progress = progress

	// 2. Build available target versions from ready compatible templates.
	bestByVersion := make(map[string]catalog.Template)
	for _, tpl := range in.Templates {
		if tpl.State != "ready" || tpl.Format != wantFormat || !archMatches(tpl) || strings.TrimSpace(tpl.K3sVersion) == "" {
			continue
		}
		if existing, ok := bestByVersion[tpl.K3sVersion]; ok {
			if existing.OfficialK3s || !tpl.OfficialK3s {
				continue
			}
		}
		bestByVersion[tpl.K3sVersion] = tpl
	}
	for ver, tpl := range bestByVersion {
		opt := UpgradeTargetOption{
			K3sVersion:    ver,
			TemplateID:    tpl.ID,
			TemplateName:  tpl.Name,
			OfficialK3s:   tpl.OfficialK3s,
			CiliumVersion: tpl.CiliumVersion,
		}
		if err := ValidateK3sUpgrade(in.Cluster.K3sVersion, ver); err == nil {
			opt.UpgradeValid = true
		} else {
			opt.Reason = err.Error()
		}
		plan.AvailableVersions = append(plan.AvailableVersions, opt)
	}
	sort.Slice(plan.AvailableVersions, func(i, j int) bool {
		vi, errI := parseK3sVersion(plan.AvailableVersions[i].K3sVersion)
		vj, errJ := parseK3sVersion(plan.AvailableVersions[j].K3sVersion)
		if errI == nil && errJ == nil && vi != vj {
			if vi.Major != vj.Major {
				return vi.Major > vj.Major
			}
			if vi.Minor != vj.Minor {
				return vi.Minor > vj.Minor
			}
			if vi.Patch != vj.Patch {
				return vi.Patch > vj.Patch
			}
			return vi.K3sRev > vj.K3sRev
		}
		return plan.AvailableVersions[i].K3sVersion > plan.AvailableVersions[j].K3sVersion
	})

	// 3. Evaluate preflight checks.
	switch in.Cluster.State {
	case "ready":
		plan.Checks = append(plan.Checks, UpgradePreflightCheck{
			Key: "cluster_state", Label: "Cluster state", Status: "pass",
			Message: "Cluster is ready for rolling upgrade.",
		})
	case "degraded":
		plan.Checks = append(plan.Checks, UpgradePreflightCheck{
			Key: "cluster_state", Label: "Cluster state", Status: "warn",
			Message: "Cluster is currently marked degraded; verify API and node health below.",
		})
	default:
		plan.Checks = append(plan.Checks, UpgradePreflightCheck{
			Key: "cluster_state", Label: "Cluster state", Status: "fail",
			Message: fmt.Sprintf("Cluster is %s; wait until it reaches ready before upgrading.", in.Cluster.State),
		})
	}

	apiOK := in.Cluster.KubeconfigReady && in.LiveHealth != nil && in.LiveHealth.APIReachable
	if apiOK {
		plan.Checks = append(plan.Checks, UpgradePreflightCheck{
			Key: "kubeconfig_api", Label: "Kubernetes API reachability", Status: "pass",
			Message: "Stored kubeconfig reached the cluster API server.",
		})
	} else {
		msg := "Cluster kubeconfig is not ready yet."
		if in.Cluster.KubeconfigReady && in.LiveHealth != nil && in.LiveHealth.APIError != "" {
			msg = "Kubernetes API unreachable: " + in.LiveHealth.APIError
		}
		plan.Checks = append(plan.Checks, UpgradePreflightCheck{
			Key: "kubeconfig_api", Label: "Kubernetes API reachability", Status: "fail",
			Message: msg,
		})
	}

	if apiOK {
		quorumNeed := in.Cluster.ControlPlaneCount/2 + 1
		liveCPReady := 0
		for _, ln := range in.LiveNodes {
			if isControlPlaneLiveNode(ln) && ln.Ready {
				liveCPReady++
			}
		}
		switch {
		case liveCPReady < quorumNeed:
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "control_plane_quorum", Label: "Control-plane quorum", Status: "fail",
				Message: fmt.Sprintf("%d/%d control-plane nodes Ready (need at least %d for quorum).", liveCPReady, in.Cluster.ControlPlaneCount, quorumNeed),
			})
		case in.Cluster.ControlPlaneCount == 1:
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "control_plane_quorum", Label: "Control-plane quorum", Status: "warn",
				Message: "Single control-plane cluster: rolling upgrade surges a replacement server before draining the current one, but brief API reconnection may occur.",
			})
		default:
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "control_plane_quorum", Label: "Control-plane quorum", Status: "pass",
				Message: fmt.Sprintf("%d/%d control-plane nodes Ready (quorum healthy).", liveCPReady, in.Cluster.ControlPlaneCount),
			})
		}

		var unreadyNames []string
		cordoned := 0
		for _, ln := range in.LiveNodes {
			if !ln.Ready {
				name := strings.TrimSpace(ln.Name)
				if name == "" {
					name = ln.InternalIP
				}
				if name != "" {
					unreadyNames = append(unreadyNames, name)
				} else {
					unreadyNames = append(unreadyNames, "unknown")
				}
			}
			if ln.Unschedulable {
				cordoned++
			}
		}
		switch {
		case len(unreadyNames) > 0:
			summary := strings.Join(unreadyNames, ", ")
			if len(unreadyNames) > 5 {
				summary = fmt.Sprintf("%s, and %d more", strings.Join(unreadyNames[:5], ", "), len(unreadyNames)-5)
			}
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "node_readiness", Label: "Node readiness", Status: "fail",
				Message: fmt.Sprintf("%d live Kubernetes node(s) are NotReady: %s.", len(unreadyNames), summary),
			})
		case cordoned > 0:
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "node_readiness", Label: "Node readiness", Status: "warn",
				Message: fmt.Sprintf("%d live node(s) are currently cordoned.", cordoned),
			})
		default:
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "node_readiness", Label: "Node readiness", Status: "pass",
				Message: fmt.Sprintf("All %d live Kubernetes node(s) are Ready.", len(in.LiveNodes)),
			})
		}
	}

	if targetVersion != "" {
		if err := ValidateK3sUpgrade(in.Cluster.K3sVersion, targetVersion); err != nil {
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "version_path", Label: "Version upgrade path", Status: "fail",
				Message: err.Error(),
			})
		} else {
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "version_path", Label: "Version upgrade path", Status: "pass",
				Message: fmt.Sprintf("Upgrade path %s → %s is valid.", in.Cluster.K3sVersion, targetVersion),
			})
		}

		var matchedTpl *catalog.Template
		if targetTemplateID != "" {
			for i := range in.Templates {
				if in.Templates[i].ID == targetTemplateID {
					matchedTpl = &in.Templates[i]
					break
				}
			}
			switch {
			case matchedTpl == nil:
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target template", Status: "fail",
					Message: "Selected template was not found.",
				})
			case matchedTpl.State != "ready":
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target template", Status: "fail",
					Message: fmt.Sprintf("Selected template %q is %s (must be ready).", matchedTpl.Name, matchedTpl.State),
				})
			case matchedTpl.Format != wantFormat:
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target template", Status: "fail",
					Message: fmt.Sprintf("Template format %q does not match cluster runtime (%s).", matchedTpl.Format, wantFormat),
				})
			case !archMatches(*matchedTpl):
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target template", Status: "fail",
					Message: fmt.Sprintf("Template architecture %q does not match cluster architecture (%s).", matchedTpl.Architecture, wantArch),
				})
			case matchedTpl.K3sVersion != "" && matchedTpl.K3sVersion != targetVersion:
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target template", Status: "fail",
					Message: fmt.Sprintf("Template %q is tagged for %s, not %s.", matchedTpl.Name, matchedTpl.K3sVersion, targetVersion),
				})
			default:
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target template", Status: "pass",
					Message: fmt.Sprintf("Using ready template %q.", matchedTpl.Name),
				})
			}
		} else {
			for i := range in.Templates {
				tpl := &in.Templates[i]
				if tpl.OfficialK3s && tpl.State == "ready" && tpl.Format == wantFormat && archMatches(*tpl) && tpl.K3sVersion == targetVersion {
					matchedTpl = tpl
					break
				}
			}
			if matchedTpl != nil {
				plan.TargetTemplateID = matchedTpl.ID
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target image", Status: "pass",
					Message: fmt.Sprintf("Ready official image %q is cached for %s (%s).", matchedTpl.Name, targetVersion, wantArch),
				})
			} else {
				plan.Checks = append(plan.Checks, UpgradePreflightCheck{
					Key: "target_template", Label: "Target image", Status: "fail",
					Message: fmt.Sprintf("No ready %s (%s) image or template found for %s.", wantFormat, wantArch, targetVersion),
				})
			}
		}
	}

	if in.LiveHealth != nil && in.LiveHealth.APIReachable {
		if in.LiveHealth.UnschedulablePendingPods > 0 || in.LiveHealth.PodsFailed > 0 {
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "workload_pressure", Label: "Workload health", Status: "warn",
				Message: fmt.Sprintf("%d unschedulable Pending pod(s) and %d Failed pod(s) detected.", in.LiveHealth.UnschedulablePendingPods, in.LiveHealth.PodsFailed),
			})
		} else {
			plan.Checks = append(plan.Checks, UpgradePreflightCheck{
				Key: "workload_pressure", Label: "Workload health", Status: "pass",
				Message: "No unschedulable Pending or Failed pods detected.",
			})
		}
	}

	plan.CanUpgrade = true
	for _, chk := range plan.Checks {
		if chk.Status == "fail" {
			plan.CanUpgrade = false
			break
		}
	}
	return plan
}
