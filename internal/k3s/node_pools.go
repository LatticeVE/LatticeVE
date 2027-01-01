package k3s

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	NodePoolLabelKey = "latticeve.io/node-pool"
	maxNodeLabels    = 32
	maxNodeTaints    = 16
)

var (
	nodePoolNameRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	k8sDNSLabelRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	k8sDNSSubRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	k8sNamePartRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
	k8sLabelValueRe = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)?$`)
)

func ValidNodePoolName(name string) bool {
	return nodePoolNameRe.MatchString(strings.TrimSpace(name))
}

func validK8sQualifiedKey(key string) bool {
	if key == "" || strings.ContainsAny(key, " \t\r\n\x00'\"`$;|&<>\\=:") {
		return false
	}
	parts := strings.Split(key, "/")
	switch len(parts) {
	case 1:
		return k8sNamePartRe.MatchString(parts[0])
	case 2:
		prefix, name := parts[0], parts[1]
		if len(prefix) == 0 || len(prefix) > 253 || !k8sDNSSubRe.MatchString(prefix) {
			return false
		}
		for _, lbl := range strings.Split(prefix, ".") {
			if !k8sDNSLabelRe.MatchString(lbl) {
				return false
			}
		}
		return k8sNamePartRe.MatchString(name)
	default:
		return false
	}
}

func validK8sLabelValue(val string) bool {
	if len(val) > 63 || strings.ContainsAny(val, " \t\r\n\x00'\"`$;|&<>\\") {
		return false
	}
	return k8sLabelValueRe.MatchString(val)
}

func ValidateNodeLabels(labels map[string]string) error {
	if len(labels) > maxNodeLabels {
		return fmt.Errorf("labels cannot exceed %d entries", maxNodeLabels)
	}
	for k, v := range labels {
		if !validK8sQualifiedKey(k) {
			return fmt.Errorf("invalid label key %q", k)
		}
		if !validK8sLabelValue(v) {
			return fmt.Errorf("invalid label value %q for key %q", v, k)
		}
	}
	return nil
}

func ValidateNodePoolLabels(labels map[string]string) error {
	if _, reserved := labels[NodePoolLabelKey]; reserved {
		return fmt.Errorf("label key %q is managed by LatticeVE", NodePoolLabelKey)
	}
	if len(labels) > maxNodeLabels-1 {
		return fmt.Errorf("labels cannot exceed %d entries (one label is reserved for the pool name)", maxNodeLabels-1)
	}
	return ValidateNodeLabels(labels)
}

func ValidateNodeTaints(taints []catalog.K3sNodeTaint) error {
	if len(taints) > maxNodeTaints {
		return fmt.Errorf("taints cannot exceed %d entries", maxNodeTaints)
	}
	seen := make(map[string]struct{}, len(taints))
	for _, t := range taints {
		if !validK8sQualifiedKey(t.Key) {
			return fmt.Errorf("invalid taint key %q", t.Key)
		}
		if !validK8sLabelValue(t.Value) {
			return fmt.Errorf("invalid taint value %q for key %q", t.Value, t.Key)
		}
		switch t.Effect {
		case "NoSchedule", "PreferNoSchedule", "NoExecute":
		default:
			return fmt.Errorf("invalid taint effect %q (must be NoSchedule, PreferNoSchedule, or NoExecute)", t.Effect)
		}
		dupKey := t.Key + "\x00" + t.Effect
		if _, ok := seen[dupKey]; ok {
			return fmt.Errorf("duplicate taint %q with effect %q", t.Key, t.Effect)
		}
		seen[dupKey] = struct{}{}
	}
	return nil
}

func FormatNodeTaint(t catalog.K3sNodeTaint) string {
	if t.Value == "" {
		return t.Key + ":" + t.Effect
	}
	return t.Key + "=" + t.Value + ":" + t.Effect
}

func FormatNodeTaints(taints []catalog.K3sNodeTaint) []string {
	if len(taints) == 0 {
		return nil
	}
	out := make([]string, 0, len(taints))
	for _, t := range taints {
		out = append(out, FormatNodeTaint(t))
	}
	sort.Strings(out)
	return out
}

func EffectivePoolLabels(poolName string, custom map[string]string) map[string]string {
	out := make(map[string]string, len(custom)+1)
	for k, v := range custom {
		out[k] = v
	}
	if strings.TrimSpace(poolName) != "" {
		out[NodePoolLabelKey] = strings.TrimSpace(poolName)
	}
	return out
}

func SortedLabelArgs(labels map[string]string) []string {
	if len(labels) == 0 {
		return nil
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+labels[k])
	}
	return out
}
