package k3s

import "strings"

// SanitizeHostname normalizes a display/VM name into the RFC-1123-style
// hostname used for Firecracker guest boot arguments and MMDS metadata.
func SanitizeHostname(name, fallbackID string) string {
	var b strings.Builder
	lastHyphen := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastHyphen = false
		case r == '-' || r == '_' || r == ' ' || r == '.':
			if b.Len() > 0 && !lastHyphen {
				b.WriteByte('-')
				lastHyphen = true
			}
		}
		if b.Len() >= 63 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		prefix := strings.ToLower(fallbackID)
		if len(prefix) > 8 {
			prefix = prefix[:8]
		}
		return "vm-" + prefix
	}
	return out
}

// NodeNameCandidates returns the possible Kubernetes node names for a
// catalog node. Firecracker guests use the sanitized/truncated hostname while
// libvirt guests use the full configured node-name.
func NodeNameCandidates(name, fallbackID string) []string {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	if trimmed == "" {
		return nil
	}
	out := []string{trimmed}
	if sanitized := SanitizeHostname(trimmed, fallbackID); sanitized != "" && sanitized != trimmed {
		out = append(out, sanitized)
	}
	return out
}

func nodeNameSet(name, fallbackID string) map[string]struct{} {
	candidates := NodeNameCandidates(name, fallbackID)
	if len(candidates) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		set[candidate] = struct{}{}
	}
	return set
}
