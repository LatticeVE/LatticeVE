package lvecli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type kubeEntry struct {
	name   string
	fields map[string]string
	order  []string
}

func (e *kubeEntry) set(k, v string) {
	if e.fields == nil {
		e.fields = make(map[string]string)
	}
	if _, ok := e.fields[k]; !ok {
		e.order = append(e.order, k)
	}
	e.fields[k] = v
}

type kubeConfigDoc struct {
	apiVersion     string
	kind           string
	currentContext string
	clusters       []*kubeEntry
	contexts       []*kubeEntry
	users          []*kubeEntry
	extra          []string
}

// DefaultKubeconfigPath resolves the target kubeconfig path from --kubeconfig,
// the first entry in $KUBECONFIG, or ~/.kube/config.
func DefaultKubeconfigPath(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		return p, nil
	}
	if env := strings.TrimSpace(os.Getenv("KUBECONFIG")); env != "" {
		parts := filepath.SplitList(env)
		for _, p := range parts {
			if strings.TrimSpace(p) != "" {
				return strings.TrimSpace(p), nil
			}
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot determine home directory for ~/.kube/config; pass --kubeconfig")
	}
	return filepath.Join(home, ".kube", "config"), nil
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseKV(line string) (string, string, bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:idx])
	val := unquoteYAML(line[idx+1:])
	return key, val, true
}

func leadingSpaces(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n
}

func parseKubeconfig(data []byte) (*kubeConfigDoc, error) {
	doc := &kubeConfigDoc{
		apiVersion: "v1",
		kind:       "Config",
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return doc, nil
	}

	section := ""
	var current *kubeEntry
	flush := func() {
		if current == nil {
			return
		}
		switch section {
		case "clusters":
			doc.clusters = append(doc.clusters, current)
		case "contexts":
			doc.contexts = append(doc.contexts, current)
		case "users":
			doc.users = append(doc.users, current)
		}
		current = nil
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := leadingSpaces(line)
		content := strings.TrimSpace(line)

		if indent == 0 && !strings.HasPrefix(content, "- ") {
			flush()
			k, v, ok := parseKV(content)
			if !ok {
				continue
			}
			switch k {
			case "apiVersion":
				doc.apiVersion = v
				section = ""
			case "kind":
				doc.kind = v
				section = ""
			case "current-context":
				doc.currentContext = v
				section = ""
			case "clusters", "contexts", "users":
				section = k
			case "preferences":
				section = "preferences"
			default:
				doc.extra = append(doc.extra, line)
				section = ""
			}
			continue
		}

		if section == "clusters" || section == "contexts" || section == "users" {
			if strings.HasPrefix(content, "- ") {
				flush()
				current = &kubeEntry{}
				rest := strings.TrimSpace(strings.TrimPrefix(content, "- "))
				if k, v, ok := parseKV(rest); ok && v != "" {
					if k == "name" {
						current.name = v
					} else if k != "cluster" && k != "context" && k != "user" {
						current.set(k, v)
					}
				}
				continue
			}
			if current == nil {
				continue
			}
			if k, v, ok := parseKV(content); ok {
				if k == "name" && indent <= 4 {
					current.name = v
				} else if v != "" && k != "cluster" && k != "context" && k != "user" {
					current.set(k, v)
				} else if (k == "cluster" || k == "context" || k == "user") && v != "" {
					current.set(k, v)
				}
			}
		}
	}
	flush()
	return doc, nil
}

func upsertEntry(list []*kubeEntry, entry *kubeEntry) []*kubeEntry {
	for i, existing := range list {
		if existing.name == entry.name {
			list[i] = entry
			return list
		}
	}
	return append(list, entry)
}

func yamlQuote(v string) string {
	if v == "" {
		return `""`
	}
	if strings.Contains(v, ": ") || strings.ContainsAny(v, "#{}[]&*!|>'\"%@` ") {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`) + `"`
	}
	return v
}

func renderKubeconfig(doc *kubeConfigDoc) []byte {
	var b strings.Builder
	b.WriteString("apiVersion: " + doc.apiVersion + "\n")
	b.WriteString("kind: " + doc.kind + "\n")
	if doc.currentContext != "" {
		b.WriteString("current-context: " + yamlQuote(doc.currentContext) + "\n")
	}
	b.WriteString("preferences: {}\n")

	b.WriteString("clusters:\n")
	for _, c := range doc.clusters {
		b.WriteString("- name: " + yamlQuote(c.name) + "\n")
		b.WriteString("  cluster:\n")
		for _, k := range c.order {
			b.WriteString("    " + k + ": " + yamlQuote(c.fields[k]) + "\n")
		}
	}

	b.WriteString("contexts:\n")
	for _, c := range doc.contexts {
		b.WriteString("- name: " + yamlQuote(c.name) + "\n")
		b.WriteString("  context:\n")
		for _, k := range c.order {
			b.WriteString("    " + k + ": " + yamlQuote(c.fields[k]) + "\n")
		}
	}

	b.WriteString("users:\n")
	for _, u := range doc.users {
		b.WriteString("- name: " + yamlQuote(u.name) + "\n")
		b.WriteString("  user:\n")
		for _, k := range u.order {
			b.WriteString("    " + k + ": " + yamlQuote(u.fields[k]) + "\n")
		}
	}

	return []byte(b.String())
}

// MergeKubeconfig merges the first cluster/user from incomingYAML into
// existingYAML under contextName without disturbing unrelated entries.
func MergeKubeconfig(existingYAML, incomingYAML []byte, contextName string, setCurrent bool) ([]byte, error) {
	contextName = strings.TrimSpace(contextName)
	if contextName == "" {
		return nil, errors.New("context name is required")
	}
	existing, err := parseKubeconfig(existingYAML)
	if err != nil {
		return nil, fmt.Errorf("parse existing kubeconfig: %w", err)
	}
	incoming, err := parseKubeconfig(incomingYAML)
	if err != nil {
		return nil, fmt.Errorf("parse incoming kubeconfig: %w", err)
	}
	if len(incoming.clusters) == 0 {
		return nil, errors.New("incoming kubeconfig contains no clusters")
	}
	if len(incoming.users) == 0 {
		return nil, errors.New("incoming kubeconfig contains no users")
	}

	cluster := &kubeEntry{name: contextName}
	for _, k := range incoming.clusters[0].order {
		cluster.set(k, incoming.clusters[0].fields[k])
	}
	user := &kubeEntry{name: contextName}
	for _, k := range incoming.users[0].order {
		user.set(k, incoming.users[0].fields[k])
	}
	kctx := &kubeEntry{name: contextName}
	kctx.set("cluster", contextName)
	kctx.set("user", contextName)

	existing.clusters = upsertEntry(existing.clusters, cluster)
	existing.users = upsertEntry(existing.users, user)
	existing.contexts = upsertEntry(existing.contexts, kctx)
	if setCurrent || existing.currentContext == "" {
		existing.currentContext = contextName
	}
	return renderKubeconfig(existing), nil
}

// WriteFileAtomic writes data to path with 0600 permissions inside a 0700 parent dir.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lve-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
