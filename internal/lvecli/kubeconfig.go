package lvecli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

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

func decodeKubeconfig(data []byte) (map[string]any, error) {
	doc := map[string]any{}
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, err
		}
	}
	if doc == nil {
		doc = map[string]any{}
	}
	if _, ok := doc["apiVersion"]; !ok {
		doc["apiVersion"] = "v1"
	}
	if _, ok := doc["kind"]; !ok {
		doc["kind"] = "Config"
	}
	return doc, nil
}

func kubeSectionList(doc map[string]any, section string) ([]any, error) {
	if doc == nil {
		return nil, nil
	}
	value, ok := doc[section]
	if !ok || value == nil {
		return nil, nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a list", section)
	}
	return list, nil
}

func kubeEntryName(entry any) string {
	m, ok := entry.(map[string]any)
	if !ok {
		return ""
	}
	name, _ := m["name"].(string)
	return strings.TrimSpace(name)
}

func kubeSectionBody(doc map[string]any, section, bodyKey string) (map[string]any, error) {
	list, err := kubeSectionList(doc, section)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("incoming kubeconfig contains no %s", section)
	}
	entry, ok := list[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("incoming %s entry is not a mapping", section)
	}
	body, ok := entry[bodyKey].(map[string]any)
	if !ok || len(body) == 0 {
		return nil, fmt.Errorf("incoming %s entry has no %s mapping", section, bodyKey)
	}
	return body, nil
}

func upsertKubeSection(doc map[string]any, section, name string, entry map[string]any) error {
	list, err := kubeSectionList(doc, section)
	if err != nil {
		return err
	}
	out := make([]any, 0, len(list)+1)
	for _, item := range list {
		if kubeEntryName(item) == name {
			continue
		}
		out = append(out, item)
	}
	out = append(out, entry)
	doc[section] = out
	return nil
}

// MergeKubeconfig merges the first cluster/user from incomingYAML into
// existingYAML under contextName while preserving unrelated entries and
// nested kubeconfig fields such as exec plugins.
func MergeKubeconfig(existingYAML, incomingYAML []byte, contextName string, setCurrent bool) ([]byte, error) {
	contextName = strings.TrimSpace(contextName)
	if contextName == "" {
		return nil, errors.New("context name is required")
	}
	existing, err := decodeKubeconfig(existingYAML)
	if err != nil {
		return nil, fmt.Errorf("parse existing kubeconfig: %w", err)
	}
	incoming, err := decodeKubeconfig(incomingYAML)
	if err != nil {
		return nil, fmt.Errorf("parse incoming kubeconfig: %w", err)
	}
	clusterBody, err := kubeSectionBody(incoming, "clusters", "cluster")
	if err != nil {
		return nil, err
	}
	userBody, err := kubeSectionBody(incoming, "users", "user")
	if err != nil {
		return nil, err
	}
	contextBody := map[string]any{}
	if list, listErr := kubeSectionList(incoming, "contexts"); listErr == nil && len(list) > 0 {
		if entry, ok := list[0].(map[string]any); ok {
			if body, ok := entry["context"].(map[string]any); ok {
				for k, v := range body {
					contextBody[k] = v
				}
			}
		}
	}
	contextBody["cluster"] = contextName
	contextBody["user"] = contextName

	if err := upsertKubeSection(existing, "clusters", contextName, map[string]any{
		"name":    contextName,
		"cluster": clusterBody,
	}); err != nil {
		return nil, err
	}
	if err := upsertKubeSection(existing, "users", contextName, map[string]any{
		"name": contextName,
		"user": userBody,
	}); err != nil {
		return nil, err
	}
	if err := upsertKubeSection(existing, "contexts", contextName, map[string]any{
		"name":    contextName,
		"context": contextBody,
	}); err != nil {
		return nil, err
	}
	current, _ := existing["current-context"].(string)
	if setCurrent || strings.TrimSpace(current) == "" {
		existing["current-context"] = contextName
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(existing); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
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
