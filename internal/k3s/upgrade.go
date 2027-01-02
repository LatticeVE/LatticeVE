package k3s

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

// NodeLabeler is optionally implemented by UpgradeClient implementations that
// can reconcile node labels and taints on live Kubernetes nodes.
type NodeLabeler interface {
	EnsureNodeLabelsAndTaints(ctx context.Context, kubeconfigYAML, nodeIP, nodeName string, labels map[string]string, taints []catalog.K3sNodeTaint) error
}

// UpgradeClient inspects Kubernetes node readiness/version and performs
// graceful cordon + PDB-respecting pod eviction before node removal.
type UpgradeClient interface {
	IsNodeReadyAtVersion(ctx context.Context, kubeconfigYAML, nodeIP, nodeName, wantVersion string) (bool, error)
	CordonAndDrainNode(ctx context.Context, kubeconfigYAML, nodeIP, nodeName string) (drained bool, err error)
	IsServerAPIReady(ctx context.Context, kubeconfigYAML, serverIP string) (bool, error)
}

// HTTPUpgradeClient talks directly to a cluster's Kubernetes API using its kubeconfig.
type HTTPUpgradeClient struct{}

type k8sNodeItem struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Status struct {
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"conditions"`
		NodeInfo struct {
			KubeletVersion string `json:"kubeletVersion"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

func (HTTPUpgradeClient) IsServerAPIReady(ctx context.Context, kubeconfigYAML, serverIP string) (bool, error) {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return false, err
	}
	target := server
	if serverIP != "" {
		target = "https://" + serverIP + ":6443"
	}
	code, _, err := k8sRequest(ctx, client, http.MethodGet, target+"/readyz", token, "", nil)
	if err != nil {
		return false, nil
	}
	return code == http.StatusOK, nil
}

func (HTTPUpgradeClient) ListNodeHealth(ctx context.Context, kubeconfigYAML string) ([]NodeHealthStatus, error) {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return nil, err
	}
	code, data, err := k8sRequest(ctx, client, http.MethodGet, server+"/api/v1/nodes", token, "", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("kubernetes nodes API returned HTTP %d", code)
	}
	var list struct {
		Items []k8sNodeItem `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	out := make([]NodeHealthStatus, 0, len(list.Items))
	for _, item := range list.Items {
		st := NodeHealthStatus{Name: item.Metadata.Name}
		for _, addr := range item.Status.Addresses {
			if addr.Type == "InternalIP" && addr.Address != "" {
				st.InternalIP = addr.Address
				break
			}
		}
		for _, c := range item.Status.Conditions {
			if c.Type == "Ready" {
				if c.Status == "True" {
					st.Ready = true
				} else {
					r := strings.TrimSpace(c.Reason)
					m := strings.TrimSpace(c.Message)
					var msg string
					switch {
					case r != "" && m != "":
						msg = r + ": " + m
					case r != "":
						msg = r
					default:
						msg = m
					}
					if runes := []rune(msg); len(runes) > 240 {
						msg = string(runes[:240])
					}
					st.Message = msg
				}
				break
			}
		}
		out = append(out, st)
	}
	return out, nil
}

func (HTTPUpgradeClient) DeleteK8sNode(ctx context.Context, kubeconfigYAML, nodeName string) error {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return err
	}
	return k8sDeleteNode(ctx, server, client, token, nodeName)
}

func (HTTPUpgradeClient) IsNodeReadyAtVersion(ctx context.Context, kubeconfigYAML, nodeIP, nodeName, wantVersion string) (bool, error) {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return false, err
	}
	_, ready, kubeletVersion, found, err := findK8sNode(ctx, server, client, token, nodeIP, nodeName)
	if err != nil || !found || !ready {
		return false, err
	}
	if wantVersion == "" {
		return true, nil
	}
	return kubeletVersion == wantVersion, nil
}

func (HTTPUpgradeClient) CordonAndDrainNode(ctx context.Context, kubeconfigYAML, nodeIP, nodeName string) (bool, error) {
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return false, err
	}
	k8sName, _, _, found, err := findK8sNode(ctx, server, client, token, nodeIP, nodeName)
	if err != nil {
		return false, err
	}
	if !found {
		return true, nil
	}

	// 1. Cordon the node so no new pods are scheduled onto it.
	if err := k8sPatchCordon(ctx, server, client, token, k8sName); err != nil {
		return false, err
	}

	// 2. List pods currently bound to this node and evict non-DaemonSet, non-mirror pods.
	pods, err := k8sListNodePods(ctx, server, client, token, k8sName)
	if err != nil {
		return false, err
	}
	remaining := 0
	for _, pod := range pods {
		if !isEvictablePod(pod) {
			continue
		}
		remaining++
		evicted, err := k8sEvictPod(ctx, server, client, token, pod.Metadata.Namespace, pod.Metadata.Name)
		if err != nil {
			return false, err
		}
		if !evicted {
			// PodDisruptionBudget blocked eviction (429); retry on next reconciler tick.
			return false, nil
		}
	}
	if remaining > 0 {
		// Evictions were accepted; wait for pods to terminate on the next tick before deleting the node.
		return false, nil
	}

	// 3. Delete the drained Kubernetes Node object, then report drained so the
	// reconciler proceeds to delete the VM instead of waiting for a still-running
	// kubelet to re-register the Node.
	if err := k8sDeleteNode(ctx, server, client, token, k8sName); err != nil {
		return false, err
	}
	return true, nil
}

func k8sRequest(ctx context.Context, client *http.Client, method, rawURL, token, contentType string, body []byte) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, data, err
}

func findK8sNode(ctx context.Context, server string, client *http.Client, token, nodeIP, nodeName string) (name string, ready bool, kubeletVersion string, found bool, err error) {
	code, data, err := k8sRequest(ctx, client, http.MethodGet, server+"/api/v1/nodes", token, "", nil)
	if err != nil {
		return "", false, "", false, err
	}
	if code != http.StatusOK {
		return "", false, "", false, fmt.Errorf("kubernetes nodes API returned HTTP %d", code)
	}
	var list struct {
		Items []k8sNodeItem `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return "", false, "", false, err
	}

	match := func(item k8sNodeItem) (string, bool, string, bool) {
		isReady := false
		for _, c := range item.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				isReady = true
				break
			}
		}
		return item.Metadata.Name, isReady, item.Status.NodeInfo.KubeletVersion, true
	}

	candidates := nodeNameSet(nodeName, "")
	if nodeName != "" {
		for _, item := range list.Items {
			if _, ok := candidates[strings.ToLower(item.Metadata.Name)]; ok {
				n, r, v, ok := match(item)
				return n, r, v, ok, nil
			}
		}
	}
	if nodeIP != "" {
		var fallback *k8sNodeItem
		for i := range list.Items {
			item := &list.Items[i]
			// When we know the expected k3s node name, do not let a stale deleted
			// k3s-* node sharing a recycled IP shadow the expected node.
			candidateName := strings.ToLower(item.Metadata.Name)
			_, expected := candidates[candidateName]
			if nodeName != "" && strings.HasPrefix(candidateName, "k3s-") && !expected {
				continue
			}
			for _, addr := range item.Status.Addresses {
				if addr.Type == "InternalIP" && addr.Address == nodeIP {
					n, r, v, ok := match(*item)
					if r {
						return n, r, v, ok, nil
					}
					if fallback == nil {
						fallback = item
					}
				}
			}
		}
		if fallback != nil {
			n, r, v, ok := match(*fallback)
			return n, r, v, ok, nil
		}
	}
	return "", false, "", false, nil
}

func k8sPatchCordon(ctx context.Context, server string, client *http.Client, token, nodeName string) error {
	target := server + "/api/v1/nodes/" + url.PathEscape(nodeName)
	code, _, err := k8sRequest(ctx, client, http.MethodPatch, target, token, "application/strategic-merge-patch+json", []byte(`{"spec":{"unschedulable":true}}`))
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusNotFound {
		return fmt.Errorf("cordon node %s returned HTTP %d", nodeName, code)
	}
	return nil
}

type k8sPodItem struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

func k8sListNodePods(ctx context.Context, server string, client *http.Client, token, nodeName string) ([]k8sPodItem, error) {
	target := server + "/api/v1/pods?fieldSelector=" + url.QueryEscape("spec.nodeName="+nodeName)
	code, data, err := k8sRequest(ctx, client, http.MethodGet, target, token, "", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("list pods on node %s returned HTTP %d", nodeName, code)
	}
	var list struct {
		Items []k8sPodItem `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	return list.Items, nil
}

func isEvictablePod(pod k8sPodItem) bool {
	if pod.Status.Phase == "Succeeded" || pod.Status.Phase == "Failed" {
		return false
	}
	if pod.Metadata.Annotations["kubernetes.io/config.mirror"] != "" {
		return false
	}
	for _, ref := range pod.Metadata.OwnerReferences {
		if ref.Kind == "DaemonSet" {
			return false
		}
	}
	return true
}

func k8sEvictPod(ctx context.Context, server string, client *http.Client, token, namespace, podName string) (bool, error) {
	if namespace == "" {
		namespace = "default"
	}
	payload, _ := json.Marshal(map[string]any{
		"apiVersion": "policy/v1",
		"kind":       "Eviction",
		"metadata": map[string]string{
			"name":      podName,
			"namespace": namespace,
		},
	})
	target := server + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName) + "/eviction"
	code, _, err := k8sRequest(ctx, client, http.MethodPost, target, token, "application/json", payload)
	if err != nil {
		return false, err
	}
	switch code {
	case http.StatusCreated, http.StatusOK, http.StatusNotFound:
		return true, nil
	case http.StatusTooManyRequests:
		return false, nil
	default:
		return false, fmt.Errorf("evict pod %s/%s returned HTTP %d", namespace, podName, code)
	}
}

func k8sDeleteNode(ctx context.Context, server string, client *http.Client, token, nodeName string) error {
	target := server + "/api/v1/nodes/" + url.PathEscape(nodeName)
	code, _, err := k8sRequest(ctx, client, http.MethodDelete, target, token, "", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusAccepted && code != http.StatusNotFound {
		return fmt.Errorf("delete node %s returned HTTP %d", nodeName, code)
	}
	return nil
}

type k8sTaintPatch struct {
	Key    string `json:"key"`
	Value  string `json:"value,omitempty"`
	Effect string `json:"effect"`
}

func (HTTPUpgradeClient) EnsureNodeLabelsAndTaints(ctx context.Context, kubeconfigYAML, nodeIP, nodeName string, labels map[string]string, taints []catalog.K3sNodeTaint) error {
	if len(labels) == 0 && len(taints) == 0 {
		return nil
	}
	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return err
	}
	k8sName, _, _, found, err := findK8sNode(ctx, server, client, token, nodeIP, nodeName)
	if err != nil || !found {
		return err
	}
	target := server + "/api/v1/nodes/" + url.PathEscape(k8sName)
	code, data, err := k8sRequest(ctx, client, http.MethodGet, target, token, "", nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound {
		return nil
	}
	if code != http.StatusOK {
		return fmt.Errorf("get node %s returned HTTP %d", k8sName, code)
	}
	const (
		managedLabelsAnnotation = "latticeve.io/managed-labels"
		managedTaintsAnnotation = "latticeve.io/managed-taints"
	)
	var current struct {
		Metadata struct {
			Labels      map[string]string `json:"labels"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			Taints []k8sTaintPatch `json:"taints"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(data, &current); err != nil {
		return err
	}
	parseManaged := func(raw string) map[string]struct{} {
		out := make(map[string]struct{})
		var items []string
		if json.Unmarshal([]byte(raw), &items) == nil {
			for _, item := range items {
				out[item] = struct{}{}
			}
		}
		return out
	}
	managedLabels := parseManaged(current.Metadata.Annotations[managedLabelsAnnotation])
	managedTaints := parseManaged(current.Metadata.Annotations[managedTaintsAnnotation])

	labelPatch := make(map[string]any)
	for k, v := range labels {
		if curV, ok := current.Metadata.Labels[k]; !ok || curV != v {
			labelPatch[k] = v
		}
	}
	for key := range managedLabels {
		if _, keep := labels[key]; !keep {
			if _, exists := current.Metadata.Labels[key]; exists {
				labelPatch[key] = nil
			}
		}
	}

	wantTaintKeys := make(map[string]struct{}, len(taints))
	for _, t := range taints {
		wantTaintKeys[t.Key+"\x00"+t.Effect] = struct{}{}
	}
	existingTaints := make(map[string]string, len(current.Spec.Taints))
	mergedTaints := make([]k8sTaintPatch, 0, len(current.Spec.Taints)+len(taints))
	for _, t := range current.Spec.Taints {
		id := t.Key + "\x00" + t.Effect
		existingTaints[id] = t.Value
		if _, wasManaged := managedTaints[id]; wasManaged {
			if _, keep := wantTaintKeys[id]; !keep {
				continue
			}
		}
		mergedTaints = append(mergedTaints, t)
	}
	taintsChanged := len(mergedTaints) != len(current.Spec.Taints)
	for _, want := range taints {
		dk := want.Key + "\x00" + want.Effect
		curVal, ok := existingTaints[dk]
		if !ok {
			mergedTaints = append(mergedTaints, k8sTaintPatch{Key: want.Key, Value: want.Value, Effect: want.Effect})
			taintsChanged = true
		} else if curVal != want.Value {
			for i := range mergedTaints {
				if mergedTaints[i].Key == want.Key && mergedTaints[i].Effect == want.Effect {
					mergedTaints[i].Value = want.Value
					break
				}
			}
			taintsChanged = true
		}
	}

	wantLabelList := make([]string, 0, len(labels))
	for k := range labels {
		wantLabelList = append(wantLabelList, k)
	}
	sort.Strings(wantLabelList)
	wantTaintList := make([]string, 0, len(wantTaintKeys))
	for id := range wantTaintKeys {
		wantTaintList = append(wantTaintList, id)
	}
	sort.Strings(wantTaintList)
	annotationsPatch := make(map[string]string)
	if labelsJSON, err := json.Marshal(wantLabelList); err == nil && string(labelsJSON) != current.Metadata.Annotations[managedLabelsAnnotation] {
		annotationsPatch[managedLabelsAnnotation] = string(labelsJSON)
	}
	if taintsJSON, err := json.Marshal(wantTaintList); err == nil && string(taintsJSON) != current.Metadata.Annotations[managedTaintsAnnotation] {
		annotationsPatch[managedTaintsAnnotation] = string(taintsJSON)
	}

	if len(labelPatch) == 0 && !taintsChanged && len(annotationsPatch) == 0 {
		return nil
	}
	patch := make(map[string]any)
	metadataPatch := make(map[string]any)
	if len(labelPatch) > 0 {
		metadataPatch["labels"] = labelPatch
	}
	if len(annotationsPatch) > 0 {
		metadataPatch["annotations"] = annotationsPatch
	}
	if len(metadataPatch) > 0 {
		patch["metadata"] = metadataPatch
	}
	if taintsChanged {
		patch["spec"] = map[string]any{"taints": mergedTaints}
	}
	body, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	pCode, _, err := k8sRequest(ctx, client, http.MethodPatch, target, token, "application/strategic-merge-patch+json", body)
	if err != nil {
		return err
	}
	if pCode != http.StatusOK && pCode != http.StatusNotFound {
		return fmt.Errorf("patch node %s labels/taints returned HTTP %d", k8sName, pCode)
	}
	return nil
}
