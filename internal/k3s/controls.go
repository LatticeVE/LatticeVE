package k3s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	workloadsPageLimit   = 500
	maxWorkloadsPages    = 4
	eventsPageLimit      = 250
	maxEventsPages       = 2
	maxPodLogBytes       = 256 << 10
	defaultPodTailLines  = 200
	maxPodTailLines      = 1000
	maxPodSinceSeconds   = 86400
	maxWorkloadReplicas  = 100
	maxEventReasonChars  = 128
	maxEventMessageChars = 1024
)

var (
	ErrInvalidResourceName = errors.New("invalid kubernetes resource name")
	ErrInvalidWorkloadKind = errors.New("invalid kubernetes workload kind")
	ErrInvalidAction       = errors.New("invalid kubernetes action")
	ErrResourceNotFound    = errors.New("kubernetes resource not found")
	ErrInvalidLogOptions   = errors.New("invalid pod log options")
)

// LiveWorkload is an allowlisted summary of a Kubernetes Deployment,
// StatefulSet, or DaemonSet. Env vars, volumes, and secrets are omitted.
type LiveWorkload struct {
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Namespace string   `json:"namespace"`
	Desired   int32    `json:"desired"`
	Ready     int32    `json:"ready"`
	Available int32    `json:"available"`
	Updated   int32    `json:"updated"`
	Images    []string `json:"images"`
	CreatedAt string   `json:"created_at,omitempty"`
}

// WorkloadsSnapshot represents a point-in-time workload inventory.
type WorkloadsSnapshot struct {
	Workloads  []LiveWorkload `json:"workloads"`
	Namespaces []string       `json:"namespaces"`
	Truncated  bool           `json:"truncated,omitempty"`
	ObservedAt time.Time      `json:"observed_at"`
}

// LiveEvent is an allowlisted summary of a Kubernetes Event.
type LiveEvent struct {
	Type         string `json:"type"`
	Reason       string `json:"reason"`
	Message      string `json:"message"`
	Namespace    string `json:"namespace,omitempty"`
	InvolvedKind string `json:"involved_kind,omitempty"`
	InvolvedName string `json:"involved_name,omitempty"`
	Count        int32  `json:"count"`
	FirstSeen    string `json:"first_seen,omitempty"`
	LastSeen     string `json:"last_seen,omitempty"`
}

// EventsSnapshot represents a point-in-time event list for a cluster.
type EventsSnapshot struct {
	Events     []LiveEvent `json:"events"`
	Namespaces []string    `json:"namespaces"`
	Truncated  bool        `json:"truncated,omitempty"`
	ObservedAt time.Time   `json:"observed_at"`
}

// PodLogsOptions controls bounded pod log retrieval.
type PodLogsOptions struct {
	Container    string
	TailLines    int
	Previous     bool
	SinceSeconds int
}

// PodLogsResponse contains bounded, sanitized pod log output.
type PodLogsResponse struct {
	Namespace  string    `json:"namespace"`
	Pod        string    `json:"pod"`
	Container  string    `json:"container,omitempty"`
	Logs       string    `json:"logs"`
	Truncated  bool      `json:"truncated"`
	ObservedAt time.Time `json:"observed_at"`
}

// WorkloadRestartResult reports a rollout restart trigger.
type WorkloadRestartResult struct {
	Kind        string    `json:"kind"`
	Namespace   string    `json:"namespace"`
	Name        string    `json:"name"`
	RestartedAt time.Time `json:"restarted_at"`
}

// WorkloadScaleResult reports a workload scale update.
type WorkloadScaleResult struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Replicas  int32  `json:"replicas"`
}

// NodeActionResult reports the outcome of a node cordon, uncordon, or drain.
type NodeActionResult struct {
	Node          string `json:"node"`
	Action        string `json:"action"`
	Unschedulable bool   `json:"unschedulable"`
	Evicted       int    `json:"evicted"`
	PDBBlocked    int    `json:"pdb_blocked"`
	Remaining     int    `json:"remaining"`
}

func (i *Inspector) invalidateCluster(clusterID string) {
	if i == nil || clusterID == "" {
		return
	}
	prefixPipe := clusterID + "|"
	prefixNul := clusterID + "\x00"
	matches := func(key string) bool {
		return key == clusterID || strings.HasPrefix(key, prefixPipe) || strings.HasPrefix(key, prefixNul)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	for k := range i.pods {
		if matches(k) {
			delete(i.pods, k)
		}
	}
	for k := range i.nodes {
		if matches(k) {
			delete(i.nodes, k)
		}
	}
	for k := range i.workloads {
		if matches(k) {
			delete(i.workloads, k)
		}
	}
	for k := range i.events {
		if matches(k) {
			delete(i.events, k)
		}
	}
	for k := range i.services {
		if matches(k) {
			delete(i.services, k)
		}
	}
}

func cloneWorkloadsSnapshot(s WorkloadsSnapshot) WorkloadsSnapshot {
	out := s
	out.Workloads = make([]LiveWorkload, len(s.Workloads))
	for idx, w := range s.Workloads {
		out.Workloads[idx] = w
		out.Workloads[idx].Images = append([]string(nil), w.Images...)
	}
	out.Namespaces = append([]string(nil), s.Namespaces...)
	return out
}

func cloneEventsSnapshot(s EventsSnapshot) EventsSnapshot {
	out := s
	out.Events = append([]LiveEvent(nil), s.Events...)
	out.Namespaces = append([]string(nil), s.Namespaces...)
	return out
}

func workloadsCacheKey(clusterID, namespace string) string {
	if namespace == "" {
		return clusterID
	}
	return clusterID + "\x00" + namespace
}

func eventsCacheKey(clusterID, namespace, eventType string) string {
	if namespace == "" && eventType == "" {
		return clusterID
	}
	return clusterID + "\x00" + namespace + "\x00" + eventType
}

func (i *Inspector) getCachedWorkloads(key string) (WorkloadsSnapshot, bool) {
	if i == nil {
		return WorkloadsSnapshot{}, false
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.workloads == nil {
		return WorkloadsSnapshot{}, false
	}
	entry, ok := i.workloads[key]
	if !ok || !now.Before(entry.expiresAt) {
		if ok {
			delete(i.workloads, key)
		}
		return WorkloadsSnapshot{}, false
	}
	return cloneWorkloadsSnapshot(entry.snapshot), true
}

func (i *Inspector) putCachedWorkloads(key string, snap WorkloadsSnapshot) {
	if i == nil || key == "" {
		return
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.workloads == nil {
		i.workloads = make(map[string]cachedWorkloadsEntry)
	}
	if len(i.workloads) >= maxInspectCacheEntries {
		for k, v := range i.workloads {
			if !now.Before(v.expiresAt) {
				delete(i.workloads, k)
			}
		}
		if len(i.workloads) >= maxInspectCacheEntries {
			for k := range i.workloads {
				delete(i.workloads, k)
				break
			}
		}
	}
	i.workloads[key] = cachedWorkloadsEntry{snapshot: cloneWorkloadsSnapshot(snap), expiresAt: now.Add(i.ttl)}
}

func (i *Inspector) getCachedEvents(key string) (EventsSnapshot, bool) {
	if i == nil {
		return EventsSnapshot{}, false
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.events == nil {
		return EventsSnapshot{}, false
	}
	entry, ok := i.events[key]
	if !ok || !now.Before(entry.expiresAt) {
		if ok {
			delete(i.events, key)
		}
		return EventsSnapshot{}, false
	}
	return cloneEventsSnapshot(entry.snapshot), true
}

func (i *Inspector) putCachedEvents(key string, snap EventsSnapshot) {
	if i == nil || key == "" {
		return
	}
	now := i.nowFn()
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.events == nil {
		i.events = make(map[string]cachedEventsEntry)
	}
	if len(i.events) >= maxInspectCacheEntries {
		for k, v := range i.events {
			if !now.Before(v.expiresAt) {
				delete(i.events, k)
			}
		}
		if len(i.events) >= maxInspectCacheEntries {
			for k := range i.events {
				delete(i.events, k)
				break
			}
		}
	}
	i.events[key] = cachedEventsEntry{snapshot: cloneEventsSnapshot(snap), expiresAt: now.Add(i.ttl)}
}

func filterWorkloads(snap WorkloadsSnapshot, namespace string) WorkloadsSnapshot {
	if namespace == "" {
		return snap
	}
	filtered := make([]LiveWorkload, 0, len(snap.Workloads))
	for _, w := range snap.Workloads {
		if w.Namespace == namespace {
			filtered = append(filtered, w)
		}
	}
	snap.Workloads = filtered
	return snap
}

func filterEvents(snap EventsSnapshot, namespace, eventType string) EventsSnapshot {
	if namespace == "" && eventType == "" {
		return snap
	}
	filtered := make([]LiveEvent, 0, len(snap.Events))
	for _, ev := range snap.Events {
		if namespace != "" && ev.Namespace != namespace {
			continue
		}
		if eventType != "" && ev.Type != eventType {
			continue
		}
		filtered = append(filtered, ev)
	}
	snap.Events = filtered
	return snap
}

// ListWorkloads returns allowlisted live Deployments, StatefulSets, and DaemonSets.
func (i *Inspector) ListWorkloads(ctx context.Context, clusterID, kubeconfigYAML, namespace string, forceRefresh bool) (WorkloadsSnapshot, error) {
	namespace = strings.TrimSpace(namespace)
	if !ValidNamespace(namespace) {
		return WorkloadsSnapshot{}, ErrInvalidNamespace
	}
	cacheKey := workloadsCacheKey(clusterID, namespace)
	if !forceRefresh {
		if cached, ok := i.getCachedWorkloads(clusterID); ok && !cached.Truncated {
			return filterWorkloads(cached, namespace), nil
		}
		if cacheKey != clusterID {
			if cached, ok := i.getCachedWorkloads(cacheKey); ok {
				return cached, nil
			}
		}
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return WorkloadsSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if cacheKey != clusterID {
		if _, ok := i.getCachedWorkloads(clusterID); !ok {
			if full, fullErr := fetchWorkloadsSnapshot(reqCtx, server, client, token, "", i.nowFn()); fullErr == nil {
				i.putCachedWorkloads(clusterID, full)
				if !full.Truncated {
					return filterWorkloads(full, namespace), nil
				}
			}
		}
	}

	snap, err := fetchWorkloadsSnapshot(reqCtx, server, client, token, namespace, i.nowFn())
	if err != nil {
		return WorkloadsSnapshot{}, err
	}
	if cacheKey != clusterID {
		if unfiltered, ok := i.getCachedWorkloads(clusterID); ok {
			snap.Namespaces = mergeSortedUnique(unfiltered.Namespaces, snap.Namespaces)
		}
	}
	i.putCachedWorkloads(cacheKey, snap)
	return snap, nil
}

func fetchWorkloadsSnapshot(ctx context.Context, server string, client *http.Client, token, namespace string, now time.Time) (WorkloadsSnapshot, error) {
	type rawWorkloadItem struct {
		Metadata struct {
			Name              string `json:"name"`
			Namespace         string `json:"namespace"`
			CreationTimestamp string `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			Replicas *int32 `json:"replicas"`
			Template struct {
				Spec struct {
					Containers []struct {
						Image string `json:"image"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
		Status struct {
			Replicas               int32 `json:"replicas"`
			ReadyReplicas          int32 `json:"readyReplicas"`
			AvailableReplicas      int32 `json:"availableReplicas"`
			UpdatedReplicas        int32 `json:"updatedReplicas"`
			CurrentReplicas        int32 `json:"currentReplicas"`
			DesiredNumberScheduled int32 `json:"desiredNumberScheduled"`
			NumberReady            int32 `json:"numberReady"`
			NumberAvailable        int32 `json:"numberAvailable"`
			UpdatedNumberScheduled int32 `json:"updatedNumberScheduled"`
		} `json:"status"`
	}

	resources := []struct {
		kind     string
		resource string
	}{
		{"Deployment", "deployments"},
		{"StatefulSet", "statefulsets"},
		{"DaemonSet", "daemonsets"},
	}

	nsSet := make(map[string]struct{})
	workloads := make([]LiveWorkload, 0)
	truncated := false

	for _, res := range resources {
		basePath := "/apis/apps/v1/" + res.resource
		if namespace != "" {
			basePath = "/apis/apps/v1/namespaces/" + url.PathEscape(namespace) + "/" + res.resource
		}
		continueTok := ""
		for page := 0; page < maxWorkloadsPages; page++ {
			q := url.Values{}
			q.Set("limit", strconv.Itoa(workloadsPageLimit))
			if continueTok != "" {
				q.Set("continue", continueTok)
			}
			code, data, err := k8sRequest(ctx, client, http.MethodGet, server+basePath+"?"+q.Encode(), token, "", nil)
			if err != nil {
				return WorkloadsSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
			}
			if code != http.StatusOK {
				return WorkloadsSnapshot{}, fmt.Errorf("%w: kubernetes %s API returned HTTP %d", ErrClusterAPIUnreachable, res.resource, code)
			}
			var list struct {
				Metadata struct {
					Continue string `json:"continue"`
				} `json:"metadata"`
				Items []rawWorkloadItem `json:"items"`
			}
			if err := json.Unmarshal(data, &list); err != nil {
				return WorkloadsSnapshot{}, fmt.Errorf("%w: decode %s response: %v", ErrClusterAPIUnreachable, res.resource, err)
			}
			for _, item := range list.Items {
				if item.Metadata.Namespace != "" {
					nsSet[item.Metadata.Namespace] = struct{}{}
				}
				images := make([]string, 0, len(item.Spec.Template.Spec.Containers))
				seenImg := make(map[string]struct{}, len(item.Spec.Template.Spec.Containers))
				for _, c := range item.Spec.Template.Spec.Containers {
					if c.Image != "" {
						if _, exists := seenImg[c.Image]; !exists {
							seenImg[c.Image] = struct{}{}
							images = append(images, c.Image)
						}
					}
				}
				var desired, ready, available, updated int32
				switch res.kind {
				case "Deployment":
					desired = 1
					if item.Spec.Replicas != nil {
						desired = *item.Spec.Replicas
					}
					ready = item.Status.ReadyReplicas
					available = item.Status.AvailableReplicas
					updated = item.Status.UpdatedReplicas
				case "StatefulSet":
					desired = 1
					if item.Spec.Replicas != nil {
						desired = *item.Spec.Replicas
					}
					ready = item.Status.ReadyReplicas
					available = item.Status.AvailableReplicas
					if available == 0 && item.Status.ReadyReplicas > 0 {
						available = item.Status.ReadyReplicas
					}
					updated = item.Status.UpdatedReplicas
				case "DaemonSet":
					desired = item.Status.DesiredNumberScheduled
					ready = item.Status.NumberReady
					available = item.Status.NumberAvailable
					updated = item.Status.UpdatedNumberScheduled
				}
				workloads = append(workloads, LiveWorkload{
					Kind:      res.kind,
					Name:      item.Metadata.Name,
					Namespace: item.Metadata.Namespace,
					Desired:   desired,
					Ready:     ready,
					Available: available,
					Updated:   updated,
					Images:    images,
					CreatedAt: item.Metadata.CreationTimestamp,
				})
			}
			if list.Metadata.Continue == "" {
				break
			}
			continueTok = list.Metadata.Continue
			if page == maxWorkloadsPages-1 {
				truncated = true
			}
		}
	}

	sort.Slice(workloads, func(a, b int) bool {
		if workloads[a].Namespace != workloads[b].Namespace {
			return workloads[a].Namespace < workloads[b].Namespace
		}
		if workloads[a].Kind != workloads[b].Kind {
			return workloads[a].Kind < workloads[b].Kind
		}
		return workloads[a].Name < workloads[b].Name
	})

	namespaces := make([]string, 0, len(nsSet))
	for ns := range nsSet {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)

	return WorkloadsSnapshot{
		Workloads:  workloads,
		Namespaces: namespaces,
		Truncated:  truncated,
		ObservedAt: now.UTC(),
	}, nil
}

// ListEvents returns allowlisted Kubernetes events ordered newest-first.
func (i *Inspector) ListEvents(ctx context.Context, clusterID, kubeconfigYAML, namespace, eventType string, forceRefresh bool) (EventsSnapshot, error) {
	namespace = strings.TrimSpace(namespace)
	if !ValidNamespace(namespace) {
		return EventsSnapshot{}, ErrInvalidNamespace
	}
	eventType = strings.TrimSpace(eventType)
	if eventType != "" && eventType != "Normal" && eventType != "Warning" {
		return EventsSnapshot{}, ErrInvalidAction
	}
	cacheKey := eventsCacheKey(clusterID, namespace, eventType)
	if !forceRefresh {
		if cached, ok := i.getCachedEvents(clusterID); ok && !cached.Truncated {
			return filterEvents(cached, namespace, eventType), nil
		}
		if cacheKey != clusterID {
			if cached, ok := i.getCachedEvents(cacheKey); ok {
				return cached, nil
			}
		}
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return EventsSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if cacheKey != clusterID {
		if _, ok := i.getCachedEvents(clusterID); !ok {
			if full, fullErr := fetchEventsSnapshot(reqCtx, server, client, token, "", "", i.nowFn()); fullErr == nil {
				i.putCachedEvents(clusterID, full)
				if !full.Truncated {
					return filterEvents(full, namespace, eventType), nil
				}
			}
		}
	}

	snap, err := fetchEventsSnapshot(reqCtx, server, client, token, namespace, eventType, i.nowFn())
	if err != nil {
		return EventsSnapshot{}, err
	}
	if cacheKey != clusterID {
		if unfiltered, ok := i.getCachedEvents(clusterID); ok {
			snap.Namespaces = mergeSortedUnique(unfiltered.Namespaces, snap.Namespaces)
		}
	}
	i.putCachedEvents(cacheKey, snap)
	return snap, nil
}

func sanitizeEventText(s string, maxChars int, allowNewline bool) string {
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	b.Grow(min(len(s), maxChars))
	count := 0
	for _, r := range s {
		if count >= maxChars {
			break
		}
		if r == '\x00' || (unicode.IsControl(r) && (!allowNewline || (r != '\n' && r != '\t'))) {
			continue
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func fetchEventsSnapshot(ctx context.Context, server string, client *http.Client, token, namespace, eventType string, now time.Time) (EventsSnapshot, error) {
	basePath := "/api/v1/events"
	if namespace != "" {
		basePath = "/api/v1/namespaces/" + url.PathEscape(namespace) + "/events"
	}

	type rawEventItem struct {
		Metadata struct {
			Namespace         string `json:"namespace"`
			CreationTimestamp string `json:"creationTimestamp"`
		} `json:"metadata"`
		Type           string `json:"type"`
		Reason         string `json:"reason"`
		Message        string `json:"message"`
		Count          int32  `json:"count"`
		FirstTimestamp string `json:"firstTimestamp"`
		LastTimestamp  string `json:"lastTimestamp"`
		EventTime      string `json:"eventTime"`
		InvolvedObject struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"involvedObject"`
	}

	var allItems []rawEventItem
	continueTok := ""
	truncated := false
	for page := 0; page < maxEventsPages; page++ {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(eventsPageLimit))
		if eventType != "" {
			q.Set("fieldSelector", "type="+eventType)
		}
		if continueTok != "" {
			q.Set("continue", continueTok)
		}
		code, data, err := k8sRequest(ctx, client, http.MethodGet, server+basePath+"?"+q.Encode(), token, "", nil)
		if err != nil {
			return EventsSnapshot{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
		}
		if code != http.StatusOK {
			return EventsSnapshot{}, fmt.Errorf("%w: kubernetes events API returned HTTP %d", ErrClusterAPIUnreachable, code)
		}
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []rawEventItem `json:"items"`
		}
		if err := json.Unmarshal(data, &list); err != nil {
			return EventsSnapshot{}, fmt.Errorf("%w: decode events response: %v", ErrClusterAPIUnreachable, err)
		}
		allItems = append(allItems, list.Items...)
		if list.Metadata.Continue == "" {
			truncated = false
			break
		}
		continueTok = list.Metadata.Continue
		truncated = true
	}

	nsSet := make(map[string]struct{})
	events := make([]LiveEvent, 0, len(allItems))
	for _, item := range allItems {
		ns := item.Metadata.Namespace
		if ns == "" {
			ns = item.InvolvedObject.Namespace
		}
		if ns != "" {
			nsSet[ns] = struct{}{}
		}
		firstSeen := firstNonEmpty(item.FirstTimestamp, item.EventTime, item.Metadata.CreationTimestamp)
		lastSeen := firstNonEmpty(item.LastTimestamp, item.EventTime, item.Metadata.CreationTimestamp)
		cnt := item.Count
		if cnt <= 0 {
			cnt = 1
		}
		evType := item.Type
		if evType == "" {
			evType = "Normal"
		}
		events = append(events, LiveEvent{
			Type:         evType,
			Reason:       sanitizeEventText(item.Reason, maxEventReasonChars, false),
			Message:      sanitizeEventText(item.Message, maxEventMessageChars, true),
			Namespace:    ns,
			InvolvedKind: sanitizeEventText(item.InvolvedObject.Kind, 64, false),
			InvolvedName: sanitizeEventText(item.InvolvedObject.Name, 253, false),
			Count:        cnt,
			FirstSeen:    firstSeen,
			LastSeen:     lastSeen,
		})
	}

	sort.Slice(events, func(a, b int) bool {
		if events[a].LastSeen != events[b].LastSeen {
			return events[a].LastSeen > events[b].LastSeen
		}
		if events[a].Namespace != events[b].Namespace {
			return events[a].Namespace < events[b].Namespace
		}
		if events[a].InvolvedName != events[b].InvolvedName {
			return events[a].InvolvedName < events[b].InvolvedName
		}
		return events[a].Reason < events[b].Reason
	})

	namespaces := make([]string, 0, len(nsSet))
	for ns := range nsSet {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)

	return EventsSnapshot{
		Events:     events,
		Namespaces: namespaces,
		Truncated:  truncated,
		ObservedAt: now.UTC(),
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// GetPodLogs fetches bounded, sanitized logs for a pod container.
func (i *Inspector) GetPodLogs(ctx context.Context, clusterID, kubeconfigYAML, namespace, podName string, opts PodLogsOptions) (PodLogsResponse, error) {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" || !ValidNamespace(namespace) {
		return PodLogsResponse{}, ErrInvalidNamespace
	}
	podName = strings.TrimSpace(podName)
	if podName == "" || !ValidNodeName(podName) {
		return PodLogsResponse{}, ErrInvalidResourceName
	}
	container := strings.TrimSpace(opts.Container)
	if container != "" && !ValidNamespace(container) {
		return PodLogsResponse{}, ErrInvalidLogOptions
	}
	tailLines := opts.TailLines
	if tailLines == 0 {
		tailLines = defaultPodTailLines
	}
	if tailLines < 0 || tailLines > maxPodTailLines {
		return PodLogsResponse{}, ErrInvalidLogOptions
	}
	if opts.SinceSeconds < 0 || opts.SinceSeconds > maxPodSinceSeconds {
		return PodLogsResponse{}, ErrInvalidLogOptions
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return PodLogsResponse{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}

	q := url.Values{}
	q.Set("tailLines", strconv.Itoa(tailLines))
	q.Set("limitBytes", strconv.Itoa(maxPodLogBytes))
	if container != "" {
		q.Set("container", container)
	}
	if opts.Previous {
		q.Set("previous", "true")
	}
	if opts.SinceSeconds > 0 {
		q.Set("sinceSeconds", strconv.Itoa(opts.SinceSeconds))
	}

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	target := server + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName) + "/log?" + q.Encode()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		return PodLogsResponse{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	req.Header.Set("Accept", "text/plain, application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return PodLogsResponse{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPodLogBytes+1))
	if err != nil {
		return PodLogsResponse{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return PodLogsResponse{}, ErrResourceNotFound
	case http.StatusBadRequest:
		return PodLogsResponse{}, ErrInvalidLogOptions
	default:
		return PodLogsResponse{}, fmt.Errorf("%w: kubernetes pod logs API returned HTTP %d", ErrClusterAPIUnreachable, resp.StatusCode)
	}

	truncated := len(body) > maxPodLogBytes
	if truncated {
		body = body[:maxPodLogBytes]
	}
	cleaned := strings.ReplaceAll(strings.ToValidUTF8(string(body), "?"), "\x00", "")

	return PodLogsResponse{
		Namespace:  namespace,
		Pod:        podName,
		Container:  container,
		Logs:       cleaned,
		Truncated:  truncated,
		ObservedAt: i.nowFn().UTC(),
	}, nil
}

// DeletePod deletes a Kubernetes pod and invalidates cluster inspection caches.
func (i *Inspector) DeletePod(ctx context.Context, clusterID, kubeconfigYAML, namespace, podName string) error {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" || !ValidNamespace(namespace) {
		return ErrInvalidNamespace
	}
	podName = strings.TrimSpace(podName)
	if podName == "" || !ValidNodeName(podName) {
		return ErrInvalidResourceName
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	target := server + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName)
	code, _, err := k8sRequest(reqCtx, client, http.MethodDelete, target, token, "", nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	if code == http.StatusNotFound {
		return ErrResourceNotFound
	}
	if code != http.StatusOK && code != http.StatusAccepted {
		return fmt.Errorf("%w: delete pod returned HTTP %d", ErrClusterAPIUnreachable, code)
	}
	i.invalidateCluster(clusterID)
	return nil
}

func normalizeWorkloadKind(kind string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "deployments", "deployment":
		return "deployments", true
	case "statefulsets", "statefulset":
		return "statefulsets", true
	case "daemonsets", "daemonset":
		return "daemonsets", true
	default:
		return "", false
	}
}

// RestartWorkload triggers a rolling restart by patching the pod template's
// kubectl.kubernetes.io/restartedAt annotation.
func (i *Inspector) RestartWorkload(ctx context.Context, clusterID, kubeconfigYAML, kind, namespace, name string) (WorkloadRestartResult, error) {
	resKind, ok := normalizeWorkloadKind(kind)
	if !ok {
		return WorkloadRestartResult{}, ErrInvalidWorkloadKind
	}
	namespace = strings.TrimSpace(namespace)
	if namespace == "" || !ValidNamespace(namespace) {
		return WorkloadRestartResult{}, ErrInvalidNamespace
	}
	name = strings.TrimSpace(name)
	if name == "" || !ValidNodeName(name) {
		return WorkloadRestartResult{}, ErrInvalidResourceName
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return WorkloadRestartResult{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	restartedAt := i.nowFn().UTC().Truncate(time.Second)
	patchBody, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{
						"kubectl.kubernetes.io/restartedAt": restartedAt.Format(time.RFC3339),
					},
				},
			},
		},
	})
	if err != nil {
		return WorkloadRestartResult{}, err
	}

	target := server + "/apis/apps/v1/namespaces/" + url.PathEscape(namespace) + "/" + resKind + "/" + url.PathEscape(name)
	code, _, err := k8sRequest(reqCtx, client, http.MethodPatch, target, token, "application/strategic-merge-patch+json", patchBody)
	if err != nil {
		return WorkloadRestartResult{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	if code == http.StatusNotFound {
		return WorkloadRestartResult{}, ErrResourceNotFound
	}
	if code != http.StatusOK {
		return WorkloadRestartResult{}, fmt.Errorf("%w: restart workload returned HTTP %d", ErrClusterAPIUnreachable, code)
	}
	i.invalidateCluster(clusterID)
	return WorkloadRestartResult{
		Kind:        resKind,
		Namespace:   namespace,
		Name:        name,
		RestartedAt: restartedAt,
	}, nil
}

// ScaleWorkload updates the replica count for a Deployment or StatefulSet.
func (i *Inspector) ScaleWorkload(ctx context.Context, clusterID, kubeconfigYAML, kind, namespace, name string, replicas int32) (WorkloadScaleResult, error) {
	resKind, ok := normalizeWorkloadKind(kind)
	if !ok || resKind == "daemonsets" {
		return WorkloadScaleResult{}, ErrInvalidWorkloadKind
	}
	namespace = strings.TrimSpace(namespace)
	if namespace == "" || !ValidNamespace(namespace) {
		return WorkloadScaleResult{}, ErrInvalidNamespace
	}
	name = strings.TrimSpace(name)
	if name == "" || !ValidNodeName(name) {
		return WorkloadScaleResult{}, ErrInvalidResourceName
	}
	if replicas < 0 || replicas > maxWorkloadReplicas {
		return WorkloadScaleResult{}, ErrInvalidAction
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return WorkloadScaleResult{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	patchBody, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"replicas": replicas,
		},
	})
	if err != nil {
		return WorkloadScaleResult{}, err
	}

	target := server + "/apis/apps/v1/namespaces/" + url.PathEscape(namespace) + "/" + resKind + "/" + url.PathEscape(name) + "/scale"
	code, _, err := k8sRequest(reqCtx, client, http.MethodPatch, target, token, "application/merge-patch+json", patchBody)
	if err != nil {
		return WorkloadScaleResult{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	if code == http.StatusNotFound {
		return WorkloadScaleResult{}, ErrResourceNotFound
	}
	if code != http.StatusOK {
		return WorkloadScaleResult{}, fmt.Errorf("%w: scale workload returned HTTP %d", ErrClusterAPIUnreachable, code)
	}
	i.invalidateCluster(clusterID)
	return WorkloadScaleResult{
		Kind:      resKind,
		Namespace: namespace,
		Name:      name,
		Replicas:  replicas,
	}, nil
}

func k8sSetNodeUnschedulable(ctx context.Context, server string, client *http.Client, token, nodeName string, unschedulable bool) error {
	target := server + "/api/v1/nodes/" + url.PathEscape(nodeName)
	patch := []byte(fmt.Sprintf(`{"spec":{"unschedulable":%t}}`, unschedulable))
	code, _, err := k8sRequest(ctx, client, http.MethodPatch, target, token, "application/strategic-merge-patch+json", patch)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}
	if code == http.StatusNotFound {
		return ErrResourceNotFound
	}
	if code != http.StatusOK {
		return fmt.Errorf("%w: patch node %s returned HTTP %d", ErrClusterAPIUnreachable, nodeName, code)
	}
	return nil
}

// NodeAction performs cordon, uncordon, or drain on a Kubernetes node without
// deleting the Node object.
func (i *Inspector) NodeAction(ctx context.Context, clusterID, kubeconfigYAML, nodeName, action string) (NodeActionResult, error) {
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" || !ValidNodeName(nodeName) {
		return NodeActionResult{}, ErrInvalidNodeName
	}
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "cordon", "uncordon", "drain":
	default:
		return NodeActionResult{}, ErrInvalidAction
	}

	server, client, token, err := ParseKubeconfigClient(kubeconfigYAML)
	if err != nil {
		return NodeActionResult{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
	}

	timeout := 5 * time.Second
	if action == "drain" {
		timeout = 9 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	unschedulable := action != "uncordon"
	if err := k8sSetNodeUnschedulable(reqCtx, server, client, token, nodeName, unschedulable); err != nil {
		return NodeActionResult{}, err
	}

	res := NodeActionResult{
		Node:          nodeName,
		Action:        action,
		Unschedulable: unschedulable,
	}

	if action == "drain" {
		pods, err := k8sListNodePods(reqCtx, server, client, token, nodeName)
		if err != nil {
			return NodeActionResult{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
		}
		for _, pod := range pods {
			if !isEvictablePod(pod) {
				continue
			}
			evicted, err := k8sEvictPod(reqCtx, server, client, token, pod.Metadata.Namespace, pod.Metadata.Name)
			if err != nil {
				return NodeActionResult{}, fmt.Errorf("%w: %v", ErrClusterAPIUnreachable, err)
			}
			if evicted {
				res.Evicted++
			} else {
				res.PDBBlocked++
				res.Remaining++
			}
		}
	}

	i.invalidateCluster(clusterID)
	return res, nil
}
