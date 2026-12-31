package telemetry

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type taskKey struct {
	action  string
	runtime string
	result  string
}

type taskRouteKey struct {
	action  string
	runtime string
}

// AgentMetrics records host-agent heartbeat, task execution, certificate expiry,
// and runtime metrics for both OpenTelemetry export and local Prometheus /metrics scraping.
type AgentMetrics struct {
	startedAt time.Time
	hostID    string
	version   string
	commit    string

	fenced            atomic.Int64
	vmsMonitored      atomic.Int64
	lastHeartbeatUnix atomic.Int64
	certExpirySeconds atomic.Int64

	mu           sync.Mutex
	heartbeats   map[string]uint64
	hbDuration   *durationHist
	tasks        map[taskKey]uint64
	taskDuration map[taskRouteKey]*durationHist

	otelHBCounter   metric.Int64Counter
	otelHBDuration  metric.Float64Histogram
	otelTaskCounter metric.Int64Counter
	otelTaskDur     metric.Float64Histogram
}

// NewAgentMetrics initializes an AgentMetrics collector backed by the given OTel meter.
func NewAgentMetrics(meter metric.Meter, hostID, ver, commit string) *AgentMetrics {
	if meter == nil {
		meter = otel.Meter("latticeve/agent")
	}
	hbCounter, _ := meter.Int64Counter("latticeve.agent.heartbeats",
		metric.WithDescription("Host agent heartbeat attempts by result."))
	hbDuration, _ := meter.Float64Histogram("latticeve.agent.heartbeat.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Host agent heartbeat cycle duration in seconds."))
	taskCounter, _ := meter.Int64Counter("latticeve.agent.tasks",
		metric.WithDescription("Host agent tasks executed by action, runtime, and result."))
	taskDur, _ := meter.Float64Histogram("latticeve.agent.task.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Host agent task execution duration in seconds."))

	m := &AgentMetrics{
		startedAt:       time.Now(),
		hostID:          hostID,
		version:         ver,
		commit:          commit,
		heartbeats:      make(map[string]uint64),
		hbDuration:      newDurationHist(),
		tasks:           make(map[taskKey]uint64),
		taskDuration:    make(map[taskRouteKey]*durationHist),
		otelHBCounter:   hbCounter,
		otelHBDuration:  hbDuration,
		otelTaskCounter: taskCounter,
		otelTaskDur:     taskDur,
	}
	m.certExpirySeconds.Store(-1)
	return m
}

// SetFenced updates whether the host agent is currently self-fenced.
func (m *AgentMetrics) SetFenced(fenced bool) {
	if m == nil {
		return
	}
	if fenced {
		m.fenced.Store(1)
	} else {
		m.fenced.Store(0)
	}
}

// SetCertExpiry updates the remaining lifetime of the host-agent mTLS client certificate.
func (m *AgentMetrics) SetCertExpiry(remaining time.Duration) {
	if m == nil {
		return
	}
	m.certExpirySeconds.Store(int64(remaining.Seconds()))
}

// RecordHeartbeat records a completed host-agent heartbeat cycle.
func (m *AgentMetrics) RecordHeartbeat(ctx context.Context, d time.Duration, err error, vmCount int) {
	if m == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "error"
	} else {
		m.lastHeartbeatUnix.Store(time.Now().Unix())
		m.vmsMonitored.Store(int64(vmCount))
	}
	sec := d.Seconds()

	m.mu.Lock()
	m.heartbeats[result]++
	m.hbDuration.observe(sec)
	m.mu.Unlock()

	if m.otelHBCounter != nil {
		m.otelHBCounter.Add(ctx, 1, metric.WithAttributes(attribute.String("result", result)))
	}
	if m.otelHBDuration != nil {
		m.otelHBDuration.Record(ctx, sec, metric.WithAttributes(attribute.String("result", result)))
	}
}

// RecordTask records a completed host-agent VM or storage task.
func (m *AgentMetrics) RecordTask(ctx context.Context, action, rt string, d time.Duration, err error) {
	if m == nil {
		return
	}
	if rt == "" {
		rt = "none"
	}
	result := "ok"
	if err != nil {
		result = "error"
	}
	sec := d.Seconds()

	m.mu.Lock()
	m.tasks[taskKey{action: action, runtime: rt, result: result}]++
	rk := taskRouteKey{action: action, runtime: rt}
	h, ok := m.taskDuration[rk]
	if !ok {
		h = newDurationHist()
		m.taskDuration[rk] = h
	}
	h.observe(sec)
	m.mu.Unlock()

	if m.otelTaskCounter != nil {
		m.otelTaskCounter.Add(ctx, 1, metric.WithAttributes(
			attribute.String("action", action),
			attribute.String("runtime", rt),
			attribute.String("result", result),
		))
	}
	if m.otelTaskDur != nil {
		m.otelTaskDur.Record(ctx, sec, metric.WithAttributes(
			attribute.String("action", action),
			attribute.String("runtime", rt),
		))
	}
}

// RenderPrometheus formats host-agent metrics in Prometheus text exposition format.
func (m *AgentMetrics) RenderPrometheus() string {
	if m == nil {
		return ""
	}
	var b strings.Builder

	b.WriteString("# HELP latticeve_agent_up Whether the LatticeVE host agent metrics endpoint is healthy.\n")
	b.WriteString("# TYPE latticeve_agent_up gauge\n")
	b.WriteString("latticeve_agent_up 1\n")

	b.WriteString("# HELP latticeve_agent_build_info Build metadata for the LatticeVE host agent.\n")
	b.WriteString("# TYPE latticeve_agent_build_info gauge\n")
	fmt.Fprintf(&b, "latticeve_agent_build_info{version=\"%s\",commit=\"%s\",host_id=\"%s\"} 1\n",
		escapeLabel(m.version), escapeLabel(m.commit), escapeLabel(m.hostID))

	b.WriteString("# HELP latticeve_agent_fenced Whether the host agent has self-fenced local VMs (1 or 0).\n")
	b.WriteString("# TYPE latticeve_agent_fenced gauge\n")
	fmt.Fprintf(&b, "latticeve_agent_fenced %d\n", m.fenced.Load())

	b.WriteString("# HELP latticeve_agent_vms_monitored Number of local VMs observed in the latest metrics collection.\n")
	b.WriteString("# TYPE latticeve_agent_vms_monitored gauge\n")
	fmt.Fprintf(&b, "latticeve_agent_vms_monitored %d\n", m.vmsMonitored.Load())

	b.WriteString("# HELP latticeve_agent_last_heartbeat_timestamp_seconds Unix timestamp of the last successful heartbeat (0 if none).\n")
	b.WriteString("# TYPE latticeve_agent_last_heartbeat_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "latticeve_agent_last_heartbeat_timestamp_seconds %d\n", m.lastHeartbeatUnix.Load())

	b.WriteString("# HELP latticeve_agent_cert_expiry_seconds Seconds remaining until the agent client certificate expires (-1 if unknown).\n")
	b.WriteString("# TYPE latticeve_agent_cert_expiry_seconds gauge\n")
	fmt.Fprintf(&b, "latticeve_agent_cert_expiry_seconds %d\n", m.certExpirySeconds.Load())

	m.mu.Lock()
	hbResults := make([]string, 0, len(m.heartbeats))
	for k := range m.heartbeats {
		hbResults = append(hbResults, k)
	}
	sort.Strings(hbResults)
	if len(hbResults) > 0 {
		b.WriteString("# HELP latticeve_agent_heartbeats_total Total host agent heartbeats by result.\n")
		b.WriteString("# TYPE latticeve_agent_heartbeats_total counter\n")
		for _, r := range hbResults {
			fmt.Fprintf(&b, "latticeve_agent_heartbeats_total{result=\"%s\"} %d\n", escapeLabel(r), m.heartbeats[r])
		}
	}
	if m.hbDuration.count > 0 {
		b.WriteString("# HELP latticeve_agent_heartbeat_duration_seconds Host agent heartbeat latency histogram in seconds.\n")
		b.WriteString("# TYPE latticeve_agent_heartbeat_duration_seconds histogram\n")
		for i, bound := range httpDurationBuckets {
			fmt.Fprintf(&b, "latticeve_agent_heartbeat_duration_seconds_bucket{le=\"%g\"} %d\n", bound, m.hbDuration.buckets[i])
		}
		fmt.Fprintf(&b, "latticeve_agent_heartbeat_duration_seconds_bucket{le=\"+Inf\"} %d\n", m.hbDuration.count)
		fmt.Fprintf(&b, "latticeve_agent_heartbeat_duration_seconds_sum %.6f\n", m.hbDuration.sum)
		fmt.Fprintf(&b, "latticeve_agent_heartbeat_duration_seconds_count %d\n", m.hbDuration.count)
	}

	tKeys := make([]taskKey, 0, len(m.tasks))
	for k := range m.tasks {
		tKeys = append(tKeys, k)
	}
	sort.Slice(tKeys, func(i, j int) bool {
		if tKeys[i].action != tKeys[j].action {
			return tKeys[i].action < tKeys[j].action
		}
		if tKeys[i].runtime != tKeys[j].runtime {
			return tKeys[i].runtime < tKeys[j].runtime
		}
		return tKeys[i].result < tKeys[j].result
	})
	if len(tKeys) > 0 {
		b.WriteString("# HELP latticeve_agent_tasks_total Total host agent tasks executed by action, runtime, and result.\n")
		b.WriteString("# TYPE latticeve_agent_tasks_total counter\n")
		for _, k := range tKeys {
			fmt.Fprintf(&b, "latticeve_agent_tasks_total{action=\"%s\",runtime=\"%s\",result=\"%s\"} %d\n",
				escapeLabel(k.action), escapeLabel(k.runtime), escapeLabel(k.result), m.tasks[k])
		}
	}

	tdKeys := make([]taskRouteKey, 0, len(m.taskDuration))
	for k := range m.taskDuration {
		tdKeys = append(tdKeys, k)
	}
	sort.Slice(tdKeys, func(i, j int) bool {
		if tdKeys[i].action != tdKeys[j].action {
			return tdKeys[i].action < tdKeys[j].action
		}
		return tdKeys[i].runtime < tdKeys[j].runtime
	})
	if len(tdKeys) > 0 {
		b.WriteString("# HELP latticeve_agent_task_duration_seconds Host agent task execution duration histogram in seconds.\n")
		b.WriteString("# TYPE latticeve_agent_task_duration_seconds histogram\n")
		for _, k := range tdKeys {
			h := m.taskDuration[k]
			lbl := fmt.Sprintf("action=\"%s\",runtime=\"%s\"", escapeLabel(k.action), escapeLabel(k.runtime))
			for i, bound := range httpDurationBuckets {
				fmt.Fprintf(&b, "latticeve_agent_task_duration_seconds_bucket{%s,le=\"%g\"} %d\n", lbl, bound, h.buckets[i])
			}
			fmt.Fprintf(&b, "latticeve_agent_task_duration_seconds_bucket{%s,le=\"+Inf\"} %d\n", lbl, h.count)
			fmt.Fprintf(&b, "latticeve_agent_task_duration_seconds_sum{%s} %.6f\n", lbl, h.sum)
			fmt.Fprintf(&b, "latticeve_agent_task_duration_seconds_count{%s} %d\n", lbl, h.count)
		}
	}
	m.mu.Unlock()

	writeRuntimePrometheus(&b, "latticeve_agent", m.startedAt)
	return b.String()
}

// AgentMetricsHandler builds the HTTP handler for the host agent's /metrics and /healthz endpoints.
func AgentMetricsHandler(m *AgentMetrics, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if token != "" {
			authz := strings.TrimSpace(r.Header.Get("Authorization"))
			if len(authz) <= 7 || !strings.EqualFold(authz[:7], "Bearer ") {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			got := strings.TrimSpace(authz[7:])
			if len(got) != len(token) || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(m.RenderPrometheus()))
	})
	return mux
}

// StartAgentMetricsServer starts a local Prometheus /metrics HTTP listener for latticeve-agent
// and shuts it down cleanly when ctx is canceled.
func StartAgentMetricsServer(ctx context.Context, addr, token string, m *AgentMetrics, logf func(string, ...any)) (string, <-chan struct{}, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{
		Handler:           AgentMetricsHandler(m, token),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && logf != nil {
			logf("agent metrics server error: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	return ln.Addr().String(), done, nil
}
