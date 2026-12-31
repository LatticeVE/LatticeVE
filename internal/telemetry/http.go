package telemetry

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

var httpDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type httpKey struct {
	method      string
	route       string
	statusClass string
}

type routeKey struct {
	method string
	route  string
}

type durationHist struct {
	buckets []uint64
	count   uint64
	sum     float64
}

func newDurationHist() *durationHist {
	return &durationHist{buckets: make([]uint64, len(httpDurationBuckets))}
}

func (h *durationHist) observe(seconds float64) {
	h.count++
	h.sum += seconds
	for i, bound := range httpDurationBuckets {
		if seconds <= bound {
			h.buckets[i]++
		}
	}
}

type loopKey struct {
	loop   string
	result string
}

// ControllerMetrics records controller HTTP, background loop, leader, and Go runtime metrics
// for both OpenTelemetry export and Prometheus /metrics exposition.
type ControllerMetrics struct {
	startedAt time.Time
	inFlight  atomic.Int64
	leader    atomic.Int64

	mu         sync.Mutex
	requests   map[httpKey]uint64
	durations  map[routeKey]*durationHist
	loopRuns   map[loopKey]uint64
	loopErrors map[string]uint64

	otelReqCounter  metric.Int64Counter
	otelReqDuration metric.Float64Histogram
	otelInFlight    metric.Int64UpDownCounter
	otelLoopCounter metric.Int64Counter
}

// NewControllerMetrics initializes a ControllerMetrics collector backed by the global OTel meter.
func NewControllerMetrics(meter metric.Meter) *ControllerMetrics {
	if meter == nil {
		meter = otel.Meter("latticeve/controller")
	}
	reqCounter, _ := meter.Int64Counter("latticeve.http.requests",
		metric.WithDescription("Total HTTP requests served by the LatticeVE controller."))
	reqDuration, _ := meter.Float64Histogram("latticeve.http.request.duration",
		metric.WithUnit("s"),
		metric.WithDescription("HTTP request latency in seconds."))
	inFlight, _ := meter.Int64UpDownCounter("latticeve.http.requests_in_flight",
		metric.WithDescription("Current number of in-flight HTTP requests."))
	loopCounter, _ := meter.Int64Counter("latticeve.controller.loop.runs",
		metric.WithDescription("Background controller loop executions by loop name and result."))

	return &ControllerMetrics{
		startedAt:       time.Now(),
		requests:        make(map[httpKey]uint64),
		durations:       make(map[routeKey]*durationHist),
		loopRuns:        make(map[loopKey]uint64),
		loopErrors:      make(map[string]uint64),
		otelReqCounter:  reqCounter,
		otelReqDuration: reqDuration,
		otelInFlight:    inFlight,
		otelLoopCounter: loopCounter,
	}
}

// SetLeader updates whether this controller instance currently holds the leader lease.
func (m *ControllerMetrics) SetLeader(active bool) {
	if m == nil {
		return
	}
	if active {
		m.leader.Store(1)
	} else {
		m.leader.Store(0)
	}
}

// RecordLoop records an execution or error for a named controller background loop.
func (m *ControllerMetrics) RecordLoop(ctx context.Context, loop string, err error) {
	if m == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "error"
	}
	m.mu.Lock()
	m.loopRuns[loopKey{loop: loop, result: result}]++
	if err != nil {
		m.loopErrors[loop]++
	}
	m.mu.Unlock()
	if m.otelLoopCounter != nil {
		m.otelLoopCounter.Add(ctx, 1, metric.WithAttributes(
			attribute.String("loop", loop),
			attribute.String("result", result),
		))
	}
}

func (m *ControllerMetrics) recordHTTP(ctx context.Context, method, route string, status int, d time.Duration) {
	sc := statusClass(status)
	sec := d.Seconds()

	m.mu.Lock()
	m.requests[httpKey{method: method, route: route, statusClass: sc}]++
	rk := routeKey{method: method, route: route}
	hist, ok := m.durations[rk]
	if !ok {
		hist = newDurationHist()
		m.durations[rk] = hist
	}
	hist.observe(sec)
	m.mu.Unlock()

	if m.otelReqCounter != nil {
		m.otelReqCounter.Add(ctx, 1, metric.WithAttributes(
			attribute.String("http.request.method", method),
			attribute.String("http.route", route),
			attribute.String("http.response.status_class", sc),
		))
	}
	if m.otelReqDuration != nil {
		m.otelReqDuration.Record(ctx, sec, metric.WithAttributes(
			attribute.String("http.request.method", method),
			attribute.String("http.route", route),
		))
	}
}

// RenderPrometheus formats controller HTTP, loop, leader, and Go runtime metrics
// in Prometheus text exposition format.
func (m *ControllerMetrics) RenderPrometheus() string {
	if m == nil {
		return ""
	}
	var b strings.Builder

	b.WriteString("# HELP latticeve_controller_leader Whether this controller instance currently holds the leader lease (1 or 0).\n")
	b.WriteString("# TYPE latticeve_controller_leader gauge\n")
	fmt.Fprintf(&b, "latticeve_controller_leader %d\n", m.leader.Load())

	b.WriteString("# HELP latticeve_http_requests_in_flight Current number of in-flight HTTP requests.\n")
	b.WriteString("# TYPE latticeve_http_requests_in_flight gauge\n")
	fmt.Fprintf(&b, "latticeve_http_requests_in_flight %d\n", m.inFlight.Load())

	m.mu.Lock()
	reqKeys := make([]httpKey, 0, len(m.requests))
	for k := range m.requests {
		reqKeys = append(reqKeys, k)
	}
	sort.Slice(reqKeys, func(i, j int) bool {
		if reqKeys[i].route != reqKeys[j].route {
			return reqKeys[i].route < reqKeys[j].route
		}
		if reqKeys[i].method != reqKeys[j].method {
			return reqKeys[i].method < reqKeys[j].method
		}
		return reqKeys[i].statusClass < reqKeys[j].statusClass
	})
	if len(reqKeys) > 0 {
		b.WriteString("# HELP latticeve_http_requests_total Total HTTP requests handled by the controller.\n")
		b.WriteString("# TYPE latticeve_http_requests_total counter\n")
		for _, k := range reqKeys {
			fmt.Fprintf(&b, "latticeve_http_requests_total{method=\"%s\",route=\"%s\",status_class=\"%s\"} %d\n",
				escapeLabel(k.method), escapeLabel(k.route), escapeLabel(k.statusClass), m.requests[k])
		}
	}

	durKeys := make([]routeKey, 0, len(m.durations))
	for k := range m.durations {
		durKeys = append(durKeys, k)
	}
	sort.Slice(durKeys, func(i, j int) bool {
		if durKeys[i].route != durKeys[j].route {
			return durKeys[i].route < durKeys[j].route
		}
		return durKeys[i].method < durKeys[j].method
	})
	if len(durKeys) > 0 {
		b.WriteString("# HELP latticeve_http_request_duration_seconds HTTP request latency histogram in seconds.\n")
		b.WriteString("# TYPE latticeve_http_request_duration_seconds histogram\n")
		for _, k := range durKeys {
			h := m.durations[k]
			lbl := fmt.Sprintf("method=\"%s\",route=\"%s\"", escapeLabel(k.method), escapeLabel(k.route))
			for i, bound := range httpDurationBuckets {
				fmt.Fprintf(&b, "latticeve_http_request_duration_seconds_bucket{%s,le=\"%g\"} %d\n", lbl, bound, h.buckets[i])
			}
			fmt.Fprintf(&b, "latticeve_http_request_duration_seconds_bucket{%s,le=\"+Inf\"} %d\n", lbl, h.count)
			fmt.Fprintf(&b, "latticeve_http_request_duration_seconds_sum{%s} %.6f\n", lbl, h.sum)
			fmt.Fprintf(&b, "latticeve_http_request_duration_seconds_count{%s} %d\n", lbl, h.count)
		}
	}

	lKeys := make([]loopKey, 0, len(m.loopRuns))
	for k := range m.loopRuns {
		lKeys = append(lKeys, k)
	}
	sort.Slice(lKeys, func(i, j int) bool {
		if lKeys[i].loop != lKeys[j].loop {
			return lKeys[i].loop < lKeys[j].loop
		}
		return lKeys[i].result < lKeys[j].result
	})
	if len(lKeys) > 0 {
		b.WriteString("# HELP latticeve_controller_loop_runs_total Controller background loop executions by loop and result.\n")
		b.WriteString("# TYPE latticeve_controller_loop_runs_total counter\n")
		for _, k := range lKeys {
			fmt.Fprintf(&b, "latticeve_controller_loop_runs_total{loop=\"%s\",result=\"%s\"} %d\n",
				escapeLabel(k.loop), escapeLabel(k.result), m.loopRuns[k])
		}
	}
	m.mu.Unlock()

	writeRuntimePrometheus(&b, "latticeve", m.startedAt)
	return b.String()
}

// WrapHTTPHandler instruments an HTTP handler with OpenTelemetry spans and ControllerMetrics.
func WrapHTTPHandler(next http.Handler, metrics *ControllerMetrics) http.Handler {
	tracer := otel.Tracer("latticeve/http")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))

		skipTrace := isNoisyPath(r.URL.Path)
		var span trace.Span
		if !skipTrace {
			ctx, span = tracer.Start(ctx, r.Method+" "+normalizePath(r.URL.Path),
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(
					semconv.HTTPRequestMethodKey.String(r.Method),
					semconv.URLPath(r.URL.Path),
				),
			)
			defer span.End()
		}

		if metrics != nil {
			metrics.inFlight.Add(1)
			if metrics.otelInFlight != nil {
				metrics.otelInFlight.Add(ctx, 1)
			}
			defer func() {
				metrics.inFlight.Add(-1)
				if metrics.otelInFlight != nil {
					metrics.otelInFlight.Add(ctx, -1)
				}
			}()
		}

		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		req := r.WithContext(ctx)
		next.ServeHTTP(sw, req)

		route := routeLabel(req)
		if span != nil {
			span.SetName(r.Method + " " + route)
			span.SetAttributes(
				semconv.HTTPRoute(route),
				semconv.HTTPResponseStatusCode(sw.status),
			)
			if sw.status >= 500 {
				span.SetStatus(codes.Error, http.StatusText(sw.status))
			}
		}
		if metrics != nil {
			metrics.recordHTTP(ctx, r.Method, route, sw.status, time.Since(start))
		}
	})
}

func isNoisyPath(p string) bool {
	return p == "/healthz" || p == "/readyz" || p == "/metrics" || strings.HasPrefix(p, "/_app/")
}

func routeLabel(r *http.Request) string {
	if p := strings.TrimSpace(r.Pattern); p != "" {
		if _, rest, ok := strings.Cut(p, " "); ok {
			return rest
		}
		return p
	}
	return normalizePath(r.URL.Path)
}

func normalizePath(p string) string {
	switch {
	case p == "/healthz", p == "/readyz", p == "/metrics":
		return p
	case strings.HasPrefix(p, "/_app/"), strings.HasPrefix(p, "/favicon"):
		return "/assets"
	case strings.HasPrefix(p, "/api/agent/v1/"):
		return "/api/agent/v1/*"
	case strings.HasPrefix(p, "/api/v1/"):
		return "/api/v1/*"
	case strings.HasPrefix(p, "/auth/"):
		return "/auth/*"
	default:
		return "/ui"
	}
}

func statusClass(code int) string {
	switch {
	case code >= 500:
		return "5xx"
	case code >= 400:
		return "4xx"
	case code >= 300:
		return "3xx"
	case code >= 200:
		return "2xx"
	default:
		return "1xx"
	}
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	return hj.Hijack()
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func escapeLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

func writeRuntimePrometheus(b *strings.Builder, prefix string, startedAt time.Time) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	fmt.Fprintf(b, "# HELP %s_process_uptime_seconds Process uptime in seconds.\n", prefix)
	fmt.Fprintf(b, "# TYPE %s_process_uptime_seconds gauge\n", prefix)
	fmt.Fprintf(b, "%s_process_uptime_seconds %.3f\n", prefix, time.Since(startedAt).Seconds())

	fmt.Fprintf(b, "# HELP %s_go_goroutines Number of active goroutines.\n", prefix)
	fmt.Fprintf(b, "# TYPE %s_go_goroutines gauge\n", prefix)
	fmt.Fprintf(b, "%s_go_goroutines %d\n", prefix, runtime.NumGoroutine())

	fmt.Fprintf(b, "# HELP %s_go_mem_alloc_bytes Current heap allocation in bytes.\n", prefix)
	fmt.Fprintf(b, "# TYPE %s_go_mem_alloc_bytes gauge\n", prefix)
	fmt.Fprintf(b, "%s_go_mem_alloc_bytes %d\n", prefix, ms.Alloc)

	fmt.Fprintf(b, "# HELP %s_go_mem_sys_bytes Total bytes of memory obtained from the OS.\n", prefix)
	fmt.Fprintf(b, "# TYPE %s_go_mem_sys_bytes gauge\n", prefix)
	fmt.Fprintf(b, "%s_go_mem_sys_bytes %d\n", prefix, ms.Sys)

	fmt.Fprintf(b, "# HELP %s_go_gc_cycles_total Total completed GC cycles.\n", prefix)
	fmt.Fprintf(b, "# TYPE %s_go_gc_cycles_total counter\n", prefix)
	fmt.Fprintf(b, "%s_go_gc_cycles_total %d\n", prefix, ms.NumGC)
}
