package telemetry

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSetupDisabledAndNoEndpoint(t *testing.T) {
	p, err := Setup(context.Background(), Config{
		ServiceName: "latticeve-controller",
		Role:        "controller",
		Version:     "0.2.3",
		Commit:      "abc1234",
	})
	if err != nil {
		t.Fatalf("Setup(no endpoint): %v", err)
	}
	if p.OTLPEnabled() {
		t.Fatal("expected OTLPEnabled=false when no endpoint is set")
	}
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestSetupWithOTLPHTTPCollector(t *testing.T) {
	var traceHits, metricHits atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/traces":
			traceHits.Add(1)
		case "/v1/metrics":
			metricHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	ctx := context.Background()
	p, err := Setup(ctx, Config{
		ServiceName:    "latticeve-test",
		Role:           "controller",
		Version:        "0.2.3",
		OTLPEndpoint:   collector.URL,
		SampleRatio:    1.0,
		MetricInterval: time.Second,
	})
	if err != nil {
		t.Fatalf("Setup(OTLP): %v", err)
	}
	if !p.OTLPEnabled() {
		t.Fatal("expected OTLPEnabled=true")
	}

	_, span := p.Tracer("test").Start(ctx, "test-op")
	span.End()
	cm := NewControllerMetrics(p.Meter("test"))
	cm.RecordLoop(ctx, "k3s_reconciler", nil)

	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := p.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if traceHits.Load() == 0 {
		t.Fatal("expected at least one OTLP trace batch POST to /v1/traces")
	}
	if metricHits.Load() == 0 {
		t.Fatal("expected at least one OTLP metric batch POST to /v1/metrics")
	}
}

func TestControllerMetricsAndHTTPMiddleware(t *testing.T) {
	cm := NewControllerMetrics(nil)
	cm.SetLeader(true)
	cm.RecordLoop(context.Background(), "ovn_reconciler", nil)
	cm.RecordLoop(context.Background(), "ovn_reconciler", errors.New("timeout"))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/zones", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"zones":[]}`))
	})
	mux.HandleFunc("GET /api/v1/fail", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	wrapped := WrapHTTPHandler(mux, cm)
	for _, path := range []string{"/api/v1/zones", "/api/v1/fail", "/healthz"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		wrapped.ServeHTTP(rec, req)
	}

	out := cm.RenderPrometheus()
	for _, want := range []string{
		"latticeve_controller_leader 1",
		"latticeve_http_requests_in_flight 0",
		`latticeve_http_requests_total{method="GET",route="/api/v1/zones",status_class="2xx"} 1`,
		`latticeve_http_requests_total{method="GET",route="/api/v1/fail",status_class="5xx"} 1`,
		`latticeve_http_request_duration_seconds_count{method="GET",route="/api/v1/zones"} 1`,
		`latticeve_controller_loop_runs_total{loop="ovn_reconciler",result="ok"} 1`,
		`latticeve_controller_loop_runs_total{loop="ovn_reconciler",result="error"} 1`,
		"latticeve_go_goroutines ",
		"latticeve_process_uptime_seconds ",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in controller prometheus output:\n%s", want, out)
		}
	}
}

func TestAgentMetricsAndHTTPServer(t *testing.T) {
	am := NewAgentMetrics(nil, "host-1", "0.2.3", "deadbeef")
	am.SetFenced(false)
	am.SetCertExpiry(72 * time.Hour)
	am.RecordHeartbeat(context.Background(), 120*time.Millisecond, nil, 3)
	am.RecordHeartbeat(context.Background(), 50*time.Millisecond, errors.New("dial err"), 0)
	am.RecordTask(context.Background(), "start", "firecracker", 800*time.Millisecond, nil)
	am.RecordTask(context.Background(), "delete", "libvirt", 200*time.Millisecond, errors.New("disk busy"))

	h := AgentMetricsHandler(am, "secret-token")

	// /healthz is unauthenticated.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("GET /healthz = %d, want 204", rec.Code)
	}

	// /metrics requires Bearer token when configured.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /metrics = %d, want 401", rec.Code)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("auth GET /metrics = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"latticeve_agent_up 1",
		`latticeve_agent_build_info{version="0.2.3",commit="deadbeef",host_id="host-1"} 1`,
		"latticeve_agent_fenced 0",
		"latticeve_agent_vms_monitored 3",
		`latticeve_agent_heartbeats_total{result="ok"} 1`,
		`latticeve_agent_heartbeats_total{result="error"} 1`,
		`latticeve_agent_tasks_total{action="start",runtime="firecracker",result="ok"} 1`,
		`latticeve_agent_tasks_total{action="delete",runtime="libvirt",result="error"} 1`,
		"latticeve_agent_cert_expiry_seconds ",
		"latticeve_agent_go_goroutines ",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in agent prometheus output:\n%s", want, body)
		}
	}
}

func TestConfigureLoggingJSON(t *testing.T) {
	t.Setenv("LATTICEVE_LOG_FORMAT", "json")
	t.Setenv("LATTICEVE_LOG_LEVEL", "debug")
	oldLogWriter, oldLogFlags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		log.SetOutput(oldLogWriter)
		log.SetFlags(oldLogFlags)
	})
	var buf bytes.Buffer
	logger := ConfigureLogging(&buf)
	logger.Debug("telemetry_ready", "role", "controller")
	log.Printf("standard_event %d", 7)
	out := buf.String()
	if !strings.Contains(out, `"msg":"telemetry_ready"`) || !strings.Contains(out, `"role":"controller"`) {
		t.Fatalf("expected JSON slog output, got %q", out)
	}
	if !strings.Contains(out, `"msg":"standard_event 7"`) {
		t.Fatalf("expected standard logger output in configured slog format, got %q", out)
	}
}

func TestOTLPEndpointParsingAndHeaders(t *testing.T) {
	if _, _, insecure, err := parseOTLPEndpoint("https://collector.example:4318", true); err != nil || insecure {
		t.Fatalf("parseOTLPEndpoint(https, insecure=true) = insecure=%v err=%v", insecure, err)
	}
	if _, _, insecure, err := parseOTLPEndpoint("http://collector.example:4318", false); err != nil || !insecure {
		t.Fatalf("parseOTLPEndpoint(http) = insecure=%v err=%v", insecure, err)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer%20secret,X-Encoded=a%2Cb")
	cfg := ConfigFromEnv("test", "controller", "", "")
	if cfg.Headers["Authorization"] != "Bearer secret" || cfg.Headers["X-Encoded"] != "a,b" {
		t.Fatalf("decoded headers = %#v", cfg.Headers)
	}
}

func TestSetupWithGenericOTLPEndpointPath(t *testing.T) {
	var mu sync.Mutex
	paths := map[string]bool{}
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()
	p, err := Setup(context.Background(), Config{
		ServiceName:    "latticeve-test",
		OTLPEndpoint:   collector.URL + "/otlp",
		SampleRatio:    1.0,
		MetricInterval: time.Second,
	})
	if err != nil {
		t.Fatalf("Setup(generic path): %v", err)
	}
	_, span := p.Tracer("test").Start(context.Background(), "test-op")
	span.End()
	cm := NewControllerMetrics(p.Meter("test"))
	cm.RecordLoop(context.Background(), "test_loop", nil)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !paths["/otlp/v1/traces"] || !paths["/otlp/v1/metrics"] {
		t.Fatalf("generic OTLP paths = %#v", paths)
	}
}

func TestSetupWithSignalSpecificOTLPEndpoints(t *testing.T) {
	var mu sync.Mutex
	paths := map[string]bool{}
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()
	p, err := Setup(context.Background(), Config{
		ServiceName:     "latticeve-test",
		TracesEndpoint:  collector.URL + "/custom/traces",
		MetricsEndpoint: collector.URL + "/custom/metrics",
		SampleRatio:     1.0,
		MetricInterval:  time.Second,
	})
	if err != nil {
		t.Fatalf("Setup(signal endpoints): %v", err)
	}
	_, span := p.Tracer("test").Start(context.Background(), "test-op")
	span.End()
	cm := NewControllerMetrics(p.Meter("test"))
	cm.RecordLoop(context.Background(), "test_loop", nil)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !paths["/custom/traces"] || !paths["/custom/metrics"] {
		t.Fatalf("signal-specific OTLP paths = %#v", paths)
	}
	if paths["/custom/traces/v1/traces"] || paths["/custom/metrics/v1/metrics"] {
		t.Fatalf("signal-specific OTLP endpoint paths were rewritten: %#v", paths)
	}
}
