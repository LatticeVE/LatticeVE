package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

// Config controls OpenTelemetry initialization for the controller or host agent.
type Config struct {
	ServiceName     string
	Role            string
	Version         string
	Commit          string
	InstanceID      string
	Disabled        bool
	OTLPEndpoint    string
	TracesEndpoint  string
	MetricsEndpoint string
	Insecure        bool
	Headers         map[string]string
	SampleRatio     float64
	MetricInterval  time.Duration
}

// ConfigFromEnv populates Config using standard OpenTelemetry environment variables.
func ConfigFromEnv(defaultServiceName, role, ver, commit string) Config {
	serviceName := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	host, _ := os.Hostname()
	cfg := Config{
		ServiceName:     serviceName,
		Role:            role,
		Version:         ver,
		Commit:          commit,
		InstanceID:      host,
		Disabled:        parseBoolEnv("OTEL_SDK_DISABLED"),
		OTLPEndpoint:    strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")),
		TracesEndpoint:  strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")),
		MetricsEndpoint: strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")),
		Insecure:        parseBoolEnv("OTEL_EXPORTER_OTLP_INSECURE"),
		Headers:         parseHeaders(os.Getenv("OTEL_EXPORTER_OTLP_HEADERS")),
		SampleRatio:     1.0,
		MetricInterval:  30 * time.Second,
	}
	if raw := strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_ARG")); raw != "" {
		if parsed, err := strconv.ParseFloat(raw, 64); err == nil && parsed >= 0 && parsed <= 1 {
			cfg.SampleRatio = parsed
		}
	}
	if raw := strings.TrimSpace(os.Getenv("OTEL_METRIC_EXPORT_INTERVAL")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 1000 {
			cfg.MetricInterval = time.Duration(ms) * time.Millisecond
		} else if d, err := time.ParseDuration(raw); err == nil && d >= time.Second {
			cfg.MetricInterval = d
		}
	}
	return cfg
}

func parseBoolEnv(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseHeaders(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v, err := url.PathUnescape(strings.TrimSpace(v))
		if err != nil {
			continue
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// Provider owns configured OpenTelemetry trace and metric providers.
type Provider struct {
	tracerProvider *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider
	otlpEnabled    bool
}

// OTLPEnabled reports whether OTLP trace or metric export is active.
func (p *Provider) OTLPEnabled() bool {
	return p != nil && p.otlpEnabled
}

// Tracer returns an OpenTelemetry tracer scoped to the given instrumentation name.
func (p *Provider) Tracer(name string) trace.Tracer {
	if p != nil && p.tracerProvider != nil {
		return p.tracerProvider.Tracer(name)
	}
	return otel.Tracer(name)
}

// Meter returns an OpenTelemetry meter scoped to the given instrumentation name.
func (p *Provider) Meter(name string) metric.Meter {
	if p != nil && p.meterProvider != nil {
		return p.meterProvider.Meter(name)
	}
	return otel.Meter(name)
}

// Shutdown flushes and closes the trace and metric providers.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	var errs []error
	if p.tracerProvider != nil {
		if err := p.tracerProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if p.meterProvider != nil {
		if err := p.meterProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Setup configures OpenTelemetry tracing, metrics, and W3C propagation.
// When no OTLP endpoint is configured (or OTEL_SDK_DISABLED=true), OTLP export
// stays off while local in-process tracing/metric providers still operate cleanly.
func Setup(ctx context.Context, cfg Config) (*Provider, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	attrs := []attribute.KeyValue{
		semconv.ServiceName(cfg.ServiceName),
	}
	if cfg.Version != "" {
		attrs = append(attrs, semconv.ServiceVersion(cfg.Version))
	}
	if cfg.InstanceID != "" {
		attrs = append(attrs, semconv.ServiceInstanceID(cfg.InstanceID))
	}
	if cfg.Commit != "" {
		attrs = append(attrs, attribute.String("latticeve.commit", cfg.Commit))
	}
	if cfg.Role != "" {
		attrs = append(attrs, attribute.String("latticeve.role", cfg.Role))
	}
	res := resource.NewWithAttributes(semconv.SchemaURL, attrs...)

	traceSignalEndpoint := strings.TrimSpace(cfg.TracesEndpoint) != ""
	metricSignalEndpoint := strings.TrimSpace(cfg.MetricsEndpoint) != ""
	traceEndpoint := cfg.TracesEndpoint
	if !traceSignalEndpoint {
		traceEndpoint = cfg.OTLPEndpoint
	}
	metricEndpoint := cfg.MetricsEndpoint
	if !metricSignalEndpoint {
		metricEndpoint = cfg.OTLPEndpoint
	}

	var traceOpts []sdktrace.TracerProviderOption
	traceOpts = append(traceOpts, sdktrace.WithResource(res))
	if cfg.SampleRatio <= 0 {
		traceOpts = append(traceOpts, sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.NeverSample())))
	} else if cfg.SampleRatio < 1 {
		traceOpts = append(traceOpts, sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(cfg.SampleRatio))))
	} else {
		traceOpts = append(traceOpts, sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.AlwaysSample())))
	}

	var metricOpts []sdkmetric.Option
	metricOpts = append(metricOpts, sdkmetric.WithResource(res))

	otlpEnabled := false
	if !cfg.Disabled && traceEndpoint != "" {
		opts, err := buildOTLPTraceOptions(traceEndpoint, cfg.Insecure, cfg.Headers, traceSignalEndpoint)
		if err != nil {
			return nil, fmt.Errorf("configure OTLP trace exporter: %w", err)
		}
		exp, err := otlptracehttp.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("init OTLP trace exporter: %w", err)
		}
		traceOpts = append(traceOpts, sdktrace.WithBatcher(exp))
		otlpEnabled = true
	}

	if !cfg.Disabled && metricEndpoint != "" {
		opts, err := buildOTLPMetricOptions(metricEndpoint, cfg.Insecure, cfg.Headers, metricSignalEndpoint)
		if err != nil {
			return nil, fmt.Errorf("configure OTLP metric exporter: %w", err)
		}
		exp, err := otlpmetrichttp.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("init OTLP metric exporter: %w", err)
		}
		interval := cfg.MetricInterval
		if interval <= 0 {
			interval = 30 * time.Second
		}
		metricOpts = append(metricOpts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, sdkmetric.WithInterval(interval))))
		otlpEnabled = true
	}

	tp := sdktrace.NewTracerProvider(traceOpts...)
	mp := sdkmetric.NewMeterProvider(metricOpts...)
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)

	return &Provider{
		tracerProvider: tp,
		meterProvider:  mp,
		otlpEnabled:    otlpEnabled,
	}, nil
}

func parseOTLPEndpoint(raw string, insecure bool) (hostPort, path string, isInsecure bool, err error) {
	isInsecure = insecure
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "", "", false, fmt.Errorf("invalid OTLP endpoint %q", raw)
		}
		switch u.Scheme {
		case "http":
			isInsecure = true
		case "https":
			isInsecure = false
		default:
			return "", "", false, fmt.Errorf("unsupported OTLP scheme %q", u.Scheme)
		}
		return u.Host, u.Path, isInsecure, nil
	}
	return strings.TrimRight(raw, "/"), "", isInsecure, nil
}

func buildOTLPTraceOptions(endpoint string, insecure bool, headers map[string]string, signalSpecific bool) ([]otlptracehttp.Option, error) {
	hostPort, path, isInsecure, err := parseOTLPEndpoint(endpoint, insecure)
	if err != nil {
		return nil, err
	}
	opts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(hostPort)}
	if signalSpecific {
		if path == "" {
			path = "/"
		}
		opts = append(opts, otlptracehttp.WithURLPath(path))
	} else if path != "" {
		path = strings.TrimRight(path, "/")
		if !strings.HasSuffix(path, "/v1/traces") {
			path += "/v1/traces"
		}
		opts = append(opts, otlptracehttp.WithURLPath(path))
	}
	if isInsecure {
		opts = append(opts, otlptracehttp.WithInsecure())
	}
	if len(headers) > 0 {
		opts = append(opts, otlptracehttp.WithHeaders(headers))
	}
	return opts, nil
}

func buildOTLPMetricOptions(endpoint string, insecure bool, headers map[string]string, signalSpecific bool) ([]otlpmetrichttp.Option, error) {
	hostPort, path, isInsecure, err := parseOTLPEndpoint(endpoint, insecure)
	if err != nil {
		return nil, err
	}
	opts := []otlpmetrichttp.Option{otlpmetrichttp.WithEndpoint(hostPort)}
	if signalSpecific {
		if path == "" {
			path = "/"
		}
		opts = append(opts, otlpmetrichttp.WithURLPath(path))
	} else if path != "" {
		path = strings.TrimRight(path, "/")
		if !strings.HasSuffix(path, "/v1/metrics") {
			path += "/v1/metrics"
		}
		opts = append(opts, otlpmetrichttp.WithURLPath(path))
	}
	if isInsecure {
		opts = append(opts, otlpmetrichttp.WithInsecure())
	}
	if len(headers) > 0 {
		opts = append(opts, otlpmetrichttp.WithHeaders(headers))
	}
	return opts, nil
}

type standardLogWriter struct {
	logger *slog.Logger
}

func (w standardLogWriter) Write(p []byte) (int, error) {
	if w.logger == nil {
		return len(p), nil
	}
	for _, line := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			w.logger.Info(line)
		}
	}
	return len(p), nil
}

// ConfigureLogging configures the default slog logger based on LATTICEVE_LOG_FORMAT
// ("text" or "json") and LATTICEVE_LOG_LEVEL ("debug", "info", "warn", "error").
func ConfigureLogging(w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	level := slog.LevelInfo
	switch strings.ToLower(strings.TrimSpace(os.Getenv("LATTICEVE_LOG_LEVEL"))) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if strings.EqualFold(strings.TrimSpace(os.Getenv("LATTICEVE_LOG_FORMAT")), "json") {
		handler = slog.NewJSONHandler(w, opts)
	} else {
		handler = slog.NewTextHandler(w, opts)
	}
	logger := slog.New(handler)
	slog.SetDefault(logger)
	log.SetOutput(standardLogWriter{logger: logger})
	log.SetFlags(0)
	return logger
}

// TracingTransport injects W3C traceparent/tracestate headers on outbound HTTP requests.
type TracingTransport struct {
	Base http.RoundTripper
}

func (t *TracingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	cloned := req.Clone(req.Context())
	otel.GetTextMapPropagator().Inject(cloned.Context(), propagation.HeaderCarrier(cloned.Header))
	return base.RoundTrip(cloned)
}

// WrapTransport wraps an http.RoundTripper to propagate W3C trace context on outbound requests.
func WrapTransport(base http.RoundTripper) http.RoundTripper {
	return &TracingTransport{Base: base}
}
