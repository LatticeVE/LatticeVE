package observability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/netguard"
)

type fakeWebhookStore struct {
	webhooks []catalog.AlertWebhookDeliveryConfig
	lastID   string
	lastCode int
	lastErr  string
}

func (f *fakeWebhookStore) LoadEnabledAlertWebhooks(context.Context) ([]catalog.AlertWebhookDeliveryConfig, error) {
	return f.webhooks, nil
}

func (f *fakeWebhookStore) RecordAlertWebhookDelivery(_ context.Context, id string, code int, errMsg string) error {
	f.lastID = id
	f.lastCode = code
	f.lastErr = errMsg
	return nil
}

func TestWebhookDispatcherFiltersAndSigns(t *testing.T) {
	var gotLegacySig, gotSigV1, gotTimestamp, gotDeliveryID string
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLegacySig = r.Header.Get("X-LatticeVE-Signature-256")
		gotSigV1 = r.Header.Get("X-LatticeVE-Signature-V1")
		gotTimestamp = r.Header.Get("X-LatticeVE-Timestamp")
		gotDeliveryID = r.Header.Get("X-LatticeVE-Delivery-ID")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	store := &fakeWebhookStore{
		webhooks: []catalog.AlertWebhookDeliveryConfig{
			{
				AlertWebhook: catalog.AlertWebhook{ID: "wh-1", URL: srv.URL, MinSeverity: "warning", Categories: []string{"host"}, Enabled: true},
				Secret:       "top-secret",
			},
		},
	}
	disp := NewWebhookDispatcher(store)
	// The test sink is loopback; inject its trusted client only for tests.
	disp.Client = srv.Client()

	// Info alert should be filtered out by MinSeverity=warning.
	if err := disp.DispatchAlert(context.Background(), catalog.Alert{ID: "a1", Severity: "info", Category: "host"}); err != nil {
		t.Fatal(err)
	}
	if len(gotBody) != 0 {
		t.Fatalf("expected info alert to be skipped, got %s", string(gotBody))
	}

	// Critical host alert should be delivered and HMAC-signed.
	if err := disp.DispatchAlert(context.Background(), catalog.Alert{ID: "a2", Severity: "critical", Category: "host", Title: "Host down"}); err != nil {
		t.Fatal(err)
	}
	if len(gotBody) == 0 || gotTimestamp == "" || gotDeliveryID == "" {
		t.Fatalf("unexpected delivery headers: body=%q ts=%q id=%q", string(gotBody), gotTimestamp, gotDeliveryID)
	}
	if gotLegacySig != SignWebhookLegacyPayload("top-secret", gotBody) {
		t.Fatalf("unexpected legacy signature: body=%q sig=%q", string(gotBody), gotLegacySig)
	}
	if gotSigV1 != SignWebhookPayload("top-secret", gotTimestamp, gotDeliveryID, gotBody) {
		t.Fatalf("unexpected v1 signature: body=%q sig=%q", string(gotBody), gotSigV1)
	}
	if err := VerifyWebhookPayload("top-secret", gotBody, gotTimestamp, gotDeliveryID, gotSigV1, time.Now()); err != nil {
		t.Fatalf("VerifyWebhookPayload: %v", err)
	}
	if err := VerifyWebhookPayload("top-secret", gotBody, gotTimestamp, "other-delivery", gotSigV1, time.Now()); err == nil {
		t.Fatal("accepted signature for a different delivery ID")
	}
	if err := VerifyWebhookPayload("top-secret", gotBody, gotTimestamp, gotDeliveryID, gotSigV1, time.Now().Add(10*time.Minute)); err == nil {
		t.Fatal("accepted stale webhook timestamp")
	}
	if store.lastID != "wh-1" || store.lastCode != http.StatusAccepted || store.lastErr != "" {
		t.Fatalf("unexpected recorded delivery: id=%q code=%d err=%q", store.lastID, store.lastCode, store.lastErr)
	}
}

func TestWebhookDispatcherRejectsUnsafeTargets(t *testing.T) {
	store := &fakeWebhookStore{}
	disp := NewWebhookDispatcher(store)
	for _, target := range []string{
		"http://example.com/hook",
		"https://127.0.0.1:9/hook",
		"https://[::1]:9/hook",
		"https://169.254.169.254/latest/meta-data",
	} {
		if err := disp.DeliverOne(context.Background(), catalog.AlertWebhookDeliveryConfig{
			AlertWebhook: catalog.AlertWebhook{ID: "wh-unsafe", URL: target, Enabled: true},
		}, "alert.opened", catalog.Alert{ID: "a1", Severity: "critical", Category: "host"}); err == nil {
			t.Fatalf("accepted unsafe webhook target %q", target)
		}
	}
	for _, tc := range []struct {
		raw    string
		public bool
	}{
		{"127.0.0.1", false},
		{"10.1.2.3", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"::1", false},
		{"fe80::1", false},
		{"fc00::1", false},
		{"93.184.216.34", true},
		{"2606:2800:220:1:248:1893:25c8:1946", true},
	} {
		addr := netip.MustParseAddr(tc.raw)
		if got := netguard.IsAllowedAddr(addr, webhookNetguardOpts()); got != tc.public {
			t.Errorf("netguard.IsAllowedAddr(%s) = %t, want %t", tc.raw, got, tc.public)
		}
	}
}

func TestWebhookDispatcherSanitizesURLErrors(t *testing.T) {
	store := &fakeWebhookStore{}
	disp := NewWebhookDispatcher(store)
	// Inject a failing RoundTripper that returns *url.Error carrying the full URL + query secret.
	disp.Client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: errors.New("connection refused")}
		}),
	}
	err := disp.DeliverOne(context.Background(), catalog.AlertWebhookDeliveryConfig{
		AlertWebhook: catalog.AlertWebhook{ID: "wh-err", URL: "https://hooks.example.com/ingest?token=super-secret-query-token", Enabled: true},
	}, "alert.opened", catalog.Alert{ID: "a1", Severity: "critical", Category: "host"})
	if err == nil {
		t.Fatal("expected webhook delivery error")
	}
	if strings.Contains(err.Error(), "super-secret-query-token") || strings.Contains(store.lastErr, "super-secret-query-token") {
		t.Fatalf("webhook error leaked query credentials: err=%q lastErr=%q", err.Error(), store.lastErr)
	}
	if !strings.Contains(store.lastErr, "connection refused") {
		t.Fatalf("expected underlying error preserved, got %q", store.lastErr)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
