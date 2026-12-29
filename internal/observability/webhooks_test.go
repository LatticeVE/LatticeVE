package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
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
	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-LatticeVE-Signature-256")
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
	if len(gotBody) == 0 || gotSig != SignWebhookPayload("top-secret", gotBody) {
		t.Fatalf("unexpected delivery: body=%q sig=%q", string(gotBody), gotSig)
	}
	if store.lastID != "wh-1" || store.lastCode != http.StatusAccepted || store.lastErr != "" {
		t.Fatalf("unexpected recorded delivery: id=%q code=%d err=%q", store.lastID, store.lastCode, store.lastErr)
	}
}
