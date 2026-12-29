package observability

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type WebhookStore interface {
	LoadEnabledAlertWebhooks(ctx context.Context) ([]catalog.AlertWebhookDeliveryConfig, error)
	RecordAlertWebhookDelivery(ctx context.Context, id string, statusCode int, errMsg string) error
}

type WebhookDispatcher struct {
	Store  WebhookStore
	Client *http.Client
}

func NewWebhookDispatcher(store WebhookStore) *WebhookDispatcher {
	return &WebhookDispatcher{
		Store:  store,
		Client: &http.Client{Timeout: 10 * time.Second},
	}
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 3
	case "warning":
		return 2
	default:
		return 1
	}
}

func categoryMatches(allowlist []string, category string) bool {
	if len(allowlist) == 0 {
		return true
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	for _, a := range allowlist {
		if strings.ToLower(strings.TrimSpace(a)) == cat {
			return true
		}
	}
	return false
}

func SignWebhookPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (d *WebhookDispatcher) DispatchAlert(ctx context.Context, alert catalog.Alert) error {
	if d == nil || d.Store == nil {
		return nil
	}
	webhooks, err := d.Store.LoadEnabledAlertWebhooks(ctx)
	if err != nil || len(webhooks) == 0 {
		return err
	}
	var errs []error
	for _, wh := range webhooks {
		if severityRank(alert.Severity) < severityRank(wh.MinSeverity) {
			continue
		}
		if !categoryMatches(wh.Categories, alert.Category) {
			continue
		}
		if err := d.DeliverOne(ctx, wh, "alert.opened", alert); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (d *WebhookDispatcher) DeliverOne(ctx context.Context, wh catalog.AlertWebhookDeliveryConfig, event string, alert catalog.Alert) error {
	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	payload, err := json.Marshal(struct {
		Event  string        `json:"event"`
		Alert  catalog.Alert `json:"alert"`
		SentAt time.Time     `json:"sent_at"`
	}{
		Event:  event,
		Alert:  alert,
		SentAt: time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.URL, bytes.NewReader(payload))
	if err != nil {
		_ = d.Store.RecordAlertWebhookDelivery(ctx, wh.ID, 0, err.Error())
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LatticeVE-Alerting/1.0")
	if wh.Secret != "" {
		req.Header.Set("X-LatticeVE-Signature-256", SignWebhookPayload(wh.Secret, payload))
	}
	resp, err := client.Do(req)
	if err != nil {
		_ = d.Store.RecordAlertWebhookDelivery(ctx, wh.ID, 0, err.Error())
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := "webhook returned HTTP " + resp.Status
		_ = d.Store.RecordAlertWebhookDelivery(ctx, wh.ID, resp.StatusCode, msg)
		return errors.New(msg)
	}
	return d.Store.RecordAlertWebhookDelivery(ctx, wh.ID, resp.StatusCode, "")
}
