package observability

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/netguard"
)

const (
	webhookTimestampHeader   = "X-LatticeVE-Timestamp"
	webhookDeliveryIDHeader  = "X-LatticeVE-Delivery-ID"
	webhookSignatureHeader   = "X-LatticeVE-Signature-256"
	webhookSignatureV1Header = "X-LatticeVE-Signature-V1"

	webhookTimestampTolerance = 5 * time.Minute
)

var (
	errWebhookTargetNotPublic = errors.New("webhook target must be an allowed HTTPS address")
	errWebhookRedirect        = errors.New("webhook redirects are not followed")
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
		Client: newSafeWebhookClient(10 * time.Second),
	}
}

func webhookNetguardOpts() netguard.Options {
	return netguard.Options{
		AllowPrivate:   netguard.AllowPrivateWebhooks(),
		AllowHTTP:      false,
		AllowRedirects: false,
	}
}

func newSafeWebhookClient(timeout time.Duration) *http.Client {
	client := netguard.NewSafeHTTPClient(timeout, webhookNetguardOpts())
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errWebhookRedirect
	}
	return client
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

// SignWebhookPayload signs the timestamp, delivery ID, and raw body so a
// receiver can reject replayed deliveries (sent in X-LatticeVE-Signature-V1).
func SignWebhookPayload(secret, timestamp, deliveryID string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v1\n" + timestamp + "\n" + deliveryID + "\n"))
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// SignWebhookLegacyPayload signs only the raw request body for backwards
// compatibility with receivers verifying X-LatticeVE-Signature-256.
func SignWebhookLegacyPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookPayload validates the signature and timestamp tolerance for an
// incoming delivery.
func VerifyWebhookPayload(secret string, body []byte, timestamp, deliveryID, signature string, now time.Time) error {
	if strings.TrimSpace(deliveryID) == "" {
		return errors.New("webhook delivery ID is required")
	}
	seconds, err := strconv.ParseInt(strings.TrimSpace(timestamp), 10, 64)
	if err != nil {
		return errors.New("webhook timestamp is invalid")
	}
	if now.IsZero() {
		now = time.Now()
	}
	skew := now.Sub(time.Unix(seconds, 0))
	if skew > webhookTimestampTolerance || skew < -webhookTimestampTolerance {
		return errors.New("webhook timestamp is outside the allowed tolerance")
	}
	expected := SignWebhookPayload(secret, timestamp, deliveryID, body)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signature))) != 1 {
		return errors.New("webhook signature is invalid")
	}
	return nil
}

func newWebhookDeliveryID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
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
	recordDelivery := func(statusCode int, errMsg string) error {
		if d != nil && d.Store != nil {
			return d.Store.RecordAlertWebhookDelivery(ctx, wh.ID, statusCode, errMsg)
		}
		return nil
	}
	var client *http.Client
	targetURL := strings.TrimSpace(wh.URL)
	if d != nil && d.Client != nil {
		client = d.Client
		parsedURL, parseErr := url.Parse(targetURL)
		if parseErr != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" || parsedURL.User != nil {
			_ = recordDelivery(0, errWebhookTargetNotPublic.Error())
			return errWebhookTargetNotPublic
		}
	} else {
		client = newSafeWebhookClient(10 * time.Second)
		defer client.CloseIdleConnections()
		if _, err := netguard.ValidateURL(targetURL, webhookNetguardOpts()); err != nil {
			_ = recordDelivery(0, errWebhookTargetNotPublic.Error())
			return errWebhookTargetNotPublic
		}
	}
	now := time.Now().UTC()
	timestamp := strconv.FormatInt(now.Unix(), 10)
	deliveryID, err := newWebhookDeliveryID()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		Event  string        `json:"event"`
		Alert  catalog.Alert `json:"alert"`
		SentAt time.Time     `json:"sent_at"`
	}{
		Event:  event,
		Alert:  alert,
		SentAt: now,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		msg := sanitizeWebhookError(err)
		_ = recordDelivery(0, msg)
		return errors.New(msg)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LatticeVE-Alerting/1.0")
	req.Header.Set(webhookTimestampHeader, timestamp)
	req.Header.Set(webhookDeliveryIDHeader, deliveryID)
	if wh.Secret != "" {
		req.Header.Set(webhookSignatureHeader, SignWebhookLegacyPayload(wh.Secret, payload))
		req.Header.Set(webhookSignatureV1Header, SignWebhookPayload(wh.Secret, timestamp, deliveryID, payload))
	}
	resp, err := client.Do(req)
	if err != nil {
		msg := sanitizeWebhookError(err)
		_ = recordDelivery(0, msg)
		return errors.New(msg)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := "webhook returned HTTP " + resp.Status
		_ = recordDelivery(resp.StatusCode, msg)
		return errors.New(msg)
	}
	return recordDelivery(resp.StatusCode, "")
}

func sanitizeWebhookError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errWebhookRedirect) {
		return errWebhookRedirect.Error()
	}
	if errors.Is(err, netguard.ErrUnsafeURL) {
		return errWebhookTargetNotPublic.Error()
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return sanitizeWebhookError(urlErr.Err)
	}
	msg := strings.TrimSpace(err.Error())
	if idx := strings.Index(msg, "https://"); idx >= 0 {
		msg = strings.TrimSpace(msg[:idx])
	}
	if idx := strings.Index(msg, "http://"); idx >= 0 {
		msg = strings.TrimSpace(msg[:idx])
	}
	if msg == "" {
		return "webhook request failed"
	}
	if len(msg) > 256 {
		return msg[:256]
	}
	return msg
}
