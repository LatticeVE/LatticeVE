package controller

import (
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/observability"
	"github.com/latticeve/latticeve/internal/telemetry"
	"github.com/latticeve/latticeve/internal/version"
)

func metricsHandler(store catalog.ObservabilityStore, metricsToken string, controllerMetrics *telemetry.ControllerMetrics, authenticator TokenAuthenticator, sessions SessionStore, authorizer SystemAuthorizer) http.Handler {
	adminHandler := requireSystemWithSessions(authenticator, sessions, authorizer, authz.Admin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		servePrometheusMetrics(w, r, store, controllerMetrics)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if metricsToken != "" {
			authzHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			if len(authzHeader) > 7 && strings.EqualFold(authzHeader[:7], "Bearer ") {
				tok := strings.TrimSpace(authzHeader[7:])
				if len(tok) == len(metricsToken) && subtle.ConstantTimeCompare([]byte(tok), []byte(metricsToken)) == 1 {
					servePrometheusMetrics(w, r, store, controllerMetrics)
					return
				}
			}
		}
		adminHandler.ServeHTTP(w, r)
	})
}

func servePrometheusMetrics(w http.ResponseWriter, r *http.Request, store catalog.ObservabilityStore, controllerMetrics *telemetry.ControllerMetrics) {
	if store == nil {
		writeProblem(w, "observability metrics store is not configured", http.StatusServiceUnavailable)
		return
	}
	snap, err := store.CollectMetricsSnapshot(r.Context())
	if err != nil {
		writeProblem(w, "failed to collect metrics", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(observability.RenderPrometheus(snap, version.Version, version.Commit)))
	if controllerMetrics != nil {
		_, _ = w.Write([]byte(controllerMetrics.RenderPrometheus()))
	}
}

func listAlertWebhooks(store catalog.ObservabilityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "alert webhooks are not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := store.ListAlertWebhooks(r.Context())
		if err != nil {
			writeProblem(w, "failed to list alert webhooks", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Webhooks []catalog.AlertWebhook `json:"webhooks"`
		}{items})
	}
}

func createAlertWebhook(store catalog.ObservabilityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "alert webhooks are not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Name        string   `json:"name"`
			URL         string   `json:"url"`
			Secret      string   `json:"secret"`
			MinSeverity string   `json:"min_severity"`
			Categories  []string `json:"categories"`
			Enabled     *bool    `json:"enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := store.CreateAlertWebhook(r.Context(), catalog.AlertWebhookSpec{
			Name:        input.Name,
			URL:         input.URL,
			Secret:      input.Secret,
			MinSeverity: input.MinSeverity,
			Categories:  input.Categories,
			Enabled:     input.Enabled,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid alert webhook specification", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "alert webhook name already exists", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt webhook secrets", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "failed to create alert webhook", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Webhook catalog.AlertWebhook `json:"webhook"`
		}{item})
	}
}

func updateAlertWebhook(store catalog.ObservabilityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "alert webhooks are not configured", http.StatusServiceUnavailable)
			return
		}
		webhookID := r.PathValue("webhookID")
		if !catalog.ValidUUID(webhookID) {
			writeProblem(w, "webhookID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			Name        *string  `json:"name"`
			URL         *string  `json:"url"`
			Secret      *string  `json:"secret"`
			MinSeverity *string  `json:"min_severity"`
			Categories  []string `json:"categories"`
			Enabled     *bool    `json:"enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := store.UpdateAlertWebhook(r.Context(), webhookID, catalog.AlertWebhookUpdateSpec{
			Name:        input.Name,
			URL:         input.URL,
			Secret:      input.Secret,
			MinSeverity: input.MinSeverity,
			Categories:  input.Categories,
			Enabled:     input.Enabled,
		})
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid alert webhook specification", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "alert webhook not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, catalog.ErrConflict) {
			writeProblem(w, "alert webhook name already exists", http.StatusConflict)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt webhook secrets", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "failed to update alert webhook", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Webhook catalog.AlertWebhook `json:"webhook"`
		}{item})
	}
}

func deleteAlertWebhook(store catalog.ObservabilityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "alert webhooks are not configured", http.StatusServiceUnavailable)
			return
		}
		webhookID := r.PathValue("webhookID")
		if !catalog.ValidUUID(webhookID) {
			writeProblem(w, "webhookID must be a UUID", http.StatusBadRequest)
			return
		}
		err := store.DeleteAlertWebhook(r.Context(), webhookID)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, "alert webhook not found", http.StatusNotFound)
			return
		}
		if err != nil {
			writeProblem(w, "failed to delete alert webhook", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func testAlertWebhook(store catalog.ObservabilityStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "alert webhooks are not configured", http.StatusServiceUnavailable)
			return
		}
		webhookID := r.PathValue("webhookID")
		if !catalog.ValidUUID(webhookID) {
			writeProblem(w, "webhookID must be a UUID", http.StatusBadRequest)
			return
		}
		configs, err := store.LoadEnabledAlertWebhooks(r.Context())
		if err != nil {
			writeProblem(w, "failed to load alert webhooks", http.StatusInternalServerError)
			return
		}
		var target *catalog.AlertWebhookDeliveryConfig
		for i := range configs {
			if configs[i].ID == webhookID {
				target = &configs[i]
				break
			}
		}
		if target == nil {
			items, listErr := store.ListAlertWebhooks(r.Context())
			if listErr == nil {
				for _, it := range items {
					if it.ID == webhookID {
						target = &catalog.AlertWebhookDeliveryConfig{AlertWebhook: it}
						break
					}
				}
			}
		}
		if target == nil {
			writeProblem(w, "alert webhook not found", http.StatusNotFound)
			return
		}
		disp := observability.NewWebhookDispatcher(store)
		if disp.Client != nil {
			defer disp.Client.CloseIdleConnections()
		}
		testAlert := catalog.Alert{
			ID:           "00000000-0000-4000-8000-000000000000",
			Severity:     "info",
			Category:     "system",
			Title:        "LatticeVE test webhook alert",
			Message:      "This is a test alert webhook delivery from LatticeVE.",
			ResourceType: "cluster",
			ResourceID:   "test",
			State:        "open",
			CreatedAt:    time.Now().UTC(),
			UpdatedAt:    time.Now().UTC(),
		}
		if err := disp.DeliverOne(r.Context(), *target, "alert.test", testAlert); err != nil {
			log.Printf("alert webhook test delivery failed: %v", err)
			writeProblem(w, "webhook test delivery failed", http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "delivered"})
	}
}
