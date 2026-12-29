package controller

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type MailSender interface {
	SendTest(ctx context.Context, cfg catalog.SMTPConfig, to string) error
	SendInvite(ctx context.Context, cfg catalog.SMTPConfig, publicURL string, inv catalog.Invite, rawToken string) error
	SendAlert(ctx context.Context, cfg catalog.SMTPConfig, alert catalog.Alert) error
}

func getSMTPSettings(store catalog.SMTPStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "SMTP settings are not configured", http.StatusServiceUnavailable)
			return
		}
		settings, err := store.GetSMTPSettings(r.Context())
		if err != nil {
			writeProblem(w, "SMTP settings unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			SMTP catalog.SMTPSettings `json:"smtp"`
		}{settings})
	}
}

func updateSMTPSettings(store catalog.SMTPStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeProblem(w, "SMTP settings are not configured", http.StatusServiceUnavailable)
			return
		}
		var input catalog.SMTPSettingsUpdateSpec
		if !decodeJSON(w, r, &input) {
			return
		}
		settings, err := store.UpsertSMTPSettings(r.Context(), input)
		if errors.Is(err, catalog.ErrInvalidSpecification) {
			writeProblem(w, "invalid SMTP settings", http.StatusBadRequest)
			return
		}
		if errors.Is(err, catalog.ErrSecretKeyMissing) {
			writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt secrets", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeProblem(w, "SMTP settings could not be saved", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			SMTP catalog.SMTPSettings `json:"smtp"`
		}{settings})
	}
}

func testSMTPSettings(store catalog.SMTPStore, sender MailSender) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil || sender == nil {
			writeProblem(w, "SMTP testing is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			To string `json:"to"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		to := strings.TrimSpace(input.To)
		if to == "" || strings.ContainsAny(to, " \t\r\n\x00") || !strings.Contains(to, "@") {
			writeProblem(w, "valid recipient email address is required", http.StatusBadRequest)
			return
		}
		cfg, err := store.LoadSMTPConfig(r.Context())
		if err != nil {
			writeProblem(w, "SMTP configuration unavailable", http.StatusInternalServerError)
			return
		}
		if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.FromAddress) == "" {
			writeProblem(w, "save an SMTP host and sender address before testing", http.StatusBadRequest)
			return
		}
		sendCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		if err := sender.SendTest(sendCtx, cfg, to); err != nil {
			log.Printf("SMTP test delivery failed: %v", err)
			writeProblem(w, "SMTP test delivery failed", http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			OK        bool   `json:"ok"`
			Recipient string `json:"recipient"`
		}{true, to})
	}
}
