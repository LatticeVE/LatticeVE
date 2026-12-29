package database

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/latticeve/latticeve/internal/catalog"
)

func defaultSMTPSettings() catalog.SMTPSettings {
	return catalog.SMTPSettings{
		Port:             587,
		TLSMode:          "starttls",
		FromName:         "LatticeVE",
		NotifyInvites:    true,
		NotifyAlerts:     true,
		AlertRecipients:  []string{},
		MinAlertSeverity: "warning",
	}
}

func isValidEmailAddress(addr string) bool {
	if addr == "" || strings.ContainsAny(addr, " \t\r\n\x00") {
		return false
	}
	at := strings.IndexByte(addr, '@')
	return at > 0 && at < len(addr)-1 && !strings.ContainsRune(addr[at+1:], '@')
}

func normalizeSMTPUpdate(spec catalog.SMTPSettingsUpdateSpec) (catalog.SMTPSettingsUpdateSpec, error) {
	host := strings.TrimSpace(spec.Host)
	username := strings.TrimSpace(spec.Username)
	fromAddr := strings.TrimSpace(spec.FromAddress)
	fromName := strings.TrimSpace(spec.FromName)
	if fromName == "" {
		fromName = "LatticeVE"
	}
	if strings.ContainsAny(host, " \t\r\n\x00") ||
		strings.ContainsAny(username, "\r\n\x00") ||
		strings.ContainsAny(fromAddr, "\r\n\x00") ||
		strings.ContainsAny(fromName, "\r\n\x00") {
		return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
	}
	if fromAddr != "" && !isValidEmailAddress(fromAddr) {
		return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
	}
	port := spec.Port
	if port == 0 {
		port = 587
	}
	if port < 1 || port > 65535 {
		return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
	}
	tlsMode := strings.ToLower(strings.TrimSpace(spec.TLSMode))
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	switch tlsMode {
	case "starttls", "tls", "none":
	default:
		return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
	}
	if tlsMode == "none" && username != "" {
		return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
	}
	minSeverity := strings.ToLower(strings.TrimSpace(spec.MinAlertSeverity))
	if minSeverity == "" {
		minSeverity = "warning"
	}
	switch minSeverity {
	case "info", "warning", "critical":
	default:
		return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
	}

	seen := make(map[string]struct{}, len(spec.AlertRecipients))
	recipients := make([]string, 0, len(spec.AlertRecipients))
	for _, raw := range spec.AlertRecipients {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if !isValidEmailAddress(addr) {
			return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
		}
		lower := strings.ToLower(addr)
		if _, exists := seen[lower]; exists {
			continue
		}
		seen[lower] = struct{}{}
		recipients = append(recipients, addr)
	}

	if spec.Enabled && (host == "" || fromAddr == "") {
		return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
	}

	var password *string
	if spec.Password != nil {
		if strings.ContainsRune(*spec.Password, '\x00') {
			return catalog.SMTPSettingsUpdateSpec{}, catalog.ErrInvalidSpecification
		}
		p := *spec.Password
		password = &p
	}

	return catalog.SMTPSettingsUpdateSpec{
		Enabled:          spec.Enabled,
		Host:             host,
		Port:             port,
		TLSMode:          tlsMode,
		Username:         username,
		Password:         password,
		FromAddress:      fromAddr,
		FromName:         fromName,
		NotifyInvites:    spec.NotifyInvites,
		NotifyAlerts:     spec.NotifyAlerts,
		AlertRecipients:  recipients,
		MinAlertSeverity: minSeverity,
	}, nil
}

func (c *Catalog) GetSMTPSettings(ctx context.Context) (catalog.SMTPSettings, error) {
	var out catalog.SMTPSettings
	var updatedAt time.Time
	err := c.pool.QueryRow(ctx, `SELECT enabled, host, port, tls_mode, username,
			(password_enc IS NOT NULL AND length(password_enc) > 0),
			from_address, from_name, notify_invites, notify_alerts,
			coalesce(alert_recipients, '{}'), min_alert_severity, updated_at
		FROM latticeve.smtp_settings WHERE singleton = true`).
		Scan(&out.Enabled, &out.Host, &out.Port, &out.TLSMode, &out.Username,
			&out.HasPassword, &out.FromAddress, &out.FromName, &out.NotifyInvites,
			&out.NotifyAlerts, &out.AlertRecipients, &out.MinAlertSeverity, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return defaultSMTPSettings(), nil
	}
	if err != nil {
		return catalog.SMTPSettings{}, err
	}
	if out.AlertRecipients == nil {
		out.AlertRecipients = []string{}
	}
	out.UpdatedAt = &updatedAt
	return out, nil
}

func (c *Catalog) UpsertSMTPSettings(ctx context.Context, spec catalog.SMTPSettingsUpdateSpec) (catalog.SMTPSettings, error) {
	norm, err := normalizeSMTPUpdate(spec)
	if err != nil {
		return catalog.SMTPSettings{}, err
	}

	var setPassword bool
	var passwordEnc []byte
	if norm.Password != nil {
		setPassword = true
		if *norm.Password != "" {
			passwordEnc, err = encryptScopedBlob("smtp", "smtp_settings:password:singleton", *norm.Password)
			if err != nil {
				return catalog.SMTPSettings{}, err
			}
		}
	}

	var out catalog.SMTPSettings
	var updatedAt time.Time
	err = c.pool.QueryRow(ctx, `INSERT INTO latticeve.smtp_settings (
			singleton, enabled, host, port, tls_mode, username, password_enc,
			from_address, from_name, notify_invites, notify_alerts, alert_recipients, min_alert_severity, updated_at
		) VALUES (
			true, $1, $2, $3, $4, $5, CASE WHEN $6 THEN $7::bytea ELSE NULL::bytea END,
			$8, $9, $10, $11, $12, $13, clock_timestamp()
		)
		ON CONFLICT (singleton) DO UPDATE SET
			enabled = EXCLUDED.enabled,
			host = EXCLUDED.host,
			port = EXCLUDED.port,
			tls_mode = EXCLUDED.tls_mode,
			username = EXCLUDED.username,
			password_enc = CASE WHEN $6 THEN $7::bytea ELSE latticeve.smtp_settings.password_enc END,
			from_address = EXCLUDED.from_address,
			from_name = EXCLUDED.from_name,
			notify_invites = EXCLUDED.notify_invites,
			notify_alerts = EXCLUDED.notify_alerts,
			alert_recipients = EXCLUDED.alert_recipients,
			min_alert_severity = EXCLUDED.min_alert_severity,
			updated_at = clock_timestamp()
		RETURNING enabled, host, port, tls_mode, username,
			(password_enc IS NOT NULL AND length(password_enc) > 0),
			from_address, from_name, notify_invites, notify_alerts,
			coalesce(alert_recipients, '{}'), min_alert_severity, updated_at`,
		norm.Enabled, norm.Host, norm.Port, norm.TLSMode, norm.Username, setPassword, passwordEnc,
		norm.FromAddress, norm.FromName, norm.NotifyInvites, norm.NotifyAlerts, norm.AlertRecipients, norm.MinAlertSeverity,
	).Scan(&out.Enabled, &out.Host, &out.Port, &out.TLSMode, &out.Username,
		&out.HasPassword, &out.FromAddress, &out.FromName, &out.NotifyInvites,
		&out.NotifyAlerts, &out.AlertRecipients, &out.MinAlertSeverity, &updatedAt)
	if err != nil {
		return catalog.SMTPSettings{}, err
	}
	if out.AlertRecipients == nil {
		out.AlertRecipients = []string{}
	}
	out.UpdatedAt = &updatedAt
	return out, nil
}

func (c *Catalog) LoadSMTPConfig(ctx context.Context) (catalog.SMTPConfig, error) {
	var cfg catalog.SMTPConfig
	var passwordEnc []byte
	var updatedAt time.Time
	err := c.pool.QueryRow(ctx, `SELECT enabled, host, port, tls_mode, username, password_enc,
			from_address, from_name, notify_invites, notify_alerts,
			coalesce(alert_recipients, '{}'), min_alert_severity, updated_at
		FROM latticeve.smtp_settings WHERE singleton = true`).
		Scan(&cfg.Enabled, &cfg.Host, &cfg.Port, &cfg.TLSMode, &cfg.Username, &passwordEnc,
			&cfg.FromAddress, &cfg.FromName, &cfg.NotifyInvites, &cfg.NotifyAlerts,
			&cfg.AlertRecipients, &cfg.MinAlertSeverity, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.SMTPConfig{SMTPSettings: defaultSMTPSettings()}, nil
	}
	if err != nil {
		return catalog.SMTPConfig{}, err
	}
	if cfg.AlertRecipients == nil {
		cfg.AlertRecipients = []string{}
	}
	cfg.UpdatedAt = &updatedAt
	if len(passwordEnc) > 0 {
		plain, err := decryptScopedBlob("smtp", "smtp_settings:password:singleton", passwordEnc)
		if err != nil {
			return catalog.SMTPConfig{}, err
		}
		cfg.Password = plain
		cfg.HasPassword = true
	}
	return cfg, nil
}
