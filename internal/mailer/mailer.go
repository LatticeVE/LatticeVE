package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/netip"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/netguard"
)

type Mailer struct {
	Timeout       time.Duration
	TLSConfig     *tls.Config
	allowLoopback bool
}

func New() *Mailer {
	return &Mailer{Timeout: 10 * time.Second}
}

func SeverityMeetsThreshold(severity, minSeverity string) bool {
	return severityRank(severity) >= severityRank(minSeverity)
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 3
	case "warning":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

type plainAuth struct {
	identity string
	username string
	password string
	host     string
}

func (a *plainAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	if !server.TLS {
		return "", nil, errors.New("SMTP authentication requires TLS")
	}
	resp := []byte(a.identity + "\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a *plainAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

func hasHeaderInjection(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func formatFrom(addr, name string) string {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return "<" + addr + ">"
	}
	encoded := mime.QEncoding.Encode("utf-8", cleanName)
	return fmt.Sprintf("%s <%s>", encoded, addr)
}

func (m *Mailer) Send(ctx context.Context, cfg catalog.SMTPConfig, to []string, subject, body string) error {
	if strings.TrimSpace(cfg.Host) == "" || cfg.Port <= 0 || strings.TrimSpace(cfg.FromAddress) == "" || len(to) == 0 {
		return errors.New("SMTP host, port, sender address, and recipient are required")
	}
	if hasHeaderInjection(cfg.Host) || hasHeaderInjection(cfg.FromAddress) || hasHeaderInjection(cfg.FromName) || hasHeaderInjection(subject) {
		return errors.New("invalid characters in email header")
	}
	recipients := make([]string, 0, len(to))
	for _, addr := range to {
		clean := strings.TrimSpace(addr)
		if clean == "" {
			continue
		}
		if hasHeaderInjection(clean) || strings.ContainsAny(clean, " \t") || !strings.Contains(clean, "@") {
			return fmt.Errorf("invalid recipient email address %q", clean)
		}
		recipients = append(recipients, clean)
	}
	if len(recipients) == 0 {
		return errors.New("at least one recipient is required")
	}

	timeout := m.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host := strings.TrimSpace(cfg.Host)
	portStr := strconv.Itoa(cfg.Port)
	addr := net.JoinHostPort(host, portStr)
	dialer := net.Dialer{Timeout: timeout}
	tlsMode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	switch tlsMode {
	case "tls", "starttls", "none":
	default:
		return errors.New("SMTP tls_mode must be starttls, tls, or none")
	}
	if tlsMode == "none" && strings.TrimSpace(cfg.Username) != "" {
		return errors.New("SMTP authentication requires TLS")
	}

	resolvedAddrs, err := m.resolveAllowedSMTPAddrs(ctx, host)
	if err != nil {
		return err
	}

	var conn net.Conn
	var dialErr error
	for _, ip := range resolvedAddrs {
		target := net.JoinHostPort(ip.String(), portStr)
		if tlsMode == "tls" {
			tlsDialer := tls.Dialer{
				NetDialer: &dialer,
				Config:    m.tlsConfig(host),
			}
			conn, dialErr = tlsDialer.DialContext(ctx, "tcp", target)
		} else {
			conn, dialErr = dialer.DialContext(ctx, "tcp", target)
		}
		if dialErr == nil {
			break
		}
	}
	if dialErr != nil {
		return fmt.Errorf("connect SMTP %s: %w", addr, dialErr)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("SMTP handshake: %w", err)
	}
	defer client.Close()

	if tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not support STARTTLS")
		}
		if err := client.StartTLS(m.tlsConfig(cfg.Host)); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	}

	if strings.TrimSpace(cfg.Username) != "" {
		auth := &plainAuth{
			username: cfg.Username,
			password: cfg.Password,
			host:     cfg.Host,
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP auth: %w", err)
		}
	}

	if err := client.Mail(cfg.FromAddress); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("SMTP RCPT TO %s: %w", rcpt, err)
		}
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}

	normalizedBody := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	msg := strings.Builder{}
	msg.WriteString("From: " + formatFrom(cfg.FromAddress, cfg.FromName) + "\r\n")
	msg.WriteString("To: " + strings.Join(recipients, ", ") + "\r\n")
	msg.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	msg.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(normalizedBody)
	if !strings.HasSuffix(normalizedBody, "\r\n") {
		msg.WriteString("\r\n")
	}

	if _, err := wc.Write([]byte(msg.String())); err != nil {
		_ = wc.Close()
		return fmt.Errorf("write SMTP body: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("finish SMTP DATA: %w", err)
	}
	_ = client.Quit()
	return nil
}

func (m *Mailer) resolveAllowedSMTPAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	lower := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if lower == "" {
		return nil, errors.New("SMTP host is required")
	}
	if !m.allowLoopback {
		switch lower {
		case "localhost", "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
			return nil, errors.New("SMTP host is not allowed")
		}
		if strings.HasSuffix(lower, ".localhost") {
			return nil, errors.New("SMTP host is not allowed")
		}
	}
	var candidates []netip.Addr
	if parsed, err := netip.ParseAddr(lower); err == nil {
		candidates = []netip.Addr{parsed}
	} else {
		resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", lower)
		if err != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("resolve SMTP host %s: %w", host, err)
		}
		candidates = resolved
	}
	allowed := make([]netip.Addr, 0, len(candidates))
	for _, c := range candidates {
		unmapped := c.Unmap()
		if m.allowLoopback && unmapped.IsLoopback() {
			allowed = append(allowed, unmapped)
			continue
		}
		if netguard.IsAllowedAddr(unmapped, netguard.Options{AllowPrivate: true}) {
			allowed = append(allowed, unmapped)
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("SMTP target address is not allowed")
	}
	return allowed, nil
}

func (m *Mailer) tlsConfig(host string) *tls.Config {
	var config *tls.Config
	if m.TLSConfig != nil {
		config = m.TLSConfig.Clone()
	} else {
		config = &tls.Config{}
	}
	if config.ServerName == "" {
		config.ServerName = host
	}
	if config.MinVersion == 0 {
		config.MinVersion = tls.VersionTLS12
	}
	return config
}

func (m *Mailer) SendTest(ctx context.Context, cfg catalog.SMTPConfig, to string) error {
	subject := "LatticeVE SMTP test"
	body := fmt.Sprintf("This is a test email from LatticeVE (%s).\n\nIf you received this message, SMTP delivery is working.", cfg.FromAddress)
	return m.Send(ctx, cfg, []string{to}, subject, body)
}

func (m *Mailer) SendInvite(ctx context.Context, cfg catalog.SMTPConfig, publicURL string, inv catalog.Invite, rawToken string) error {
	subject := fmt.Sprintf("You are invited to a LatticeVE %s", inv.Scope)
	var b strings.Builder
	fmt.Fprintf(&b, "You have been invited to join a LatticeVE %s with role %q.\n\n", inv.Scope, inv.Role)
	fmt.Fprintf(&b, "One-time invite token: %s\n", rawToken)
	fmt.Fprintf(&b, "Expires: %s\n", inv.ExpiresAt.UTC().Format(time.RFC3339))
	if base := strings.TrimRight(strings.TrimSpace(publicURL), "/"); base != "" {
		fmt.Fprintf(&b, "\nRedeem in LatticeVE: %s/#/invites\n", base)
	}
	return m.Send(ctx, cfg, []string{inv.Email}, subject, b.String())
}

func (m *Mailer) SendAlert(ctx context.Context, cfg catalog.SMTPConfig, alert catalog.Alert) error {
	sev := strings.ToUpper(strings.TrimSpace(alert.Severity))
	if sev == "" {
		sev = "INFO"
	}
	subject := fmt.Sprintf("[LatticeVE][%s] %s", sev, alert.Title)
	var b strings.Builder
	fmt.Fprintf(&b, "Severity: %s\n", alert.Severity)
	fmt.Fprintf(&b, "Category: %s\n", alert.Category)
	if alert.ResourceType != "" || alert.ResourceID != "" {
		fmt.Fprintf(&b, "Resource: %s %s\n", alert.ResourceType, alert.ResourceID)
	}
	fmt.Fprintf(&b, "Time: %s\n\n%s\n", alert.CreatedAt.UTC().Format(time.RFC3339), alert.Message)
	return m.Send(ctx, cfg, cfg.AlertRecipients, subject, b.String())
}
