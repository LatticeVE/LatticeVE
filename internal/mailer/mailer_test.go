package mailer

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type capturedMail struct {
	authLine string
	from     string
	rcpts    []string
	data     string
}

func startMockSMTPServer(t *testing.T) (string, int, <-chan capturedMail) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	ch := make(chan capturedMail, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				writeLine := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				writeLine("220 localhost ESMTP mock")

				var msg capturedMail
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					upper := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(upper, "EHLO "), strings.HasPrefix(upper, "HELO "):
						writeLine("250-localhost")
						writeLine("250 AUTH PLAIN")
					case strings.HasPrefix(upper, "AUTH "):
						msg.authLine = line
						writeLine("235 2.7.0 Authentication successful")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						msg.from = strings.TrimSpace(line[len("MAIL FROM:"):])
						writeLine("250 OK")
					case strings.HasPrefix(upper, "RCPT TO:"):
						msg.rcpts = append(msg.rcpts, strings.TrimSpace(line[len("RCPT TO:"):]))
						writeLine("250 OK")
					case upper == "DATA":
						writeLine("354 End data with <CR><LF>.<CR><LF>")
						var body strings.Builder
						for {
							dline, derr := r.ReadString('\n')
							if derr != nil {
								return
							}
							if strings.TrimRight(dline, "\r\n") == "." {
								break
							}
							body.WriteString(dline)
						}
						msg.data = body.String()
						writeLine("250 OK queued")
					case upper == "QUIT":
						writeLine("221 Bye")
						ch <- msg
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port, ch
}

func TestMailerSendInviteAndAlert(t *testing.T) {
	host, port, ch := startMockSMTPServer(t)
	m := New()
	cfg := catalog.SMTPConfig{
		SMTPSettings: catalog.SMTPSettings{
			Enabled:          true,
			Host:             host,
			Port:             port,
			TLSMode:          "none",
			Username:         "mailer",
			FromAddress:      "noreply@latticeve.test",
			FromName:         "LatticeVE",
			NotifyInvites:    true,
			NotifyAlerts:     true,
			AlertRecipients:  []string{"ops@latticeve.test"},
			MinAlertSeverity: "warning",
		},
		Password: "secret",
	}

	inv := catalog.Invite{
		Scope:     "project",
		Email:     "dev@latticeve.test",
		Role:      "project_operator",
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}
	if err := m.SendInvite(context.Background(), cfg, "https://lve.example.com", inv, "tok-abc"); err != nil {
		t.Fatalf("SendInvite: %v", err)
	}
	sent := <-ch
	if sent.authLine == "" || !strings.Contains(sent.from, "noreply@latticeve.test") || len(sent.rcpts) != 1 || !strings.Contains(sent.rcpts[0], "dev@latticeve.test") {
		t.Fatalf("unexpected invite envelope: %+v", sent)
	}
	if !strings.Contains(sent.data, "tok-abc") || !strings.Contains(sent.data, "https://lve.example.com/#/invites") {
		t.Fatalf("invite body missing token or link: %s", sent.data)
	}

	alert := catalog.Alert{
		Severity:     "critical",
		Category:     "host",
		Title:        "Host unreachable",
		Message:      "lve-host-1 missed heartbeat",
		ResourceType: "host",
		ResourceID:   "h-1",
		CreatedAt:    time.Now(),
	}
	if err := m.SendAlert(context.Background(), cfg, alert); err != nil {
		t.Fatalf("SendAlert: %v", err)
	}
	alertMsg := <-ch
	if !strings.Contains(alertMsg.data, "Host unreachable") || !strings.Contains(alertMsg.data, "lve-host-1 missed heartbeat") {
		t.Fatalf("unexpected alert body: %s", alertMsg.data)
	}
}

func TestMailerRejectsHeaderInjectionAndSeverityThreshold(t *testing.T) {
	m := New()
	cfg := catalog.SMTPConfig{
		SMTPSettings: catalog.SMTPSettings{
			Enabled:     true,
			Host:        "127.0.0.1",
			Port:        2525,
			TLSMode:     "none",
			FromAddress: "noreply@latticeve.test",
		},
	}
	if err := m.Send(context.Background(), cfg, []string{"user@example.com"}, "bad\r\nBcc: evil@example.com", "hi"); err == nil {
		t.Fatal("expected CRLF in subject to be rejected")
	}
	if !SeverityMeetsThreshold("critical", "warning") || !SeverityMeetsThreshold("warning", "warning") || SeverityMeetsThreshold("info", "warning") {
		t.Fatal("unexpected SeverityMeetsThreshold result")
	}
}
