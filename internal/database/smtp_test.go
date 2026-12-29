package database

import (
	"errors"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestNormalizeSMTPUpdateRefusesPlaintextAuthentication(t *testing.T) {
	_, err := normalizeSMTPUpdate(catalog.SMTPSettingsUpdateSpec{
		Enabled:     true,
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "none",
		Username:    "mailer",
		FromAddress: "noreply@example.com",
	})
	if !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("plaintext SMTP auth error = %v, want ErrInvalidSpecification", err)
	}

	unauth, err := normalizeSMTPUpdate(catalog.SMTPSettingsUpdateSpec{
		Enabled:     true,
		Host:        "smtp.example.com",
		Port:        25,
		TLSMode:     "none",
		FromAddress: "noreply@example.com",
	})
	if err != nil || unauth.TLSMode != "none" {
		t.Fatalf("unauthenticated plaintext SMTP = %#v err=%v", unauth, err)
	}

	startTLS, err := normalizeSMTPUpdate(catalog.SMTPSettingsUpdateSpec{
		Enabled:     true,
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "starttls",
		Username:    "mailer",
		FromAddress: "noreply@example.com",
	})
	if err != nil || startTLS.TLSMode != "starttls" || startTLS.Username != "mailer" {
		t.Fatalf("STARTTLS SMTP auth = %#v err=%v", startTLS, err)
	}
}
