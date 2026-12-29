package database

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestOIDCSecretEncryptionRoundTrip(t *testing.T) {
	key := sha256.Sum256([]byte("test-cluster-secret"))
	enc, err := encryptSecret(key, "super-secret-value")
	if err != nil {
		t.Fatalf("encryptSecret: %v", err)
	}
	if bytes.Contains(enc, []byte("super-secret-value")) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := decryptSecret(key, enc)
	if err != nil || got != "super-secret-value" {
		t.Fatalf("decryptSecret = %q, err=%v", got, err)
	}
	enc[len(enc)-1] ^= 0xff
	if _, err := decryptSecret(key, enc); err == nil {
		t.Fatal("expected tampered ciphertext to fail decryption")
	}
}

func TestTextSecretEncryptionAndLegacyPlaintext(t *testing.T) {
	key := sha256.Sum256([]byte("text-secret-key"))
	enc, err := encryptTextSecret(key, "join-token-value")
	if err != nil {
		t.Fatalf("encryptTextSecret: %v", err)
	}
	if !isEncryptedTextSecret(enc) || bytes.Contains([]byte(enc), []byte("join-token-value")) {
		t.Fatalf("encrypted text secret malformed: %q", enc)
	}
	got, err := decryptTextSecret(key, enc)
	if err != nil || got != "join-token-value" {
		t.Fatalf("decryptTextSecret = %q, err=%v", got, err)
	}
	if got, err := decryptTextSecret(key, "legacy-plaintext"); err != nil || got != "legacy-plaintext" {
		t.Fatalf("legacy plaintext decrypt = %q, err=%v", got, err)
	}
	if empty, err := encryptTextSecret(key, ""); err != nil || empty != "" {
		t.Fatalf("empty encryptTextSecret = %q, err=%v", empty, err)
	}
}

func TestSecretKeyRequiresEnvironmentForEncryption(t *testing.T) {
	t.Setenv("LATTICEVE_SECRET_KEY", "")
	c := &Catalog{}
	if _, err := c.oidcSecretKey(context.Background()); !errors.Is(err, catalog.ErrSecretKeyMissing) {
		t.Fatalf("oidcSecretKey error = %v, want ErrSecretKeyMissing", err)
	}
	if _, err := c.oidcDecryptKey(context.Background()); !errors.Is(err, catalog.ErrSecretKeyMissing) {
		t.Fatalf("oidcDecryptKey error = %v, want ErrSecretKeyMissing", err)
	}
	if _, err := c.storageSecretKey(context.Background()); !errors.Is(err, catalog.ErrSecretKeyMissing) {
		t.Fatalf("storageSecretKey error = %v, want ErrSecretKeyMissing", err)
	}
	t.Setenv("LATTICEVE_SECRET_KEY", "test-key")
	if key, err := c.oidcSecretKey(context.Background()); err != nil || key != sha256.Sum256([]byte("test-key")) {
		t.Fatalf("oidcSecretKey with env = %x, %v", key, err)
	}
	if key, err := c.oidcDecryptKey(context.Background()); err != nil || key != sha256.Sum256([]byte("test-key")) {
		t.Fatalf("oidcDecryptKey with env = %x, %v", key, err)
	}
}

func TestNormalizeOIDCSpecValidation(t *testing.T) {
	norm, scopes, err := normalizeOIDCSpec(catalog.OIDCProviderSpec{
		Name:         "keycloak",
		Preset:       "keycloak",
		Issuer:       "https://idp.example.com/realms/main",
		ClientID:     "latticeve",
		ClientSecret: "sec",
		RedirectURL:  "https://ctrl.example.com/auth/callback",
	}, true)
	if err != nil || scopes != "openid profile email" || norm.Issuer != "https://idp.example.com/realms/main" {
		t.Fatalf("normalizeOIDCSpec valid failed: norm=%+v scopes=%q err=%v", norm, scopes, err)
	}

	normWellKnown, _, err := normalizeOIDCSpec(catalog.OIDCProviderSpec{
		Name:         "klock",
		Issuer:       "https://idp.example.com/realms/main/.well-known/openid-configuration",
		ClientID:     "latticeve",
		ClientSecret: "sec",
		RedirectURL:  "https://ctrl.example.com/auth/callback",
	}, true)
	if err != nil || normWellKnown.Issuer != "https://idp.example.com/realms/main" {
		t.Fatalf("normalizeOIDCSpec well-known suffix failed: norm=%+v err=%v", normWellKnown, err)
	}

	if _, _, err := normalizeOIDCSpec(catalog.OIDCProviderSpec{
		Name:         "bad",
		Issuer:       "http://idp.example.com",
		ClientID:     "id",
		ClientSecret: "sec",
		RedirectURL:  "https://ctrl.example.com/auth/callback",
	}, true); err == nil {
		t.Fatal("expected http issuer to be rejected")
	}

	if _, _, err := normalizeOIDCSpec(catalog.OIDCProviderSpec{
		Name:        "no-sec",
		Issuer:      "https://idp.example.com",
		ClientID:    "id",
		RedirectURL: "https://ctrl.example.com/auth/callback",
	}, true); err == nil {
		t.Fatal("expected missing secret on create to be rejected")
	}
}
