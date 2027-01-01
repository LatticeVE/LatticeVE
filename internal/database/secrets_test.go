package database

import (
	"testing"
)

func TestScopedSecretEncryptionDomainAndAADBinding(t *testing.T) {
	t.Setenv("LATTICEVE_SECRET_KEY", "test-master-secret-key-for-hkdf-domain-separation")

	blob, err := encryptScopedBlob("oidc.client_secret", "provider-a", "super-secret-oidc")
	if err != nil {
		t.Fatalf("encryptScopedBlob: %v", err)
	}
	got, err := decryptScopedBlob("oidc.client_secret", "provider-a", blob)
	if err != nil || got != "super-secret-oidc" {
		t.Fatalf("decryptScopedBlob = (%q, %v)", got, err)
	}
	if _, err := decryptScopedBlob("smtp.password", "provider-a", blob); err == nil {
		t.Fatal("cross-domain blob decryption unexpectedly succeeded")
	}
	if _, err := decryptScopedBlob("oidc.client_secret", "provider-b", blob); err == nil {
		t.Fatal("cross-AAD blob decryption unexpectedly succeeded")
	}

	text, err := encryptScopedText("vm.cloud_init", "vm-1", "#cloud-config\nhostname: node-1\n")
	if err != nil {
		t.Fatalf("encryptScopedText: %v", err)
	}
	plain, err := decryptScopedText("vm.cloud_init", "vm-1", text, false)
	if err != nil || plain != "#cloud-config\nhostname: node-1\n" {
		t.Fatalf("decryptScopedText = (%q, %v)", plain, err)
	}
	if _, err := decryptScopedText("vm.cloud_init", "vm-2", text, false); err == nil {
		t.Fatal("cross-VM cloud-init decryption unexpectedly succeeded")
	}
	if _, err := decryptScopedText("alert_webhook.secret", "vm-1", text, false); err == nil {
		t.Fatal("cross-domain text decryption unexpectedly succeeded")
	}
}

func TestScopedSecretFailClosedAndKeyRotation(t *testing.T) {
	t.Setenv("LATTICEVE_SECRET_KEY", "key-old")
	t.Setenv("LATTICEVE_SECRET_KEYS", "")

	// Fail closed on missing version prefix when legacy passthrough is disabled.
	if _, err := decryptScopedText("backup_target", "t-1", "plaintext-without-prefix", false); err == nil {
		t.Fatal("expected fail-closed error for unprefixed secret when allowLegacyV1=false")
	}
	if got, err := decryptScopedText("vm.cloud_init", "vm-1", "#cloud-config\nhostname: legacy\n", true); err != nil || got != "#cloud-config\nhostname: legacy\n" {
		t.Fatalf("expected legacy plaintext passthrough when allowLegacyV1=true, got (%q, %v)", got, err)
	}

	oldBlob, err := encryptScopedBlob("oidc.client_secret", "prov-1", "old-blob-secret")
	if err != nil {
		t.Fatal(err)
	}
	oldText, err := encryptScopedText("backup_target", "t-1", "old-text-secret")
	if err != nil {
		t.Fatal(err)
	}

	// Rotate primary key to key-new while keeping key-old as a fallback.
	t.Setenv("LATTICEVE_SECRET_KEY", "key-new")
	t.Setenv("LATTICEVE_SECRET_KEYS", "key-old")

	if got, err := decryptScopedBlob("oidc.client_secret", "prov-1", oldBlob); err != nil || got != "old-blob-secret" {
		t.Fatalf("rotated blob decrypt = (%q, %v)", got, err)
	}
	if got, err := decryptScopedText("backup_target", "t-1", oldText, false); err != nil || got != "old-text-secret" {
		t.Fatalf("rotated text decrypt = (%q, %v)", got, err)
	}

	// New encrypts must use key-new (not key-old).
	newText, err := encryptScopedText("backup_target", "t-1", "new-text-secret")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LATTICEVE_SECRET_KEY", "key-old")
	t.Setenv("LATTICEVE_SECRET_KEYS", "")
	if _, err := decryptScopedText("backup_target", "t-1", newText, false); err == nil {
		t.Fatal("expected new ciphertext to fail decryption with only key-old")
	}
	t.Setenv("LATTICEVE_SECRET_KEY", "key-new")
	if got, err := decryptScopedText("backup_target", "t-1", newText, false); err != nil || got != "new-text-secret" {
		t.Fatalf("decrypt new ciphertext with key-new = (%q, %v)", got, err)
	}
}
