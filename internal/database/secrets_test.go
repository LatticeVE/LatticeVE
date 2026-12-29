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
