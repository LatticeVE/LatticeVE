package netguard

import (
	"net/netip"
	"testing"
)

func TestIsAllowedAddr(t *testing.T) {
	pub := Options{AllowPrivate: false}
	priv := Options{AllowPrivate: true}

	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(s)
		if !IsAllowedAddr(addr, pub) || !IsAllowedAddr(addr, priv) {
			t.Fatalf("expected public addr %s to be allowed", s)
		}
	}

	for _, s := range []string{"10.0.0.1", "172.16.0.1", "192.168.1.10", "100.64.0.1", "fc00::1", "fd12:3456::1"} {
		addr := netip.MustParseAddr(s)
		if IsAllowedAddr(addr, pub) {
			t.Fatalf("expected private addr %s to be rejected when AllowPrivate=false", s)
		}
		if !IsAllowedAddr(addr, priv) {
			t.Fatalf("expected private addr %s to be allowed when AllowPrivate=true", s)
		}
	}

	for _, s := range []string{
		"0.0.0.0", "0.1.2.3",
		"127.0.0.1", "::1", "::ffff:127.0.0.1",
		"169.254.169.254", "::ffff:169.254.169.254", "fe80::1",
		"100.100.100.200", "fd00:ec2::254",
		"192.0.2.1", "198.18.0.1", "203.0.113.1", "240.0.0.1", "255.255.255.255",
		"64:ff9b::10.0.0.1", "100::1", "2001:db8::1",
		"fe80::1%eth0",
	} {
		addr := netip.MustParseAddr(s)
		if IsAllowedAddr(addr, pub) {
			t.Fatalf("expected %s to be blocked when AllowPrivate=false", s)
		}
		if IsAllowedAddr(addr, priv) {
			t.Fatalf("expected %s to be always blocked even when AllowPrivate=true", s)
		}
	}
}

func TestValidateURL(t *testing.T) {
	pub := Options{AllowPrivate: false}
	priv := Options{AllowPrivate: true}

	if _, err := ValidateURL("https://192.168.1.50/oidc", pub); err == nil {
		t.Fatal("expected private IP to fail when AllowPrivate=false")
	}
	if _, err := ValidateURL("https://192.168.1.50/oidc", priv); err != nil {
		t.Fatalf("expected private IP to succeed when AllowPrivate=true: %v", err)
	}
	if _, err := ValidateURL("https://keycloak.internal/realms/main", priv); err != nil {
		t.Fatalf("expected .internal host to succeed when AllowPrivate=true: %v", err)
	}
	for _, alwaysBad := range []string{
		"https://127.0.0.1/hook",
		"https://localhost/hook",
		"https://169.254.169.254/latest",
		"https://0.1.2.3/image.raw",
		"https://metadata.google.internal/computeMetadata/v1",
		"https://user:pass@192.168.1.50/hook",
		"https://192.168.1.50:0/hook",
		"https://192.168.1.50:70000/hook",
		"https://192.168.1.50/hook\x7f",
	} {
		if _, err := ValidateURL(alwaysBad, priv); err == nil {
			t.Fatalf("expected %q to be rejected even when AllowPrivate=true", alwaysBad)
		}
	}
}

func TestAllowPrivateEnvHelpers(t *testing.T) {
	t.Setenv("LATTICEVE_ALLOW_PRIVATE_URLS", "true")
	if !AllowPrivateOIDC() || !AllowPrivateWebhooks() || !AllowPrivateK3sManifest() {
		t.Fatal("expected global LATTICEVE_ALLOW_PRIVATE_URLS=true to enable all")
	}
	t.Setenv("LATTICEVE_ALLOW_PRIVATE_OIDC", "false")
	if AllowPrivateOIDC() {
		t.Fatal("expected per-feature LATTICEVE_ALLOW_PRIVATE_OIDC=false to override global")
	}
	if !AllowPrivateWebhooks() {
		t.Fatal("expected webhooks to remain enabled by global flag")
	}
}
