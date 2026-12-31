package authn

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPasswordUniqueSalt(t *testing.T) {
	pw := "correct-horse-battery-staple"
	h1, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword 1: %v", err)
	}
	h2, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword 2: %v", err)
	}
	if h1 == h2 {
		t.Fatalf("expected unique salts per hash, got identical hashes: %s", h1)
	}
	if !strings.HasPrefix(h1, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("unexpected PHC format: %s", h1)
	}
	if !VerifyPassword(pw, h1) || !VerifyPassword(pw, h2) {
		t.Fatalf("VerifyPassword failed for valid password")
	}
	if VerifyPassword("wrong-password-1234", h1) {
		t.Fatalf("VerifyPassword accepted wrong password")
	}
	// Tampered hash (both payload byte and trailing base64 padding bits) must be rejected.
	mid := len(h1) - 5
	tamperedMid := h1[:mid] + "A" + h1[mid+1:]
	if tamperedMid == h1 {
		tamperedMid = h1[:mid] + "B" + h1[mid+1:]
	}
	if VerifyPassword(pw, tamperedMid) {
		t.Fatalf("VerifyPassword accepted tampered hash payload")
	}
	tamperedLast := h1[:len(h1)-1] + "A"
	if tamperedLast == h1 {
		tamperedLast = h1[:len(h1)-1] + "B"
	}
	if VerifyPassword(pw, tamperedLast) {
		t.Fatalf("VerifyPassword accepted tampered trailing base64 character")
	}

	// Deterministic regression check for non-canonical trailing base64 padding bits:
	// a 32-byte RawStdEncoding key is 43 chars (258 bits -> 2 trailing zero padding bits).
	// Flipping bit 0 of the final character preserves the decoded bytes under non-strict
	// decoding and must always be rejected by VerifyPassword.
	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	lastIdx := strings.IndexByte(b64, h1[len(h1)-1])
	if lastIdx < 0 || lastIdx%4 != 0 {
		t.Fatalf("unexpected canonical last base64 char %q (idx=%d) in %s", h1[len(h1)-1], lastIdx, h1)
	}
	nonCanonical := h1[:len(h1)-1] + string(b64[lastIdx|1])
	if VerifyPassword(pw, nonCanonical) {
		t.Fatalf("VerifyPassword accepted non-canonical base64 padding bits: %s", nonCanonical)
	}
}

func TestPasswordValidationBounds(t *testing.T) {
	for _, bad := range []string{
		"",
		"short-11-ch",
		strings.Repeat("a", MaxPasswordBytes+1),
		"valid-length-\x00-nul",
	} {
		if _, err := HashPassword(bad); err == nil {
			t.Fatalf("expected HashPassword(%q) to fail", bad)
		}
	}
	for _, badHash := range []string{
		"",
		"$bcrypt$...",
		"$argon2id$v=18$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=9999999,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=3,p=1$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	} {
		if VerifyPassword("correct-horse-battery-staple", badHash) {
			t.Fatalf("VerifyPassword accepted malformed hash %q", badHash)
		}
	}
	DummyVerifyPassword("anything")
}

func TestValidateUsername(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"Alice", "alice", true},
		{"ops.admin-1_2", "ops.admin-1_2", true},
		{"ab", "ab", true},
		{"a", "", false},
		{"-bad", "", false},
		{"bad.", "", false},
		{"bad space", "", false},
		{"installation-admin", "", false},
		{"INSTALLATION-ADMIN", "", false},
	} {
		got, err := ValidateUsername(tc.in)
		if (err == nil) != tc.ok || (tc.ok && got != tc.want) {
			t.Fatalf("ValidateUsername(%q) = (%q, %v), want (%q, ok=%t)", tc.in, got, err, tc.want, tc.ok)
		}
	}
}
