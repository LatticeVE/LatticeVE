package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCreateAdminFlags(t *testing.T) {
	if _, err := parseCreateAdminFlags(nil); err == nil {
		t.Fatal("expected error when --username is missing")
	}
	if _, err := parseCreateAdminFlags([]string{"--username", "installation-admin"}); err == nil {
		t.Fatal("expected error for reserved username")
	}
	if _, err := parseCreateAdminFlags([]string{"--username", "admin", "--password-stdin", "--password-file", "/tmp/pw"}); err == nil {
		t.Fatal("expected error when both --password-stdin and --password-file are set")
	}
	cfg, err := parseCreateAdminFlags([]string{
		"--username", "Admin",
		"--email", "admin@example.com",
		"--display-name", "Admin User",
		"--must-change-password",
		"--allow-existing",
		"--password-stdin",
	})
	if err != nil {
		t.Fatalf("parseCreateAdminFlags: %v", err)
	}
	if cfg.username != "Admin" || cfg.email != "admin@example.com" || cfg.displayName != "Admin User" || !cfg.mustChangePassword || !cfg.allowExisting || !cfg.passwordStdin {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

func TestParseResetPasswordFlags(t *testing.T) {
	if _, err := parseResetPasswordFlags(nil); err == nil {
		t.Fatal("expected error when --username is missing")
	}
	if _, err := parseResetPasswordFlags([]string{"--username", "installation-admin"}); err == nil {
		t.Fatal("expected error for reserved username")
	}
	if _, err := parseResetPasswordFlags([]string{"--username", "admin", "--password-stdin", "--password-file", "/tmp/pw"}); err == nil {
		t.Fatal("expected error when both --password-stdin and --password-file are set")
	}
	cfg, err := parseResetPasswordFlags([]string{"--username", "Admin", "--must-change-password", "--password-stdin"})
	if err != nil {
		t.Fatalf("parseResetPasswordFlags: %v", err)
	}
	if cfg.username != "Admin" || !cfg.mustChangePassword || !cfg.passwordStdin {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

func TestReadCreateAdminPassword(t *testing.T) {
	// Stdin mode trims trailing newline and enforces min length.
	pw, err := readCreateAdminPassword(
		createAdminConfig{username: "admin", passwordStdin: true},
		strings.NewReader("super-secret-admin-pw\n"),
		&bytes.Buffer{},
		func() bool { return false },
		nil,
	)
	if err != nil || pw != "super-secret-admin-pw" {
		t.Fatalf("stdin password = %q err=%v", pw, err)
	}
	if _, err := readCreateAdminPassword(
		createAdminConfig{username: "admin", passwordStdin: true},
		strings.NewReader("short\n"),
		&bytes.Buffer{},
		func() bool { return false },
		nil,
	); err == nil {
		t.Fatal("expected short password error")
	}

	// File mode reads password from file.
	pwFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwFile, []byte("file-based-secret-password\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pw, err = readCreateAdminPassword(
		createAdminConfig{username: "admin", passwordFile: pwFile},
		strings.NewReader(""),
		&bytes.Buffer{},
		func() bool { return false },
		nil,
	)
	if err != nil || pw != "file-based-secret-password" {
		t.Fatalf("file password = %q err=%v", pw, err)
	}

	// Non-TTY without flags fails clearly.
	if _, err := readCreateAdminPassword(
		createAdminConfig{username: "admin"},
		strings.NewReader(""),
		&bytes.Buffer{},
		func() bool { return false },
		nil,
	); err == nil {
		t.Fatal("expected non-TTY error")
	}

	// Interactive TTY prompts twice and checks confirmation match.
	calls := 0
	var stderr bytes.Buffer
	pw, err = readCreateAdminPassword(
		createAdminConfig{username: "admin"},
		strings.NewReader(""),
		&stderr,
		func() bool { return true },
		func() ([]byte, error) {
			calls++
			return []byte("interactive-admin-pw-2026"), nil
		},
	)
	if err != nil || pw != "interactive-admin-pw-2026" || calls != 2 {
		t.Fatalf("interactive password = %q calls=%d err=%v", pw, calls, err)
	}

	// Mismatched confirmation fails.
	calls = 0
	if _, err := readCreateAdminPassword(
		createAdminConfig{username: "admin"},
		strings.NewReader(""),
		&stderr,
		func() bool { return true },
		func() ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("interactive-admin-pw-2026"), nil
			}
			return []byte("different-admin-pw-2026"), nil
		},
	); err == nil {
		t.Fatal("expected password mismatch error")
	}
}
