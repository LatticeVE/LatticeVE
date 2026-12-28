package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseInitOptions(t *testing.T) {
	opts, err := parseInitOptions([]string{
		"--database-url", "postgres://u:p@127.0.0.1:5432/latticeve",
		"--agent-ca-dir", "/etc/latticeve/agent-ca",
		"--env-file", "/etc/latticeve/controller.env",
		"--listen", "127.0.0.1:9090",
		"--public-url", "https://latticeve.example.com",
		"--force",
		"--skip-token",
	})
	if err != nil {
		t.Fatalf("parseInitOptions: %v", err)
	}
	if opts.databaseURL != "postgres://u:p@127.0.0.1:5432/latticeve" ||
		opts.agentCADir != "/etc/latticeve/agent-ca" ||
		opts.envFile != "/etc/latticeve/controller.env" ||
		opts.listen != "127.0.0.1:9090" ||
		opts.publicURL != "https://latticeve.example.com" ||
		!opts.force || !opts.skipToken {
		t.Fatalf("unexpected parsed options: %#v", opts)
	}

	if _, err := parseInitOptions([]string{"extra-arg"}); err == nil {
		t.Fatal("expected error for unexpected positional argument")
	}
}

func TestWriteStarterEnvFilePermissionsAndNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "sub", "controller.env")
	opts := initOptions{
		databaseURL: "postgres://latticeve:secret@127.0.0.1:5432/latticeve",
		agentCADir:  "/var/lib/latticeve/agent-ca",
		listen:      "127.0.0.1:8080",
		publicURL:   "https://latticeve.example.com",
	}
	if err := writeStarterEnvFile(envPath, opts); err != nil {
		t.Fatalf("writeStarterEnvFile: %v", err)
	}
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat env file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"LATTICEVE_DATABASE_URL=" + opts.databaseURL,
		"LATTICEVE_LISTEN=127.0.0.1:8080",
		"LATTICEVE_SECRET_KEY=",
		"LATTICEVE_PUBLIC_URL=https://latticeve.example.com",
		"LATTICEVE_AGENT_CA_CERT_FILE=/var/lib/latticeve/agent-ca/host-agent-ca.crt",
		"LATTICEVE_AGENT_CA_KEY_FILE=/var/lib/latticeve/agent-ca/host-agent-ca.key",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("env file missing %q:\n%s", want, text)
		}
	}

	// Must refuse overwrite without --force.
	if err := writeStarterEnvFile(envPath, opts); err == nil {
		t.Fatal("expected error when overwriting existing env file without --force")
	}
	// Must succeed with --force.
	opts.force = true
	if err := writeStarterEnvFile(envPath, opts); err != nil {
		t.Fatalf("writeStarterEnvFile with --force: %v", err)
	}
}
