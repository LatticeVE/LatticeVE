package main

import (
	"crypto/x509"
	"encoding/pem"
	"net"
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
		"LATTICEVE_LOCAL_ADMIN=true",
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

func TestParseInitOptionsProductionFlagsAndPGIdentifier(t *testing.T) {
	opts, err := parseInitOptions([]string{
		"--admin-database-url", "postgres://postgres:admin@127.0.0.1:5432/postgres",
		"--database-url", "postgres://latticeve:pass@127.0.0.1:5432/latticeve",
		"--tls-dir", "/etc/latticeve/pki",
		"--tls-san", "ctrl.example.com,10.0.10.10",
		"--agent-ca-dir", "/etc/latticeve/pki/agent-ca",
		"--template-store-dir", "/srv/templates",
		"--ovn-nb-db", "unix:/run/ovn/ovnnb_db.sock",
	})
	if err != nil {
		t.Fatalf("parseInitOptions: %v", err)
	}
	if opts.adminDatabaseURL == "" || opts.tlsDir != "/etc/latticeve/pki" || opts.tlsSANs != "ctrl.example.com,10.0.10.10" ||
		opts.templateStoreDir != "/srv/templates" || opts.ovnNBDB != "unix:/run/ovn/ovnnb_db.sock" {
		t.Fatalf("unexpected options: %#v", opts)
	}
	if _, err := parseInitOptions([]string{"--ovn-nb-db", "http://bad"}); err == nil {
		t.Fatal("expected invalid --ovn-nb-db to fail")
	}

	for _, good := range []string{"latticeve", "lve_db_1", "app-db"} {
		if !validPGIdentifier(good) {
			t.Fatalf("expected validPGIdentifier(%q) = true", good)
		}
	}
	for _, bad := range []string{"", "1bad", "bad;drop", "bad name", strings.Repeat("a", 64)} {
		if validPGIdentifier(bad) {
			t.Fatalf("expected validPGIdentifier(%q) = false", bad)
		}
	}
}

func TestInitializeControllerTLSAndUncommentedStarterEnv(t *testing.T) {
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "pki")
	fp, created, err := initializeControllerTLS(tlsDir, "https://ctrl.example.com:8443", "10.0.10.10,alt.example.com")
	if err != nil || !created || len(fp) != 64 {
		t.Fatalf("initializeControllerTLS = (%q, %t, %v)", fp, created, err)
	}

	for _, p := range []struct {
		name string
		perm os.FileMode
	}{
		{"ca.crt", 0o644},
		{"ca.key", 0o600},
		{"server.crt", 0o644},
		{"server.key", 0o600},
	} {
		info, err := os.Stat(filepath.Join(tlsDir, p.name))
		if err != nil {
			t.Fatalf("stat %s: %v", p.name, err)
		}
		if info.Mode().Perm() != p.perm {
			t.Fatalf("%s mode = %o, want %o", p.name, info.Mode().Perm(), p.perm)
		}
	}

	rawChain, err := os.ReadFile(filepath.Join(tlsDir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	leafBlk, rest := pem.Decode(rawChain)
	if leafBlk == nil {
		t.Fatal("missing leaf PEM in server.crt")
	}
	caBlk, _ := pem.Decode(rest)
	if caBlk == nil {
		t.Fatal("missing CA PEM in server.crt")
	}
	leaf, err := x509.ParseCertificate(leafBlk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caBlk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "ctrl.example.com"}); err != nil {
		t.Fatalf("verify leaf against CA: %v", err)
	}
	if err := leaf.VerifyHostname("alt.example.com"); err != nil {
		t.Fatalf("verify alt DNS SAN: %v", err)
	}
	has10 := false
	for _, ip := range leaf.IPAddresses {
		if ip.Equal(net.ParseIP("10.0.10.10")) {
			has10 = true
		}
	}
	if !has10 {
		t.Fatalf("expected 10.0.10.10 in leaf IP SANs: %v", leaf.IPAddresses)
	}

	// Idempotent re-run keeps existing cert and fingerprint.
	fp2, created2, err := initializeControllerTLS(tlsDir, "https://ctrl.example.com:8443", "")
	if err != nil || created2 || fp2 != fp {
		t.Fatalf("idempotent initializeControllerTLS = (%q, %t, %v), want (%q, false, nil)", fp2, created2, err, fp)
	}

	envPath := filepath.Join(dir, "controller.env")
	err = writeStarterEnvFile(envPath, initOptions{
		databaseURL:      "postgres://latticeve:secret@db.internal:5432/latticeve?sslmode=require",
		listen:           "0.0.0.0:8443",
		publicURL:        "https://ctrl.example.com:8443",
		tlsDir:           tlsDir,
		agentCADir:       filepath.Join(tlsDir, "agent-ca"),
		templateStoreDir: "/var/lib/latticeve/templates",
		ovnNBDB:          "unix:/run/ovn/ovnnb_db.sock",
	})
	if err != nil {
		t.Fatal(err)
	}
	rawEnv, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	envText := string(rawEnv)
	for _, want := range []string{
		"\nLATTICEVE_TLS_CERT_FILE=" + filepath.Join(tlsDir, "server.crt") + "\n",
		"\nLATTICEVE_TLS_KEY_FILE=" + filepath.Join(tlsDir, "server.key") + "\n",
		"\nLATTICEVE_LOCAL_ADMIN=true\n",
		"\nLATTICEVE_AGENT_CA_CERT_FILE=" + filepath.Join(tlsDir, "agent-ca", "host-agent-ca.crt") + "\n",
		"\nLATTICEVE_AGENT_CA_KEY_FILE=" + filepath.Join(tlsDir, "agent-ca", "host-agent-ca.key") + "\n",
		"\nLATTICEVE_TEMPLATE_STORE_DIR=/var/lib/latticeve/templates\n",
		"\nLATTICEVE_OVN_NB_DB=unix:/run/ovn/ovnnb_db.sock\n",
	} {
		if !strings.Contains(envText, want) {
			t.Fatalf("expected %q in env:\n%s", want, envText)
		}
	}
}

func TestStarterEnvLocalAdminBootstrapOptions(t *testing.T) {
	opts, err := parseInitOptions([]string{
		"--database-url", "postgres://u:p@127.0.0.1:5432/latticeve",
		"--tls-dir", "/etc/latticeve/pki",
		"--listen", "0.0.0.0:8443",
		"--env-file", "/etc/latticeve/controller.env",
	})
	if err != nil || opts.localAdmin != "auto" {
		t.Fatalf("parseInitOptions local-admin = %q err=%v", opts.localAdmin, err)
	}
	dir := t.TempDir()
	envPath := filepath.Join(dir, "controller.env")
	if err := writeStarterEnvFile(envPath, opts); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(envPath)
	if err != nil || !strings.Contains(string(raw), "\nLATTICEVE_LOCAL_ADMIN=true\n") {
		t.Fatalf("TLS starter env missing local admin bootstrap: %s err=%v", raw, err)
	}

	if err := writeStarterEnvFile(envPath, initOptions{databaseURL: opts.databaseURL, listen: "0.0.0.0:8443", tlsDir: "/etc/latticeve/pki", localAdmin: "false", force: true}); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(envPath)
	if err != nil || !strings.Contains(string(raw), "\nLATTICEVE_LOCAL_ADMIN=false\n") {
		t.Fatalf("explicit local-admin false not written: %s err=%v", raw, err)
	}
	if _, err := parseInitOptions([]string{"--local-admin", "maybe"}); err == nil {
		t.Fatal("expected invalid --local-admin to fail")
	}
}
