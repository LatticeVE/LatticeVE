package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func checkByID(checks []doctorCheck, id string) (doctorCheck, bool) {
	for _, c := range checks {
		if c.ID == id {
			return c, true
		}
	}
	return doctorCheck{}, false
}

func TestEvaluateControllerDoctorHealthyAndFailureCases(t *testing.T) {
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "pki")
	if _, _, err := initializeControllerTLS(tlsDir, "https://ctrl.example.com:8443", ""); err != nil {
		t.Fatal(err)
	}
	agentCADir := filepath.Join(tlsDir, "agent-ca")
	if err := initializeAgentCA(agentCADir); err != nil {
		t.Fatal(err)
	}
	tplDir := filepath.Join(dir, "templates")
	if err := os.MkdirAll(tplDir, 0o755); err != nil {
		t.Fatal(err)
	}

	healthyCfg := controllerDoctorConfig{
		DatabaseURL:     "postgres://latticeve:secret@db.internal:5432/latticeve?sslmode=require",
		Listen:          "0.0.0.0:8443",
		SecretKey:       "0123456789abcdef0123456789abcdef",
		TLSCertFile:     filepath.Join(tlsDir, "server.crt"),
		TLSKeyFile:      filepath.Join(tlsDir, "server.key"),
		AgentCACertFile: filepath.Join(agentCADir, "host-agent-ca.crt"),
		AgentCAKeyFile:  filepath.Join(agentCADir, "host-agent-ca.key"),
		TemplateDir:     tplDir,
		OVNNBDB:         "unix:/run/ovn/ovnnb_db.sock",
		LocalAdmin:      "false",
		DBProbe:         func(context.Context, string) error { return nil },
		OVNProbe:        func(context.Context, string) error { return nil },
		Now:             time.Now,
	}

	checks := evaluateControllerDoctor(context.Background(), healthyCfg)
	for _, c := range checks {
		if c.Status != doctorStatusOK {
			t.Fatalf("expected healthy check %s=ok, got %s (%s)", c.ID, c.Status, c.Detail)
		}
	}

	// Open permissions on server.key triggers warn; expired cert triggers fail.
	if err := os.Chmod(healthyCfg.TLSKeyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	warnChecks := evaluateControllerDoctor(context.Background(), healthyCfg)
	if c, ok := checkByID(warnChecks, "listener_tls"); !ok || c.Status != doctorStatusWarn {
		t.Fatalf("expected listener_tls=warn for 0644 key, got %+v", c)
	}
	_ = os.Chmod(healthyCfg.TLSKeyFile, 0o600)

	expiredCfg := healthyCfg
	expiredCfg.Now = func() time.Time { return time.Now().AddDate(3, 0, 0) }
	expChecks := evaluateControllerDoctor(context.Background(), expiredCfg)
	if c, ok := checkByID(expChecks, "listener_tls"); !ok || c.Status != doctorStatusFail {
		t.Fatalf("expected listener_tls=fail for expired cert, got %+v", c)
	}

	// Missing secret key, non-loopback without TLS, remote sslmode=disable, local_admin=true, failing DB & OVN.
	badCfg := controllerDoctorConfig{
		DatabaseURL: "postgres://latticeve:secret@db.internal:5432/latticeve?sslmode=disable",
		Listen:      "0.0.0.0:8080",
		SecretKey:   "",
		TemplateDir: filepath.Join(dir, "missing-templates"),
		OVNNBDB:     "tcp:10.0.0.1:6641",
		LocalAdmin:  "true",
		DBProbe:     func(context.Context, string) error { return errors.New("dial refused") },
		OVNProbe:    func(context.Context, string) error { return errors.New("ovn timeout") },
		Now:         time.Now,
	}
	badChecks := evaluateControllerDoctor(context.Background(), badCfg)
	for id, want := range map[string]doctorStatus{
		"secret_key":     doctorStatusFail,
		"database":       doctorStatusFail,
		"listener_tls":   doctorStatusFail,
		"agent_ca":       doctorStatusWarn,
		"template_store": doctorStatusFail,
		"ovn_nb_db":      doctorStatusFail,
		"local_admin":    doctorStatusWarn,
	} {
		got, ok := checkByID(badChecks, id)
		if !ok || got.Status != want {
			t.Fatalf("check %s = %+v, want status %s", id, got, want)
		}
	}

	// Remote sslmode=disable with reachable DB warns.
	badCfg.DBProbe = func(context.Context, string) error { return nil }
	warnDBChecks := evaluateControllerDoctor(context.Background(), badCfg)
	if c, ok := checkByID(warnDBChecks, "database"); !ok || c.Status != doctorStatusWarn {
		t.Fatalf("expected database=warn for remote sslmode=disable, got %+v", c)
	}
}

func TestLoadEnvFileAndOverridePrecedence(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "controller.env")
	content := "# comment\nLATTICEVE_LISTEN=\"0.0.0.0:8443\"\nexport LATTICEVE_SECRET_KEY='abcdef'\nLATTICEVE_OVN_NB_DB=unix:/run/ovn/ovnnb_db.sock\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LATTICEVE_LISTEN", "127.0.0.1:9999")
	cfg, err := doctorConfigFromEnv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:9999" || cfg.SecretKey != "abcdef" || cfg.OVNNBDB != "unix:/run/ovn/ovnnb_db.sock" {
		t.Fatalf("unexpected doctorConfigFromEnv: %#v", cfg)
	}
}
