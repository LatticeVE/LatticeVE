package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/hostagent"
)

func TestDoctorCLIJSONHumanAndExit(t *testing.T) {
	original := runDoctor
	defer func() { runDoctor = original }()
	t.Setenv("LATTICEVE_AGENT_STORAGE_POOLS", "00000000-0000-4000-8000-000000000001=/tmp/pool")
	t.Setenv("LATTICEVE_FIRECRACKER_KERNEL", "/var/lib/vmlinux")
	t.Setenv("LATTICEVE_CONTROLLER_URL", "https://controller.example:8443")
	t.Setenv("LATTICEVE_CONTROLLER_CA_FILE", "/tmp/controller-ca.crt")
	t.Setenv("LATTICEVE_AGENT_CA_CERT_FILE", "/tmp/agent-ca.crt")
	t.Setenv("LATTICEVE_AGENT_CERT_FILE", "/tmp/agent.crt")
	t.Setenv("LATTICEVE_AGENT_KEY_FILE", "/tmp/agent.key")

	var captured hostagent.DoctorOptions
	runDoctor = func(_ context.Context, opts hostagent.DoctorOptions) []hostagent.DoctorCheck {
		captured = opts
		return []hostagent.DoctorCheck{
			{ID: "os.platform", Status: hostagent.DoctorStatusOK, Detail: "linux/amd64"},
			{ID: "kvm", Status: hostagent.DoctorStatusFail, Detail: "missing"},
		}
	}
	var stdout, stderr bytes.Buffer
	err := runCLI([]string{"doctor", "--json"}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "1 failed") {
		t.Fatalf("doctor JSON exit error=%v, want failed check error", err)
	}
	var checks []hostagent.DoctorCheck
	if err := json.Unmarshal(stdout.Bytes(), &checks); err != nil {
		t.Fatalf("doctor JSON output invalid: %v\n%s", err, stdout.String())
	}
	if len(checks) != 2 || checks[0].ID != "os.platform" || checks[1].ID != "kvm" || checks[1].Status != hostagent.DoctorStatusFail {
		t.Fatalf("unexpected doctor JSON checks: %#v", checks)
	}
	if captured.StoragePools != "00000000-0000-4000-8000-000000000001=/tmp/pool" ||
		captured.FirecrackerKernel != "/var/lib/vmlinux" ||
		captured.ControllerURL != "https://controller.example:8443" ||
		captured.ControllerCAFile != "/tmp/controller-ca.crt" ||
		captured.AgentCAFile != "/tmp/agent-ca.crt" ||
		captured.CertificateFile != "/tmp/agent.crt" ||
		captured.KeyFile != "/tmp/agent.key" {
		t.Fatalf("doctor options did not reflect environment: %#v", captured)
	}

	stdout.Reset()
	err = runCLI([]string{"doctor"}, &stdout, &stderr)
	if err == nil {
		t.Fatal("doctor human output did not exit nonzero on failure")
	}
	want := "[ok] os.platform: linux/amd64\n[fail] kvm: missing\n"
	if stdout.String() != want {
		t.Fatalf("doctor human output=%q, want %q", stdout.String(), want)
	}

	runDoctor = func(context.Context, hostagent.DoctorOptions) []hostagent.DoctorCheck {
		return []hostagent.DoctorCheck{{ID: "os.platform", Status: hostagent.DoctorStatusOK, Detail: "ok"}}
	}
	stdout.Reset()
	if err := runCLI([]string{"doctor"}, &stdout, &stderr); err != nil {
		t.Fatalf("healthy doctor exited nonzero: %v", err)
	}
	if err := runCLI([]string{"doctor", "extra"}, &stdout, &stderr); err == nil {
		t.Fatal("doctor accepted positional arguments")
	}
}

func TestBootstrapCLIFlagMapping(t *testing.T) {
	original := runBootstrap
	defer func() { runBootstrap = original }()
	var captured hostagent.BootstrapOptions
	calls := 0
	runBootstrap = func(_ context.Context, opts hostagent.BootstrapOptions) error {
		calls++
		captured = opts
		return nil
	}
	t.Setenv("LATTICEVE_CONTROLLER_URL", "https://env-controller.example:8443")
	t.Setenv("LATTICEVE_AGENT_ENROLLMENT_TOKEN", "env-token")
	t.Setenv("LATTICEVE_AGENT_VERSION", "env-version")
	t.Setenv("LATTICEVE_AGENT_STORAGE_POOLS", "00000000-0000-4000-8000-000000000001=/env/a")
	t.Setenv("LATTICEVE_FIRECRACKER_KERNEL", "/env/kernel")
	t.Setenv("LATTICEVE_AGENT_HEARTBEAT_INTERVAL", "40s")

	fingerprint := strings.Repeat("a", 64)
	args := []string{
		"bootstrap",
		"--controller", "https://flag-controller.example:8443",
		"--token", "flag-token",
		"--controller-ca-file", "/tmp/controller-ca.crt",
		"--controller-ca-pem", "PEM CONTROLLER",
		"--controller-ca-fingerprint", fingerprint,
		"--agent-ca-pem", "PEM AGENT",
		"--agent-ca-file", "/tmp/agent-ca.crt",
		"--cert-file", "/tmp/agent.crt",
		"--key-file", "/tmp/agent.key",
		"--env-file", "/tmp/agent.env",
		"--storage-pool", "00000000-0000-4000-8000-000000000001=/flag/a",
		"--storage-pool", "00000000-0000-4000-8000-000000000002=/flag/b",
		"--version", "flag-version",
		"--heartbeat-interval", "15s",
		"--firecracker-kernel", "/flag/kernel",
		"--firecracker-bin", "/flag/firecracker",
		"--firecracker-jailer", "/flag/jailer",
		"--firecracker-chroot-base", "/flag/chroot",
		"--ovn-bridge-mapping", "physnet1:br-ex",
		"--skip-checks",
		"--skip-systemd",
		"--skip-service",
	}
	var stdout, stderr bytes.Buffer
	if err := runCLI(args, &stdout, &stderr); err != nil {
		t.Fatalf("bootstrap flags: %v", err)
	}
	if calls != 1 {
		t.Fatalf("bootstrap calls=%d, want 1", calls)
	}
	wantStorage := "00000000-0000-4000-8000-000000000001=/flag/a,00000000-0000-4000-8000-000000000002=/flag/b"
	if captured.ControllerURL != "https://flag-controller.example:8443" ||
		captured.Token != "flag-token" ||
		captured.ControllerCAFile != "/tmp/controller-ca.crt" ||
		captured.ControllerCAPEM != "PEM CONTROLLER" ||
		captured.ControllerCAFingerprint != fingerprint ||
		captured.AgentCAPEM != "PEM AGENT" ||
		captured.AgentCAFile != "/tmp/agent-ca.crt" ||
		captured.CertificateFile != "/tmp/agent.crt" ||
		captured.KeyFile != "/tmp/agent.key" ||
		captured.EnvFile != "/tmp/agent.env" ||
		captured.StoragePools != wantStorage ||
		captured.Version != "flag-version" ||
		captured.HeartbeatInterval != 15*time.Second ||
		captured.FirecrackerKernel != "/flag/kernel" ||
		captured.FirecrackerBin != "/flag/firecracker" ||
		captured.FirecrackerJailer != "/flag/jailer" ||
		captured.FirecrackerChrootBase != "/flag/chroot" ||
		captured.OVNBridgeMapping != "physnet1:br-ex" ||
		!captured.SkipChecks || !captured.SkipSystemd || !captured.SkipService ||
		captured.Stdout == nil {
		t.Fatalf("unexpected bootstrap options: %#v", captured)
	}
	if !strings.Contains(stdout.String(), "bootstrap complete") || !strings.Contains(stdout.String(), "service management skipped") {
		t.Fatalf("unexpected bootstrap summary: %q", stdout.String())
	}

	captured = hostagent.BootstrapOptions{}
	stdout.Reset()
	envArgs := []string{
		"bootstrap",
		"--env-file", "/tmp/agent.env",
		"--cert-file", "/tmp/agent.crt",
		"--key-file", "/tmp/agent.key",
		"--agent-ca-file", "/tmp/agent-ca.crt",
		"--controller-ca-file", "/tmp/controller-ca.crt",
	}
	if err := runCLI(envArgs, &stdout, &stderr); err != nil {
		t.Fatalf("bootstrap env fallbacks: %v", err)
	}
	if captured.ControllerURL != "https://env-controller.example:8443" ||
		captured.Token != "env-token" ||
		captured.Version != "env-version" ||
		captured.HeartbeatInterval != 40*time.Second ||
		captured.FirecrackerKernel != "/env/kernel" ||
		captured.StoragePools != "00000000-0000-4000-8000-000000000001=/env/a" {
		t.Fatalf("env fallbacks not applied: %#v", captured)
	}

	for _, key := range []string{"LATTICEVE_CONTROLLER_URL", "LATTICEVE_AGENT_ENROLLMENT_TOKEN", "LATTICEVE_AGENT_VERSION", "LATTICEVE_AGENT_STORAGE_POOLS", "LATTICEVE_FIRECRACKER_KERNEL", "LATTICEVE_AGENT_HEARTBEAT_INTERVAL"} {
		t.Setenv(key, "")
	}
	captured = hostagent.BootstrapOptions{}
	stdout.Reset()
	if err := runCLI(envArgs, &stdout, &stderr); err != nil {
		t.Fatalf("bootstrap defaults: %v", err)
	}
	if captured.Version != "dev" || captured.ControllerURL != "" || captured.Token != "" || captured.HeartbeatInterval != 0 || captured.StoragePools != "" || captured.FirecrackerKernel != "" {
		t.Fatalf("unexpected defaults: %#v", captured)
	}

	runBootstrap = func(_ context.Context, opts hostagent.BootstrapOptions) error {
		return os.WriteFile(opts.EnvFile, []byte("LATTICEVE_AGENT_VERSION=9\n"), 0600)
	}
	envPath := filepath.Join(t.TempDir(), "agent.env")
	stdout.Reset()
	if err := runCLI([]string{"bootstrap", "--env-file", envPath, "--print-env"}, &stdout, &stderr); err != nil {
		t.Fatalf("bootstrap --print-env: %v", err)
	}
	if stdout.String() != "LATTICEVE_AGENT_VERSION=9\n" {
		t.Fatalf("print-env output=%q", stdout.String())
	}

	runBootstrap = func(context.Context, hostagent.BootstrapOptions) error { return errors.New("boom") }
	stdout.Reset()
	if err := runCLI([]string{"bootstrap", "--env-file", envPath}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("bootstrap did not propagate error: %v", err)
	}
}

func TestEnrollCLIValidation(t *testing.T) {
	for _, key := range []string{"LATTICEVE_CONTROLLER_URL", "LATTICEVE_CONTROLLER_CA_FILE", "LATTICEVE_AGENT_CA_CERT_FILE", "LATTICEVE_AGENT_ENROLLMENT_TOKEN", "LATTICEVE_AGENT_CERT_FILE", "LATTICEVE_AGENT_KEY_FILE"} {
		t.Setenv(key, "")
	}
	var stdout, stderr bytes.Buffer
	if err := runCLI([]string{"enroll"}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("env-only enroll error=%v, want required error", err)
	}
	tmp := t.TempDir()
	args := []string{
		"enroll",
		"--controller", "https://controller.example",
		"--controller-ca-file", filepath.Join(tmp, "controller-ca.crt"),
		"--agent-ca-file", filepath.Join(tmp, "host-agent-ca.crt"),
		"--cert-file", filepath.Join(tmp, "agent.crt"),
		"--key-file", filepath.Join(tmp, "agent.key"),
	}
	if err := runCLI(args, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("enroll flags missing token error=%v", err)
	}
	badFingerprint := append(append([]string{}, args...), "--token", "token", "--controller-ca-fingerprint", "not-hex")
	if err := runCLI(badFingerprint, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("enroll invalid fingerprint error=%v", err)
	}
	if err := runCLI([]string{"enroll", "--unknown"}, &stdout, &stderr); err == nil {
		t.Fatal("enroll accepted unknown flag")
	}
}

func TestRunCLIUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := runCLI([]string{"unknown"}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("unknown subcommand error=%v", err)
	}
	if err := runCLI([]string{"fc-console", "--socket", "/tmp/sock"}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("incomplete fc-console error=%v", err)
	}
}

func TestRunCLIVersion(t *testing.T) {
	for _, arg := range []string{"version", "--version", "-v"} {
		var stdout, stderr bytes.Buffer
		if err := runCLI([]string{arg}, &stdout, &stderr); err != nil {
			t.Fatalf("runCLI(%q) error = %v", arg, err)
		}
		if !strings.HasPrefix(stdout.String(), "latticeve-agent ") {
			t.Fatalf("runCLI(%q) output = %q", arg, stdout.String())
		}
	}
}

func TestDeriveSelfFenceAfter(t *testing.T) {
	cases := []struct {
		delaySecs int
		want      time.Duration
	}{
		{delaySecs: 300, want: 270 * time.Second},
		{delaySecs: 90, want: 60 * time.Second},
		{delaySecs: 30, want: 20 * time.Second},
		{delaySecs: 20, want: 10 * time.Second},
		{delaySecs: 15, want: 15 * time.Second},
		{delaySecs: 10, want: 10 * time.Second},
	}
	for _, tc := range cases {
		if got := deriveSelfFenceAfter(tc.delaySecs); got != tc.want {
			t.Errorf("deriveSelfFenceAfter(%d) = %s, want %s", tc.delaySecs, got, tc.want)
		}
	}
}
