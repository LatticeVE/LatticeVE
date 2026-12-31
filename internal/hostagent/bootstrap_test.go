package hostagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testControllerServer struct {
	server       *httptest.Server
	controllerCA *CertificateAuthority
	agentCA      *CertificateAuthority
	expected     string
	hostID       string
	caFetches    atomic.Int32
	enrolls      atomic.Int32
}

func createControllerTLSCertificate(t *testing.T, ca *CertificateAuthority) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "controller.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, &key.PublicKey, ca.signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.certificate.Raw}, PrivateKey: key}
}

func newTestControllerServer(t *testing.T, expectedToken, hostID string) *testControllerServer {
	t.Helper()
	controllerCA, _, _, _ := createTestCA(t)
	agentCA, _, _, _ := createTestCA(t)
	fixture := &testControllerServer{controllerCA: controllerCA, agentCA: agentCA, expected: expectedToken, hostID: hostID}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/agent/v1/enrollment-ca":
			fixture.caFetches.Add(1)
			fingerprint, err := fixture.controllerCA.CertificateFingerprint()
			if err != nil {
				http.Error(w, "fingerprint failed", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"controller_ca_pem":    string(fixture.controllerCA.CertificatePEM()),
				"controller_ca_sha256": FingerprintString(fingerprint),
				"agent_ca_pem":         string(fixture.agentCA.CertificatePEM()),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/agent/v1/enroll":
			fixture.enrolls.Add(1)
			var body struct {
				Token string `json:"token"`
				CSR   string `json:"csr_pem"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Token != fixture.expected {
				http.Error(w, "invalid enrollment request", http.StatusBadRequest)
				return
			}
			issued, err := fixture.agentCA.Issue(fixture.hostID, []byte(body.CSR))
			if err != nil {
				http.Error(w, "issue failed", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"certificate_pem": string(issued.PEM),
				"agent_ca_pem":    string(fixture.agentCA.CertificatePEM()),
			})
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{createControllerTLSCertificate(t, controllerCA)}}
	server.StartTLS()
	t.Cleanup(server.Close)
	fixture.server = server
	return fixture
}

func requireFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("mode %s = %o, want %o", path, info.Mode().Perm(), want)
	}
}

func TestRunBootstrapPullBasedFlowAndIdempotentRerun(t *testing.T) {
	hostID := "00000000-0000-4000-8000-000000000021"
	controller := newTestControllerServer(t, "one-time-token", hostID)
	fingerprint, err := controller.controllerCA.CertificateFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	pki := filepath.Join(root, "pki")
	controllerCAFile := filepath.Join(pki, "controller-ca.crt")
	agentCAFile := filepath.Join(pki, "host-agent-ca.crt")
	certificateFile := filepath.Join(pki, "agent.crt")
	keyFile := filepath.Join(pki, "agent.key")
	envFile := filepath.Join(root, "agent.env")
	if err := os.WriteFile(envFile, []byte("CUSTOM_SETTING=keep-me\nLATTICEVE_AGENT_ENROLLMENT_TOKEN=stale-secret\n# retained comment\n"), 0600); err != nil {
		t.Fatal(err)
	}
	poolID := "00000000-0000-4000-8000-000000000022"
	storagePath := filepath.Join(root, "pools", "vol1")

	var doctorOpts DoctorOptions
	doctorCalls := 0
	var stdout bytes.Buffer
	opts := BootstrapOptions{
		ControllerURL:           controller.server.URL,
		Token:                   "one-time-token",
		ControllerCAFingerprint: FingerprintString(fingerprint),
		ControllerCAFile:        controllerCAFile,
		AgentCAFile:             agentCAFile,
		CertificateFile:         certificateFile,
		KeyFile:                 keyFile,
		EnvFile:                 envFile,
		StoragePools:            poolID + "=" + storagePath,
		Version:                 "v1.2.3",
		HeartbeatInterval:       20 * time.Second,
		SkipSystemd:             true,
		SkipService:             true,
		RunDoctor: func(_ context.Context, options DoctorOptions) []DoctorCheck {
			doctorCalls++
			doctorOpts = options
			return []DoctorCheck{{ID: "os.platform", Status: DoctorStatusOK, Detail: "linux/amd64"}}
		},
		Stdout: &stdout,
	}
	if err := RunBootstrap(context.Background(), opts); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if doctorCalls != 1 {
		t.Fatalf("doctor calls=%d, want 1", doctorCalls)
	}
	if doctorOpts.StoragePools != poolID+"="+storagePath {
		t.Fatalf("doctor storage pools=%q", doctorOpts.StoragePools)
	}
	if doctorOpts.ControllerURL != "" {
		t.Fatalf("doctor unexpectedly ran controller checks before trust resolution: %q", doctorOpts.ControllerURL)
	}
	info, err := os.Stat(storagePath)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0711 {
		t.Fatalf("storage dir mode=%v err=%v", info, err)
	}
	requireFileMode(t, pki, 0700)
	requireFileMode(t, controllerCAFile, 0644)
	requireFileMode(t, agentCAFile, 0644)
	requireFileMode(t, certificateFile, 0600)
	requireFileMode(t, keyFile, 0600)
	requireFileMode(t, envFile, 0600)

	controllerCAPEM, err := os.ReadFile(controllerCAFile)
	if err != nil || !bytes.Equal(controllerCAPEM, controller.controllerCA.CertificatePEM()) {
		t.Fatalf("controller CA file mismatch: err=%v", err)
	}
	agentCAPEM, err := os.ReadFile(agentCAFile)
	if err != nil || !bytes.Equal(agentCAPEM, controller.agentCA.CertificatePEM()) {
		t.Fatalf("agent CA file mismatch: err=%v", err)
	}
	if err := validateBootstrapCredentials(certificateFile, keyFile, time.Now()); err != nil {
		t.Fatalf("issued credentials are invalid: %v", err)
	}

	envBytes, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	envText := string(envBytes)
	for _, secret := range []string{"LATTICEVE_AGENT_ENROLLMENT_TOKEN", "one-time-token", "stale-secret"} {
		if strings.Contains(envText, secret) {
			t.Fatalf("environment file contains secret %q:\n%s", secret, envText)
		}
	}
	if !strings.Contains(envText, "# retained comment") || !strings.Contains(envText, "CUSTOM_SETTING=keep-me") {
		t.Fatalf("environment file did not preserve existing content:\n%s", envText)
	}
	env := parseEnvFile(envBytes).values
	expected := map[string]string{
		envControllerURL:     controller.server.URL,
		envControllerCAFile:  controllerCAFile,
		envAgentCAFile:       agentCAFile,
		envCertificateFile:   certificateFile,
		envKeyFile:           keyFile,
		envVersion:           "v1.2.3",
		envHeartbeatInterval: "20s",
		envStoragePools:      poolID + "=" + storagePath,
		"CUSTOM_SETTING":     "keep-me",
	}
	for key, want := range expected {
		if env[key] != want {
			t.Fatalf("env %s=%q, want %q\n%s", key, env[key], want, envText)
		}
	}
	if controller.caFetches.Load() != 1 || controller.enrolls.Load() != 1 {
		t.Fatalf("controller calls ca=%d enroll=%d, want 1/1", controller.caFetches.Load(), controller.enrolls.Load())
	}

	certificateBefore, _ := os.ReadFile(certificateFile)
	keyBefore, _ := os.ReadFile(keyFile)
	second := opts
	second.Token = ""
	second.StoragePools = ""
	second.HeartbeatInterval = 0
	if err := RunBootstrap(context.Background(), second); err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	if doctorCalls != 2 {
		t.Fatalf("doctor calls=%d, want 2", doctorCalls)
	}
	if controller.caFetches.Load() != 1 || controller.enrolls.Load() != 1 {
		t.Fatalf("idempotent rerun hit controller: ca=%d enroll=%d", controller.caFetches.Load(), controller.enrolls.Load())
	}
	certificateAfter, _ := os.ReadFile(certificateFile)
	keyAfter, _ := os.ReadFile(keyFile)
	if !bytes.Equal(certificateBefore, certificateAfter) || !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("idempotent rerun replaced existing credentials")
	}
	envAfter := parseEnvFile(mustReadFile(t, envFile)).values
	if envAfter[envStoragePools] != poolID+"="+storagePath || envAfter[envHeartbeatInterval] != "20s" || envAfter["CUSTOM_SETTING"] != "keep-me" {
		t.Fatalf("idempotent rerun changed environment values: %#v", envAfter)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newOfflineBootstrapFixture(t *testing.T) BootstrapOptions {
	t.Helper()
	dir := t.TempDir()
	controllerCA, _, _, _ := createTestCA(t)
	agentCA, _, _, _ := createTestCA(t)
	certPEM, keyPEM := issueTestAgentCredentials(t, agentCA, "00000000-0000-4000-8000-000000000031")
	pki := filepath.Join(dir, "pki")
	if err := os.MkdirAll(pki, 0700); err != nil {
		t.Fatal(err)
	}
	certificateFile := filepath.Join(pki, "agent.crt")
	keyFile := filepath.Join(pki, "agent.key")
	agentCAFile := filepath.Join(pki, "host-agent-ca.crt")
	if err := os.WriteFile(certificateFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentCAFile, agentCA.CertificatePEM(), 0644); err != nil {
		t.Fatal(err)
	}
	return BootstrapOptions{
		ControllerURL:    "https://controller.example:8443",
		ControllerCAPEM:  string(controllerCA.CertificatePEM()),
		ControllerCAFile: filepath.Join(pki, "controller-ca.crt"),
		AgentCAFile:      agentCAFile,
		CertificateFile:  certificateFile,
		KeyFile:          keyFile,
		EnvFile:          filepath.Join(dir, "agent.env"),
		Version:          "v0.1.0",
		SkipChecks:       true,
		SkipSystemd:      true,
		SkipService:      true,
	}
}

func TestRunBootstrapFailsWhenDoctorChecksFail(t *testing.T) {
	hostID := "00000000-0000-4000-8000-000000000041"
	controller := newTestControllerServer(t, "token", hostID)
	root := t.TempDir()
	opts := BootstrapOptions{
		ControllerURL:    controller.server.URL,
		Token:            "token",
		ControllerCAFile: filepath.Join(root, "pki", "controller-ca.crt"),
		AgentCAFile:      filepath.Join(root, "pki", "host-agent-ca.crt"),
		CertificateFile:  filepath.Join(root, "pki", "agent.crt"),
		KeyFile:          filepath.Join(root, "pki", "agent.key"),
		EnvFile:          filepath.Join(root, "agent.env"),
		Version:          "v0.1.0",
		SkipSystemd:      true,
		SkipService:      true,
		RunDoctor: func(context.Context, DoctorOptions) []DoctorCheck {
			return []DoctorCheck{
				{ID: "kvm", Status: DoctorStatusFail, Detail: "no /dev/kvm"},
				{ID: "storage", Status: DoctorStatusWarn, Detail: "storage warning"},
			}
		},
		Stdout: io.Discard,
	}
	err := RunBootstrap(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "kvm") || !strings.Contains(err.Error(), "no /dev/kvm") {
		t.Fatalf("expected doctor failure error, got %v", err)
	}
	if controller.caFetches.Load() != 0 || controller.enrolls.Load() != 0 {
		t.Fatalf("bootstrap contacted controller after doctor failure: ca=%d enroll=%d", controller.caFetches.Load(), controller.enrolls.Load())
	}
	if _, statErr := os.Stat(opts.EnvFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("environment file written after doctor failure: %v", statErr)
	}
}

func TestRunBootstrapReportsDoctorWarningsAndContinues(t *testing.T) {
	opts := newOfflineBootstrapFixture(t)
	opts.SkipChecks = false
	var stdout bytes.Buffer
	opts.Stdout = &stdout
	opts.RunDoctor = func(context.Context, DoctorOptions) []DoctorCheck {
		return []DoctorCheck{
			{ID: "storage", Status: DoctorStatusWarn, Detail: "storage is tight"},
			{ID: "kvm", Status: DoctorStatusOK, Detail: "ok"},
		}
	}
	if err := RunBootstrap(context.Background(), opts); err != nil {
		t.Fatalf("bootstrap with warning should succeed: %v", err)
	}
	if !strings.Contains(stdout.String(), "warning: storage: storage is tight") {
		t.Fatalf("doctor warning not reported: %q", stdout.String())
	}
}

func TestRunBootstrapRejectsHalfCredentials(t *testing.T) {
	opts := newOfflineBootstrapFixture(t)
	if err := os.Remove(opts.CertificateFile); err != nil {
		t.Fatal(err)
	}
	err := RunBootstrap(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "both exist or both be absent") {
		t.Fatalf("expected half-credential rejection, got %v", err)
	}
}

func TestRunBootstrapReusesExistingControllerCAFile(t *testing.T) {
	opts := newOfflineBootstrapFixture(t)
	controllerCAPEM := opts.ControllerCAPEM
	opts.ControllerCAPEM = ""
	if err := os.WriteFile(opts.ControllerCAFile, []byte(controllerCAPEM), 0644); err != nil {
		t.Fatal(err)
	}
	opts.ControllerURL = "https://unreachable.invalid:8443"
	if err := RunBootstrap(context.Background(), opts); err != nil {
		t.Fatalf("offline bootstrap with existing controller CA: %v", err)
	}
	if got := parseEnvFile(mustReadFile(t, opts.EnvFile)).values; got[envControllerCAFile] != opts.ControllerCAFile {
		t.Fatalf("env controller CA=%q, want %q", got[envControllerCAFile], opts.ControllerCAFile)
	}
}

func TestRunBootstrapMergesExistingEnvironmentAndStoragePools(t *testing.T) {
	opts := newOfflineBootstrapFixture(t)
	root := filepath.Dir(opts.EnvFile)
	poolA := "00000000-0000-4000-8000-000000000051"
	poolB := "00000000-0000-4000-8000-000000000052"
	oldDirA := filepath.Join(root, "pools", "old-a")
	overrideDirA := filepath.Join(root, "pools", "override-a")
	newDirB := filepath.Join(root, "pools", "new-b")
	existingEnv := strings.Join([]string{
		"CUSTOM_KEY=preserved",
		"# keep this comment",
		"LATTICEVE_AGENT_ENROLLMENT_TOKEN=old-secret",
		"LATTICEVE_AGENT_STORAGE_POOLS=" + poolA + "=" + oldDirA,
		"LATTICEVE_FIRECRACKER_KERNEL=/old/kernel",
		"LATTICEVE_AGENT_HEARTBEAT_INTERVAL=45s",
		"",
	}, "\n")
	if err := os.WriteFile(opts.EnvFile, []byte(existingEnv), 0600); err != nil {
		t.Fatal(err)
	}
	opts.StoragePools = poolB + "=" + newDirB + "," + poolA + "=" + overrideDirA
	var doctorOpts DoctorOptions
	opts.SkipChecks = false
	opts.RunDoctor = func(_ context.Context, options DoctorOptions) []DoctorCheck {
		doctorOpts = options
		return []DoctorCheck{{ID: "os.platform", Status: DoctorStatusOK, Detail: "ok"}}
	}
	if err := RunBootstrap(context.Background(), opts); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	wantPools := poolA + "=" + overrideDirA + "," + poolB + "=" + newDirB
	if doctorOpts.StoragePools != wantPools {
		t.Fatalf("doctor storage pools=%q, want %q", doctorOpts.StoragePools, wantPools)
	}
	if doctorOpts.FirecrackerKernel != "/old/kernel" {
		t.Fatalf("doctor firecracker kernel=%q, want preserved value", doctorOpts.FirecrackerKernel)
	}
	for _, directory := range []string{overrideDirA, newDirB} {
		info, err := os.Stat(directory)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0711 {
			t.Fatalf("storage dir %s: info=%v err=%v", directory, info, err)
		}
	}
	envBytes := mustReadFile(t, opts.EnvFile)
	envText := string(envBytes)
	if strings.Contains(envText, "LATTICEVE_AGENT_ENROLLMENT_TOKEN") || strings.Contains(envText, "old-secret") {
		t.Fatalf("environment file retained enrollment token:\n%s", envText)
	}
	if !strings.Contains(envText, "# keep this comment") {
		t.Fatalf("comment was not preserved:\n%s", envText)
	}
	env := parseEnvFile(envBytes).values
	if env["CUSTOM_KEY"] != "preserved" {
		t.Fatalf("unknown key not preserved: %#v", env)
	}
	if env[envStoragePools] != wantPools {
		t.Fatalf("env storage pools=%q, want %q", env[envStoragePools], wantPools)
	}
	if env[envFirecrackerKernel] != "/old/kernel" {
		t.Fatalf("firecracker kernel=%q, want preserved", env[envFirecrackerKernel])
	}
	if env[envHeartbeatInterval] != "45s" {
		t.Fatalf("heartbeat=%q, want preserved 45s", env[envHeartbeatInterval])
	}
}

func TestRunBootstrapConfiguresOVNAndSystemd(t *testing.T) {
	lookPathSystemctl := func(name string) (string, error) {
		if name == "systemctl" {
			return "/usr/bin/systemctl", nil
		}
		return "", errors.New("not found")
	}
	t.Run("command order", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.SkipSystemd = false
		opts.SkipService = false
		opts.OVNBridgeMapping = "physnet1:br-ex"
		opts.LookPath = lookPathSystemctl
		var commands [][]string
		opts.RunCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
			commands = append(commands, append([]string{name}, args...))
			return nil, nil
		}
		if err := RunBootstrap(context.Background(), opts); err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
		want := [][]string{
			{"ovs-vsctl", "set", "Open_vSwitch", ".", "external_ids:ovn-bridge-mappings=physnet1:br-ex"},
			{"systemctl", "daemon-reload"},
			{"systemctl", "enable", "--now", "latticeve-agent.service"},
		}
		if !reflect.DeepEqual(commands, want) {
			t.Fatalf("commands=%#v, want %#v", commands, want)
		}
	})
	t.Run("skip service", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.SkipSystemd = false
		opts.SkipService = true
		opts.LookPath = lookPathSystemctl
		var commands [][]string
		opts.RunCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
			commands = append(commands, append([]string{name}, args...))
			return nil, nil
		}
		if err := RunBootstrap(context.Background(), opts); err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
		want := [][]string{{"systemctl", "daemon-reload"}}
		if !reflect.DeepEqual(commands, want) {
			t.Fatalf("commands=%#v, want %#v", commands, want)
		}
	})
	t.Run("skip systemd", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.SkipSystemd = true
		opts.SkipService = false
		opts.RunCommand = func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("unexpected command when systemd skipped")
			return nil, nil
		}
		opts.LookPath = func(string) (string, error) {
			t.Fatal("unexpected lookpath when systemd skipped")
			return "", nil
		}
		if err := RunBootstrap(context.Background(), opts); err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
	})
	t.Run("daemon-reload failure warns", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.SkipSystemd = false
		opts.LookPath = lookPathSystemctl
		var stdout bytes.Buffer
		opts.Stdout = &stdout
		systemctlCalls := 0
		opts.RunCommand = func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name == "systemctl" {
				systemctlCalls++
				return nil, errors.New("systemd offline")
			}
			return nil, nil
		}
		if err := RunBootstrap(context.Background(), opts); err != nil {
			t.Fatalf("bootstrap should warn not fail: %v", err)
		}
		if systemctlCalls != 1 {
			t.Fatalf("systemctl calls=%d, want 1", systemctlCalls)
		}
		if !strings.Contains(stdout.String(), "warning: systemctl daemon-reload failed") {
			t.Fatalf("missing warning: %q", stdout.String())
		}
	})
	t.Run("enable failure warns", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.SkipSystemd = false
		opts.SkipService = false
		opts.LookPath = lookPathSystemctl
		var stdout bytes.Buffer
		opts.Stdout = &stdout
		opts.RunCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "enable" {
				return nil, errors.New("unit not found")
			}
			return nil, nil
		}
		if err := RunBootstrap(context.Background(), opts); err != nil {
			t.Fatalf("bootstrap should warn not fail: %v", err)
		}
		if !strings.Contains(stdout.String(), "warning: could not enable/start latticeve-agent.service") {
			t.Fatalf("missing warning: %q", stdout.String())
		}
	})
	t.Run("missing systemctl warns", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.SkipSystemd = false
		opts.LookPath = func(string) (string, error) { return "", errors.New("not found") }
		var stdout bytes.Buffer
		opts.Stdout = &stdout
		opts.RunCommand = func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("unexpected command without systemctl")
			return nil, nil
		}
		if err := RunBootstrap(context.Background(), opts); err != nil {
			t.Fatalf("bootstrap should warn not fail: %v", err)
		}
		if !strings.Contains(stdout.String(), "warning: systemctl is not available") {
			t.Fatalf("missing warning: %q", stdout.String())
		}
	})
}

func TestRunBootstrapRejectsInvalidInputs(t *testing.T) {
	t.Run("invalid controller URL", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.ControllerURL = "http://controller.example"
		if err := RunBootstrap(context.Background(), opts); err == nil {
			t.Fatal("accepted non-HTTPS controller URL")
		}
	})
	t.Run("missing version", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.Version = " "
		if err := RunBootstrap(context.Background(), opts); err == nil {
			t.Fatal("accepted empty version")
		}
	})
	t.Run("invalid heartbeat interval", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.HeartbeatInterval = 2 * time.Second
		if err := RunBootstrap(context.Background(), opts); err == nil {
			t.Fatal("accepted heartbeat below 5s")
		}
	})
	t.Run("invalid storage pools", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.StoragePools = "not-a-pool"
		if err := RunBootstrap(context.Background(), opts); err == nil {
			t.Fatal("accepted invalid storage pool mapping")
		}
	})
	t.Run("token required without credentials", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		if err := os.Remove(opts.CertificateFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(opts.KeyFile); err != nil {
			t.Fatal(err)
		}
		opts.Token = ""
		if err := RunBootstrap(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "token") {
			t.Fatalf("expected token error, got %v", err)
		}
	})
	t.Run("same certificate and key path", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.KeyFile = opts.CertificateFile
		if err := RunBootstrap(context.Background(), opts); err == nil {
			t.Fatal("accepted identical certificate and key paths")
		}
	})
	t.Run("missing agent CA file on reuse", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		if err := os.Remove(opts.AgentCAFile); err != nil {
			t.Fatal(err)
		}
		if err := RunBootstrap(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "agent CA file") {
			t.Fatalf("expected missing agent CA error, got %v", err)
		}
	})
	t.Run("expired existing credentials", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		opts.Now = func() time.Time { return time.Now().Add(365 * 24 * time.Hour) }
		if err := RunBootstrap(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "not currently valid") {
			t.Fatalf("expected expired credentials error, got %v", err)
		}
	})
	t.Run("mismatched existing credentials", func(t *testing.T) {
		opts := newOfflineBootstrapFixture(t)
		_, otherKey := issueTestAgentCredentials(t, mustTestCA(t), "00000000-0000-4000-8000-000000000099")
		if err := os.WriteFile(opts.KeyFile, otherKey, 0600); err != nil {
			t.Fatal(err)
		}
		if err := RunBootstrap(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "certificate/key pair is invalid") {
			t.Fatalf("expected invalid credential pair error, got %v", err)
		}
	})
}

func mustTestCA(t *testing.T) *CertificateAuthority {
	t.Helper()
	ca, _, _, _ := createTestCA(t)
	return ca
}

func TestMergeStoragePools(t *testing.T) {
	cases := []struct {
		existing  string
		additions string
		want      string
	}{
		{"", "", ""},
		{"a=/p1", "", "a=/p1"},
		{"", "b=/p2", "b=/p2"},
		{"a=/p1", "a=/p2", "a=/p2"},
		{"A=/p1", "a=/p2", "a=/p2"},
		{"a=/p1,b=/p2", "c=/p3", "a=/p1,b=/p2,c=/p3"},
		{"a=/p1", "b=/p2,a=/p3", "a=/p3,b=/p2"},
	}
	for _, tc := range cases {
		if got := MergeStoragePools(tc.existing, tc.additions); got != tc.want {
			t.Fatalf("MergeStoragePools(%q, %q)=%q, want %q", tc.existing, tc.additions, got, tc.want)
		}
	}
}

func ExampleMergeStoragePools() {
	fmt.Println(MergeStoragePools("a=/p1", "b=/p2,a=/p3"))
	// Output: a=/p3,b=/p2
}

func TestResolveBootstrapControllerCAVerifiesPin(t *testing.T) {
	ca, _, _, _ := createTestCA(t)
	var wrongFP [32]byte
	wrongFP[0] = 0xAA

	pemBytes := ca.CertificatePEM()
	caFile := filepath.Join(t.TempDir(), "controller-ca.crt")
	if _, _, _, err := resolveBootstrapControllerCA(context.Background(), "https://example.invalid", BootstrapOptions{
		ControllerCAPEM:  string(pemBytes),
		ControllerCAFile: caFile,
	}, wrongFP, true); err == nil {
		t.Fatal("expected inline PEM with mismatched fingerprint pin to fail")
	}
	if _, err := os.Stat(caFile); !os.IsNotExist(err) {
		t.Fatalf("mismatched inline CA PEM must not be written to disk, stat err=%v", err)
	}
	if err := os.WriteFile(caFile, pemBytes, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := resolveBootstrapControllerCA(context.Background(), "https://example.invalid", BootstrapOptions{
		ControllerCAFile: caFile,
	}, wrongFP, true); err == nil {
		t.Fatal("expected existing CA file with mismatched fingerprint pin to fail")
	}
	certs, err := parseCertificatePEMCerts(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	rightFP := sha256.Sum256(certs[0].Raw)
	if _, _, _, err := resolveBootstrapControllerCA(context.Background(), "https://example.invalid", BootstrapOptions{
		ControllerCAFile: caFile,
	}, rightFP, true); err != nil {
		t.Fatalf("expected matching fingerprint pin to succeed, got %v", err)
	}
}
