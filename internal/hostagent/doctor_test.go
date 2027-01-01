package hostagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func issueTestAgentCredentials(t *testing.T, ca *CertificateAuthority, hostID string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "latticeve-host-agent"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue(hostID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return issued.PEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

type doctorTestFixture struct {
	opts        DoctorOptions
	dir         string
	storagePath string
	poolID      string
	agentCA     *CertificateAuthority
	hostID      string
}

func newDoctorTestFixture(t *testing.T) *doctorTestFixture {
	t.Helper()
	dir := t.TempDir()
	controllerCA, _, _, _ := createTestCA(t)
	agentCA, _, _, _ := createTestCA(t)
	controllerCAFile := filepath.Join(dir, "controller-ca.crt")
	if err := os.WriteFile(controllerCAFile, controllerCA.CertificatePEM(), 0600); err != nil {
		t.Fatal(err)
	}
	agentCAFile := filepath.Join(dir, "agent-ca.crt")
	if err := os.WriteFile(agentCAFile, agentCA.CertificatePEM(), 0600); err != nil {
		t.Fatal(err)
	}
	hostID := "00000000-0000-4000-8000-000000000001"
	certPEM, keyPEM := issueTestAgentCredentials(t, agentCA, hostID)
	certFile := filepath.Join(dir, "agent.crt")
	keyFile := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	kernelFile := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(kernelFile, []byte("kernel"), 0644); err != nil {
		t.Fatal(err)
	}
	firecrackerBin := filepath.Join(dir, "firecracker")
	if err := os.WriteFile(firecrackerBin, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	jailer := filepath.Join(dir, "jailer")
	if err := os.WriteFile(jailer, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	storagePath := filepath.Join(dir, "storage")
	if err := os.MkdirAll(storagePath, 0711); err != nil {
		t.Fatal(err)
	}
	poolID := "00000000-0000-4000-8000-000000000002"
	genericPath := func(name string) (string, error) {
		switch name {
		case "qemu-img", "ovs-vsctl", "systemctl", "systemd-run", "ovn-controller", "xorriso":
			return "/usr/bin/" + name, nil
		default:
			return "", errors.New("not found")
		}
	}
	runCommand := func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "virsh":
			if len(args) == 3 && args[0] == "-c" && args[1] == "qemu:///system" && args[2] == "version" {
				return []byte("virsh 10.0.0"), nil
			}
		case "ovs-vsctl":
			if len(args) == 2 && args[0] == "br-exists" && args[1] == "br-int" {
				return nil, nil
			}
		case "systemctl":
			if len(args) == 3 && args[0] == "is-active" && args[1] == "--quiet" && args[2] == "ovn-controller" {
				return nil, nil
			}
		}
		return nil, fmt.Errorf("unexpected command %s %v", name, args)
	}
	return &doctorTestFixture{
		dir:         dir,
		storagePath: storagePath,
		poolID:      poolID,
		agentCA:     agentCA,
		hostID:      hostID,
		opts: DoctorOptions{
			StoragePools:      poolID + "=" + storagePath,
			FirecrackerKernel: kernelFile,
			FirecrackerBin:    firecrackerBin,
			FirecrackerJailer: jailer,
			ControllerURL:     "https://controller.example:8443",
			ControllerCAFile:  controllerCAFile,
			AgentCAFile:       agentCAFile,
			CertificateFile:   certFile,
			KeyFile:           keyFile,
			GOOS:              "linux",
			GOARCH:            "amd64",
			LookPath:          genericPath,
			RunCommand:        runCommand,
			KVMProbe:          func() error { return nil },
			IOMMUProbe:        func() bool { return true },
		},
	}
}

func checksByID(checks []DoctorCheck) map[string]DoctorCheck {
	result := make(map[string]DoctorCheck, len(checks))
	for _, check := range checks {
		result[check.ID] = check
	}
	return result
}

func requireDoctorCheck(t *testing.T, checks []DoctorCheck, id string, status DoctorStatus) DoctorCheck {
	t.Helper()
	byID := checksByID(checks)
	check, ok := byID[id]
	if !ok {
		t.Fatalf("missing doctor check %q in %#v", id, checks)
	}
	if check.Status != status {
		t.Fatalf("doctor check %q status=%q detail=%q, want %q", id, check.Status, check.Detail, status)
	}
	return check
}

func failingDoctorCommand(failName string, original func(context.Context, string, ...string) ([]byte, error)) func(context.Context, string, ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == failName {
			return nil, errors.New("command failed")
		}
		return original(ctx, name, args...)
	}
}

func failingDoctorLookPath(failNames []string, original func(string) (string, error)) func(string) (string, error) {
	fail := make(map[string]struct{}, len(failNames))
	for _, name := range failNames {
		fail[name] = struct{}{}
	}
	return func(name string) (string, error) {
		if _, ok := fail[name]; ok {
			return "", errors.New("not found")
		}
		return original(name)
	}
}

func TestRunDoctorReportsAllHealthyChecks(t *testing.T) {
	fixture := newDoctorTestFixture(t)
	checks := RunDoctor(context.Background(), fixture.opts)
	if len(checks) == 0 {
		t.Fatal("no doctor checks returned")
	}
	seen := make(map[string]bool, len(checks))
	for _, check := range checks {
		if seen[check.ID] {
			t.Fatalf("duplicate doctor check ID %q", check.ID)
		}
		seen[check.ID] = true
		if check.Status != DoctorStatusOK {
			t.Fatalf("check %q was not ok: %#v", check.ID, check)
		}
		if strings.TrimSpace(check.Detail) == "" {
			t.Fatalf("check %q has empty detail", check.ID)
		}
	}
	for _, id := range []string{
		"os.platform", "kvm", "libvirt",
		"binary.qemu-img", "binary.ovs-vsctl", "binary.systemctl", "binary.systemd-run", "binary.ovn-controller", "binary.iso-tool",
		"ovn.br-int", "ovn.ovn-controller",
		"firecracker.kernel", "firecracker.bin", "firecracker.jailer",
		"storage." + fixture.poolID,
		"controller.config",
	} {
		if _, ok := seen[id]; !ok {
			t.Fatalf("missing expected doctor check %q", id)
		}
	}
}

func TestRunDoctorReportsIndividualFailures(t *testing.T) {
	cases := []struct {
		name    string
		checkID string
		mutate  func(t *testing.T, fixture *doctorTestFixture)
	}{
		{
			name:    "unsupported OS",
			checkID: "os.platform",
			mutate:  func(_ *testing.T, f *doctorTestFixture) { f.opts.GOOS = "darwin" },
		},
		{
			name:    "unsupported architecture",
			checkID: "os.platform",
			mutate:  func(_ *testing.T, f *doctorTestFixture) { f.opts.GOARCH = "riscv64" },
		},
		{
			name:    "KVM inaccessible",
			checkID: "kvm",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.KVMProbe = func() error { return errors.New("permission denied") }
			},
		},
		{
			name:    "libvirtd unreachable",
			checkID: "libvirt",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.RunCommand = failingDoctorCommand("virsh", f.opts.RunCommand)
			},
		},
		{
			name:    "qemu-img missing",
			checkID: "binary.qemu-img",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.LookPath = failingDoctorLookPath([]string{"qemu-img"}, f.opts.LookPath)
			},
		},
		{
			name:    "ISO tooling missing",
			checkID: "binary.iso-tool",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.LookPath = failingDoctorLookPath([]string{"xorriso", "genisoimage", "mkisofs"}, f.opts.LookPath)
			},
		},
		{
			name:    "OVS bridge missing",
			checkID: "ovn.br-int",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.RunCommand = failingDoctorCommand("ovs-vsctl", f.opts.RunCommand)
			},
		},
		{
			name:    "ovn-controller inactive",
			checkID: "ovn.ovn-controller",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.RunCommand = failingDoctorCommand("systemctl", f.opts.RunCommand)
			},
		},
		{
			name:    "Firecracker kernel missing",
			checkID: "firecracker.kernel",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.FirecrackerKernel = filepath.Join(f.dir, "missing-vmlinux")
			},
		},
		{
			name:    "Firecracker kernel empty",
			checkID: "firecracker.kernel",
			mutate: func(t *testing.T, f *doctorTestFixture) {
				empty := filepath.Join(f.dir, "empty-vmlinux")
				if err := os.WriteFile(empty, nil, 0644); err != nil {
					t.Fatal(err)
				}
				f.opts.FirecrackerKernel = empty
			},
		},
		{
			name:    "Firecracker binary not executable",
			checkID: "firecracker.bin",
			mutate: func(t *testing.T, f *doctorTestFixture) {
				bin := filepath.Join(f.dir, "firecracker-noexec")
				if err := os.WriteFile(bin, []byte("bin"), 0644); err != nil {
					t.Fatal(err)
				}
				f.opts.FirecrackerBin = bin
			},
		},
		{
			name:    "Firecracker binary missing from PATH",
			checkID: "firecracker.bin",
			mutate:  func(_ *testing.T, f *doctorTestFixture) { f.opts.FirecrackerBin = "" },
		},
		{
			name:    "Firecracker jailer not executable",
			checkID: "firecracker.jailer",
			mutate: func(t *testing.T, f *doctorTestFixture) {
				jailer := filepath.Join(f.dir, "jailer-noexec")
				if err := os.WriteFile(jailer, []byte("bin"), 0644); err != nil {
					t.Fatal(err)
				}
				f.opts.FirecrackerJailer = jailer
			},
		},
		{
			name:    "storage path is a file",
			checkID: "storage." + "00000000-0000-4000-8000-000000000002",
			mutate: func(t *testing.T, f *doctorTestFixture) {
				file := filepath.Join(f.dir, "not-a-dir")
				if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
				f.opts.StoragePools = f.poolID + "=" + file
			},
		},
		{
			name:    "storage path not writable",
			checkID: "storage." + "00000000-0000-4000-8000-000000000002",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.WriteProbe = func(string) error { return errors.New("read-only filesystem") }
			},
		},
		{
			name:    "storage configuration invalid",
			checkID: "storage.config",
			mutate:  func(_ *testing.T, f *doctorTestFixture) { f.opts.StoragePools = "not-a-mapping" },
		},
		{
			name:    "controller URL invalid",
			checkID: "controller.config",
			mutate:  func(_ *testing.T, f *doctorTestFixture) { f.opts.ControllerURL = "http://controller.example" },
		},
		{
			name:    "controller CA missing",
			checkID: "controller.config",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.ControllerCAFile = filepath.Join(f.dir, "missing-controller-ca.crt")
			},
		},
		{
			name:    "controller CA invalid",
			checkID: "controller.config",
			mutate: func(t *testing.T, f *doctorTestFixture) {
				path := filepath.Join(f.dir, "bad-controller-ca.crt")
				if err := os.WriteFile(path, []byte("not pem"), 0600); err != nil {
					t.Fatal(err)
				}
				f.opts.ControllerCAFile = path
			},
		},
		{
			name:    "agent CA invalid",
			checkID: "controller.config",
			mutate: func(t *testing.T, f *doctorTestFixture) {
				path := filepath.Join(f.dir, "bad-agent-ca.crt")
				if err := os.WriteFile(path, []byte("not pem"), 0600); err != nil {
					t.Fatal(err)
				}
				f.opts.AgentCAFile = path
			},
		},
		{
			name:    "certificate missing",
			checkID: "controller.config",
			mutate: func(_ *testing.T, f *doctorTestFixture) {
				f.opts.CertificateFile = filepath.Join(f.dir, "missing.crt")
			},
		},
		{
			name:    "certificate and key mismatch",
			checkID: "controller.config",
			mutate: func(t *testing.T, f *doctorTestFixture) {
				_, otherKey := issueTestAgentCredentials(t, f.agentCA, "00000000-0000-4000-8000-000000000099")
				path := filepath.Join(f.dir, "other.key")
				if err := os.WriteFile(path, otherKey, 0600); err != nil {
					t.Fatal(err)
				}
				f.opts.KeyFile = path
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newDoctorTestFixture(t)
			tc.mutate(t, fixture)
			checks := RunDoctor(context.Background(), fixture.opts)
			requireDoctorCheck(t, checks, tc.checkID, DoctorStatusFail)
		})
	}
}

func TestRunDoctorSkipsOptionalChecks(t *testing.T) {
	t.Run("empty firecracker kernel skips firecracker checks", func(t *testing.T) {
		fixture := newDoctorTestFixture(t)
		fixture.opts.FirecrackerKernel = ""
		checks := RunDoctor(context.Background(), fixture.opts)
		for _, check := range checks {
			if strings.HasPrefix(check.ID, "firecracker.") {
				t.Fatalf("unexpected firecracker check with no kernel configured: %#v", check)
			}
		}
	})
	t.Run("SkipFirecracker", func(t *testing.T) {
		fixture := newDoctorTestFixture(t)
		fixture.opts.SkipFirecracker = true
		checks := RunDoctor(context.Background(), fixture.opts)
		for _, check := range checks {
			if strings.HasPrefix(check.ID, "firecracker.") {
				t.Fatalf("unexpected firecracker check when skipped: %#v", check)
			}
		}
	})
	t.Run("SkipStorage", func(t *testing.T) {
		fixture := newDoctorTestFixture(t)
		fixture.opts.SkipStorage = true
		checks := RunDoctor(context.Background(), fixture.opts)
		for _, check := range checks {
			if strings.HasPrefix(check.ID, "storage.") {
				t.Fatalf("unexpected storage check when skipped: %#v", check)
			}
		}
	})
	t.Run("no controller URL skips controller check", func(t *testing.T) {
		fixture := newDoctorTestFixture(t)
		fixture.opts.ControllerURL = ""
		checks := RunDoctor(context.Background(), fixture.opts)
		for _, check := range checks {
			if check.ID == "controller.config" {
				t.Fatalf("unexpected controller check with no URL configured: %#v", check)
			}
		}
	})
}

func TestDoctorStatusValues(t *testing.T) {
	if DoctorStatusOK != "ok" || DoctorStatusWarn != "warn" || DoctorStatusFail != "fail" {
		t.Fatalf("unexpected status values: %q %q %q", DoctorStatusOK, DoctorStatusWarn, DoctorStatusFail)
	}
}
