package hostagent

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	envControllerURL         = "LATTICEVE_CONTROLLER_URL"
	envControllerCAFile      = "LATTICEVE_CONTROLLER_CA_FILE"
	envAgentCAFile           = "LATTICEVE_AGENT_CA_CERT_FILE"
	envCertificateFile       = "LATTICEVE_AGENT_CERT_FILE"
	envKeyFile               = "LATTICEVE_AGENT_KEY_FILE"
	envVersion               = "LATTICEVE_AGENT_VERSION"
	envHeartbeatInterval     = "LATTICEVE_AGENT_HEARTBEAT_INTERVAL"
	envStoragePools          = "LATTICEVE_AGENT_STORAGE_POOLS"
	envFirecrackerKernel     = "LATTICEVE_FIRECRACKER_KERNEL"
	envFirecrackerBin        = "LATTICEVE_FIRECRACKER_BIN"
	envFirecrackerJailer     = "LATTICEVE_FIRECRACKER_JAILER_BIN"
	envFirecrackerChrootBase = "LATTICEVE_FIRECRACKER_CHROOT_BASE"
	envEnrollmentToken       = "LATTICEVE_AGENT_ENROLLMENT_TOKEN"
)

var managedEnvKeys = []string{
	envControllerURL,
	envControllerCAFile,
	envAgentCAFile,
	envCertificateFile,
	envKeyFile,
	envVersion,
	envHeartbeatInterval,
	envStoragePools,
	envFirecrackerKernel,
	envFirecrackerBin,
	envFirecrackerJailer,
	envFirecrackerChrootBase,
}

var managedEnvKeySet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(managedEnvKeys))
	for _, key := range managedEnvKeys {
		set[key] = struct{}{}
	}
	return set
}()

// BootstrapOptions configures pull-based host onboarding. Paths are written
// with restrictive permissions and the enrollment token is never persisted.
type BootstrapOptions struct {
	ControllerURL           string
	Token                   string
	ControllerCAPEM         string
	ControllerCAFile        string
	ControllerCAFingerprint string
	AgentCAPEM              string
	AgentCAFile             string
	CertificateFile         string
	KeyFile                 string
	EnvFile                 string
	StoragePools            string
	Version                 string
	HeartbeatInterval       time.Duration
	FirecrackerKernel       string
	FirecrackerBin          string
	FirecrackerJailer       string
	FirecrackerChrootBase   string
	OVNBridgeMapping        string
	SkipChecks              bool
	SkipSystemd             bool
	SkipService             bool

	RunDoctor          func(context.Context, DoctorOptions) []DoctorCheck
	RunCommand         func(context.Context, string, ...string) ([]byte, error)
	LookPath           func(string) (string, error)
	Now                func() time.Time
	Stdout             io.Writer
	SystemCABundleFile string
}

// RunBootstrap performs idempotent pull-based host onboarding: it validates
// inputs, prepares directories, runs doctor checks, resolves controller trust,
// enrolls or reuses credentials, merges the agent environment file, optionally
// configures OVN bridge mappings, and enables the systemd service.
func RunBootstrap(ctx context.Context, opts BootstrapOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = io.Discard
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	runCommand := opts.RunCommand
	if runCommand == nil {
		runCommand = defaultRunCommand
	}

	base, err := parseControllerBaseURL(strings.TrimSpace(opts.ControllerURL))
	if err != nil {
		return fmt.Errorf("controller URL is invalid: %w", err)
	}
	if err := validateBootstrapPath("environment file", opts.EnvFile, true); err != nil {
		return err
	}
	if err := validateBootstrapPath("certificate file", opts.CertificateFile, true); err != nil {
		return err
	}
	if err := validateBootstrapPath("key file", opts.KeyFile, true); err != nil {
		return err
	}
	if filepath.Clean(opts.CertificateFile) == filepath.Clean(opts.KeyFile) {
		return errors.New("certificate and key files must be different paths")
	}
	if err := validateBootstrapPath("agent CA file", opts.AgentCAFile, true); err != nil {
		return err
	}
	if err := validateBootstrapPath("controller CA file", opts.ControllerCAFile, false); err != nil {
		return err
	}
	version := strings.TrimSpace(opts.Version)
	if !validHeartbeatText(version, true) {
		return errors.New("agent version is required and must be a short single-line value")
	}
	if err := validateBootstrapText("OVN bridge mapping", opts.OVNBridgeMapping); err != nil {
		return err
	}
	var fingerprint [32]byte
	hasFingerprint := false
	if raw := strings.TrimSpace(opts.ControllerCAFingerprint); raw != "" {
		parsed, err := parseSHA256Fingerprint(raw)
		if err != nil {
			return fmt.Errorf("controller CA fingerprint: %w", err)
		}
		fingerprint = parsed
		hasFingerprint = true
	}

	existingBytes, err := readExistingBootstrapFile(opts.EnvFile)
	if err != nil {
		return fmt.Errorf("read existing environment file: %w", err)
	}
	existing := parseEnvFile(existingBytes)

	storagePoolsRaw := MergeStoragePools(existing.values[envStoragePools], opts.StoragePools)
	if err := validateBootstrapText("storage pools", storagePoolsRaw); err != nil {
		return err
	}
	pools, err := ParseStoragePools(storagePoolsRaw)
	if err != nil {
		return fmt.Errorf("storage pools: %w", err)
	}
	heartbeat, err := resolveBootstrapHeartbeat(opts.HeartbeatInterval, existing.values[envHeartbeatInterval])
	if err != nil {
		return err
	}
	firecrackerKernel := bootstrapEffectiveValue(opts.FirecrackerKernel, existing.values[envFirecrackerKernel])
	firecrackerBin := bootstrapEffectiveValue(opts.FirecrackerBin, existing.values[envFirecrackerBin])
	firecrackerJailer := bootstrapEffectiveValue(opts.FirecrackerJailer, existing.values[envFirecrackerJailer])
	firecrackerChrootBase := bootstrapEffectiveValue(opts.FirecrackerChrootBase, existing.values[envFirecrackerChrootBase])
	for name, value := range map[string]string{
		"Firecracker kernel":      firecrackerKernel,
		"Firecracker binary":      firecrackerBin,
		"Firecracker jailer":      firecrackerJailer,
		"Firecracker chroot base": firecrackerChrootBase,
	} {
		if err := validateBootstrapText(name, value); err != nil {
			return err
		}
	}

	certificateExists, err := bootstrapPathExists(opts.CertificateFile)
	if err != nil {
		return fmt.Errorf("inspect certificate file: %w", err)
	}
	keyExists, err := bootstrapPathExists(opts.KeyFile)
	if err != nil {
		return fmt.Errorf("inspect key file: %w", err)
	}
	if certificateExists != keyExists {
		return errors.New("host agent certificate and key must both exist or both be absent")
	}
	reuseCredentials := certificateExists && keyExists
	if !reuseCredentials && (strings.TrimSpace(opts.Token) == "" || len(opts.Token) > 256) {
		return errors.New("enrollment token is required when host agent credentials are not present")
	}

	directories := []string{
		filepath.Dir(opts.EnvFile),
		filepath.Dir(opts.CertificateFile),
		filepath.Dir(opts.KeyFile),
		filepath.Dir(opts.AgentCAFile),
	}
	if opts.ControllerCAFile != "" {
		directories = append(directories, filepath.Dir(opts.ControllerCAFile))
	}
	for _, directory := range directories {
		if err := ensureBootstrapDirectory(directory); err != nil {
			return fmt.Errorf("prepare directory %s: %w", directory, err)
		}
	}
	for _, pool := range pools {
		if err := ensureDirAllMode(pool.LocalPath, 0o711); err != nil {
			return fmt.Errorf("create storage pool directory %s: %w", pool.LocalPath, err)
		}
	}

	if !opts.SkipChecks {
		doctorOpts := DoctorOptions{
			StoragePools:      storagePoolsRaw,
			FirecrackerKernel: firecrackerKernel,
			FirecrackerBin:    firecrackerBin,
			FirecrackerJailer: firecrackerJailer,
			LookPath:          opts.LookPath,
			RunCommand:        opts.RunCommand,
		}
		runDoctor := opts.RunDoctor
		if runDoctor == nil {
			runDoctor = RunDoctor
		}
		checks := runDoctor(ctx, doctorOpts)
		failed := make([]string, 0)
		for _, check := range checks {
			switch check.Status {
			case DoctorStatusFail:
				failed = append(failed, fmt.Sprintf("%s: %s", check.ID, check.Detail))
			case DoctorStatusWarn:
				warnf(stdout, "%s: %s", check.ID, check.Detail)
			}
		}
		if len(failed) > 0 {
			return fmt.Errorf("host doctor checks failed: %s", strings.Join(failed, "; "))
		}
	}

	controllerCAPath, controllerRoots, fetchedAgentCAPEM, err := resolveBootstrapControllerCA(ctx, base, opts, fingerprint, hasFingerprint)
	if err != nil {
		return err
	}

	var agentCAPEMToWrite []byte
	if reuseCredentials {
		if err := validateBootstrapCredentials(opts.CertificateFile, opts.KeyFile, now()); err != nil {
			return err
		}
		if inline := strings.TrimSpace(opts.AgentCAPEM); inline != "" {
			if _, err := ParseCABundle([]byte(opts.AgentCAPEM)); err != nil {
				return fmt.Errorf("provided agent CA PEM is invalid: %w", err)
			}
			agentCAPEMToWrite = []byte(opts.AgentCAPEM)
		} else {
			exists, err := bootstrapPathExists(opts.AgentCAFile)
			if err != nil {
				return fmt.Errorf("inspect agent CA file: %w", err)
			}
			if exists {
				data, err := os.ReadFile(opts.AgentCAFile)
				if err != nil {
					return fmt.Errorf("read agent CA file: %w", err)
				}
				if _, err := ParseCABundle(data); err != nil {
					return fmt.Errorf("agent CA file %s is invalid: %w", opts.AgentCAFile, err)
				}
			} else if strings.TrimSpace(fetchedAgentCAPEM) != "" {
				if _, err := ParseCABundle([]byte(fetchedAgentCAPEM)); err != nil {
					return errors.New("controller returned an invalid agent CA bundle")
				}
				agentCAPEMToWrite = []byte(fetchedAgentCAPEM)
			} else {
				return fmt.Errorf("agent CA file %s is missing and no agent CA was provided", opts.AgentCAFile)
			}
		}
		if len(agentCAPEMToWrite) > 0 {
			if err := writeFileAtomic(opts.AgentCAFile, agentCAPEMToWrite, 0644); err != nil {
				return fmt.Errorf("write agent CA file: %w", err)
			}
		}
		if err := os.Chmod(opts.CertificateFile, 0600); err != nil {
			return fmt.Errorf("secure certificate file permissions: %w", err)
		}
		if err := os.Chmod(opts.KeyFile, 0600); err != nil {
			return fmt.Errorf("secure key file permissions: %w", err)
		}
	} else {
		var agentRoots *x509.CertPool
		usedExistingAgentCA := false
		if inline := strings.TrimSpace(opts.AgentCAPEM); inline != "" {
			pool, err := ParseCABundle([]byte(opts.AgentCAPEM))
			if err != nil {
				return fmt.Errorf("provided agent CA PEM is invalid: %w", err)
			}
			agentRoots = pool
			agentCAPEMToWrite = []byte(opts.AgentCAPEM)
		} else {
			exists, err := bootstrapPathExists(opts.AgentCAFile)
			if err != nil {
				return fmt.Errorf("inspect agent CA file: %w", err)
			}
			if exists {
				data, err := os.ReadFile(opts.AgentCAFile)
				if err != nil {
					return fmt.Errorf("read agent CA file: %w", err)
				}
				pool, err := ParseCABundle(data)
				if err != nil {
					return fmt.Errorf("agent CA file %s is invalid: %w", opts.AgentCAFile, err)
				}
				agentRoots = pool
				usedExistingAgentCA = true
			}
		}
		if agentRoots == nil && strings.TrimSpace(fetchedAgentCAPEM) != "" {
			pool, err := ParseCABundle([]byte(fetchedAgentCAPEM))
			if err != nil {
				return errors.New("controller returned an invalid agent CA bundle")
			}
			agentRoots = pool
			agentCAPEMToWrite = []byte(fetchedAgentCAPEM)
		}
		client, err := NewEnrollmentClientWithOptions(EnrollmentOptions{ControllerURL: base, Roots: controllerRoots, Timeout: 20 * time.Second})
		if err != nil {
			return fmt.Errorf("configure enrollment client: %w", err)
		}
		defer client.CloseIdleConnections()
		enrollCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		returnedAgentCAPEM, err := client.EnrollWithAgentCA(enrollCtx, opts.Token, opts.CertificateFile, opts.KeyFile, agentRoots)
		cancel()
		if err != nil {
			return fmt.Errorf("enroll host agent: %w", err)
		}
		if len(agentCAPEMToWrite) == 0 && !usedExistingAgentCA {
			if strings.TrimSpace(string(returnedAgentCAPEM)) == "" {
				return errors.New("controller did not return an agent CA bundle")
			}
			if _, err := ParseCABundle(returnedAgentCAPEM); err != nil {
				return errors.New("controller returned an invalid agent CA bundle")
			}
			agentCAPEMToWrite = returnedAgentCAPEM
		}
		if len(agentCAPEMToWrite) > 0 {
			if err := writeFileAtomic(opts.AgentCAFile, agentCAPEMToWrite, 0644); err != nil {
				return fmt.Errorf("write agent CA file: %w", err)
			}
		}
		if err := os.Chmod(opts.CertificateFile, 0600); err != nil {
			return fmt.Errorf("secure certificate file permissions: %w", err)
		}
		if err := os.Chmod(opts.KeyFile, 0600); err != nil {
			return fmt.Errorf("secure key file permissions: %w", err)
		}
	}

	managed := map[string]string{
		envControllerURL:     base,
		envControllerCAFile:  controllerCAPath,
		envAgentCAFile:       opts.AgentCAFile,
		envCertificateFile:   opts.CertificateFile,
		envKeyFile:           opts.KeyFile,
		envVersion:           version,
		envHeartbeatInterval: heartbeat.String(),
	}
	for _, item := range []struct {
		key   string
		value string
	}{
		{envStoragePools, storagePoolsRaw},
		{envFirecrackerKernel, firecrackerKernel},
		{envFirecrackerBin, firecrackerBin},
		{envFirecrackerJailer, firecrackerJailer},
		{envFirecrackerChrootBase, firecrackerChrootBase},
	} {
		if value := strings.TrimSpace(item.value); value != "" {
			managed[item.key] = value
		}
	}
	for key, value := range managed {
		if err := validateEnvLineValue(key, value); err != nil {
			return err
		}
	}
	envContents := renderEnvFile(existing, managed)
	if err := writeFileAtomic(opts.EnvFile, envContents, 0600); err != nil {
		return fmt.Errorf("write environment file: %w", err)
	}

	if mapping := strings.TrimSpace(opts.OVNBridgeMapping); mapping != "" {
		if _, err := runCommand(ctx, "ovs-vsctl", "set", "Open_vSwitch", ".", "external_ids:ovn-bridge-mappings="+mapping); err != nil {
			return fmt.Errorf("configure OVN bridge mapping: %w", err)
		}
	}

	if !opts.SkipSystemd {
		if _, err := lookPath("systemctl"); err != nil {
			warnf(stdout, "systemctl is not available; skipping service configuration")
		} else {
			if _, err := runCommand(ctx, "systemctl", "daemon-reload"); err != nil {
				warnf(stdout, "systemctl daemon-reload failed; skipping service enable: %v", err)
			} else if !opts.SkipService {
				if _, err := runCommand(ctx, "systemctl", "enable", "--now", "latticeve-agent.service"); err != nil {
					warnf(stdout, "could not enable/start latticeve-agent.service (is the unit installed?): %v", err)
				}
			}
		}
	}

	return nil
}

// VerifyControllerCAFingerprint checks that at least one certificate in pemData
// matches the pinned SHA-256 fingerprint using a constant-time comparison.
func VerifyControllerCAFingerprint(pemData []byte, want [32]byte) error {
	certificates, err := parseCertificatePEMCerts(pemData)
	if err != nil {
		return err
	}
	for _, cert := range certificates {
		sum := sha256.Sum256(cert.Raw)
		if subtle.ConstantTimeCompare(sum[:], want[:]) == 1 {
			return nil
		}
	}
	return errors.New("controller CA certificate does not match pinned SHA-256 fingerprint")
}

func resolveBootstrapControllerCA(ctx context.Context, base string, opts BootstrapOptions, fingerprint [32]byte, hasFingerprint bool) (string, *x509.CertPool, string, error) {
	controllerCAFile := strings.TrimSpace(opts.ControllerCAFile)
	if strings.TrimSpace(opts.ControllerCAPEM) != "" {
		certificates, err := parseCertificatePEMCerts([]byte(opts.ControllerCAPEM))
		if err != nil {
			return "", nil, "", fmt.Errorf("provided controller CA PEM is invalid: %w", err)
		}
		if hasFingerprint {
			if err := VerifyControllerCAFingerprint([]byte(opts.ControllerCAPEM), fingerprint); err != nil {
				return "", nil, "", fmt.Errorf("provided controller CA PEM failed fingerprint pin: %w", err)
			}
		}
		if controllerCAFile == "" {
			return "", nil, "", errors.New("controller CA file path is required when controller CA PEM is provided")
		}
		if err := writeFileAtomic(controllerCAFile, []byte(opts.ControllerCAPEM), 0644); err != nil {
			return "", nil, "", fmt.Errorf("write controller CA file: %w", err)
		}
		return controllerCAFile, certPoolFromCertificates(certificates), "", nil
	}

	exists, err := bootstrapPathExists(controllerCAFile)
	if err != nil {
		return "", nil, "", fmt.Errorf("inspect controller CA file: %w", err)
	}
	if exists {
		data, err := os.ReadFile(controllerCAFile)
		if err != nil {
			return "", nil, "", fmt.Errorf("read controller CA file: %w", err)
		}
		certificates, err := parseCertificatePEMCerts(data)
		if err != nil {
			return "", nil, "", fmt.Errorf("controller CA file %s is invalid: %w", controllerCAFile, err)
		}
		if hasFingerprint {
			if err := VerifyControllerCAFingerprint(data, fingerprint); err != nil {
				return "", nil, "", fmt.Errorf("controller CA file %s failed fingerprint pin: %w", controllerCAFile, err)
			}
		}
		return controllerCAFile, certPoolFromCertificates(certificates), "", nil
	}

	fetchCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	enrollmentOpts := EnrollmentOptions{ControllerURL: base, Timeout: 20 * time.Second}
	if hasFingerprint {
		enrollmentOpts.Fingerprint = fingerprint
		enrollmentOpts.HasFingerprint = true
	}
	fetched, err := FetchEnrollmentCA(fetchCtx, enrollmentOpts)
	if err != nil {
		return "", nil, "", fmt.Errorf("fetch controller and enrollment CA: %w", err)
	}
	fetchedCertificates, err := parseCertificatePEMCerts([]byte(fetched.ControllerCAPEM))
	if err != nil {
		return "", nil, "", errors.New("controller returned an invalid controller CA bundle")
	}
	fetchedRoots := certPoolFromCertificates(fetchedCertificates)

	if hasFingerprint {
		if controllerCAFile == "" {
			return "", nil, "", errors.New("controller CA file path is required to persist the fetched controller CA")
		}
		if err := writeFileAtomic(controllerCAFile, []byte(fetched.ControllerCAPEM), 0644); err != nil {
			return "", nil, "", fmt.Errorf("write controller CA file: %w", err)
		}
		return controllerCAFile, fetchedRoots, fetched.AgentCAPEM, nil
	}

	// System-root bootstrap: persist the fetched CA file when a path is
	// available, but point the agent at the host's system CA bundle when found.
	systemBundle := strings.TrimSpace(opts.SystemCABundleFile)
	if systemBundle != "" {
		if err := validateSystemCABundle(systemBundle); err != nil {
			return "", nil, "", fmt.Errorf("system CA bundle: %w", err)
		}
	} else {
		systemBundle, _ = findSystemCABundle()
	}
	if controllerCAFile != "" {
		if err := writeFileAtomic(controllerCAFile, []byte(fetched.ControllerCAPEM), 0644); err != nil {
			return "", nil, "", fmt.Errorf("write controller CA file: %w", err)
		}
	}
	if systemBundle != "" {
		return systemBundle, nil, fetched.AgentCAPEM, nil
	}
	if controllerCAFile == "" {
		return "", nil, "", errors.New("could not resolve a system CA bundle or controller CA file")
	}
	return controllerCAFile, fetchedRoots, fetched.AgentCAPEM, nil
}

func validateBootstrapCredentials(certificateFile, keyFile string, now time.Time) error {
	certificatePEM, err := os.ReadFile(certificateFile)
	if err != nil {
		return fmt.Errorf("read existing host agent certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return fmt.Errorf("read existing host agent key: %w", err)
	}
	pair, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return errors.New("existing host agent certificate/key pair is invalid")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return errors.New("existing host agent certificate is invalid")
	}
	if _, err := HostIDFromCertificate(leaf); err != nil {
		return fmt.Errorf("existing host agent certificate identity is invalid: %w", err)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("existing host agent certificate is not currently valid")
	}
	return nil
}

func resolveBootstrapHeartbeat(configured time.Duration, existing string) (time.Duration, error) {
	if configured != 0 {
		if configured < 5*time.Second || configured > time.Minute {
			return 0, errors.New("heartbeat interval must be between 5s and 1m")
		}
		return configured, nil
	}
	if raw := strings.TrimSpace(existing); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 5*time.Second || parsed > time.Minute {
			return 0, fmt.Errorf("existing LATTICEVE_AGENT_HEARTBEAT_INTERVAL %q must be between 5s and 1m", raw)
		}
		return parsed, nil
	}
	return 30 * time.Second, nil
}

func bootstrapEffectiveValue(configured, existing string) string {
	if value := strings.TrimSpace(configured); value != "" {
		return value
	}
	return strings.TrimSpace(existing)
}

func validateBootstrapPath(name, path string, required bool) error {
	if path == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if err := validateBootstrapText(name, path); err != nil {
		return err
	}
	return nil
}

func validateBootstrapText(name, value string) error {
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%s contains invalid control characters", name)
	}
	return nil
}

func validateEnvLineValue(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", name)
	}
	return validateBootstrapText(name, value)
}

func ensureBootstrapDirectory(dir string) error {
	info, err := os.Stat(dir)
	if err == nil {
		if !info.IsDir() {
			return errors.New("path is not a directory")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, 0700)
}

func bootstrapPathExists(path string) (bool, error) {
	if path == "" {
		return false, nil
	}
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func readExistingBootstrapFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return data, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return nil, err
}

func validateSystemCABundle(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return errors.New("not a non-empty regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return file.Close()
}

func findSystemCABundle() (string, error) {
	for _, candidate := range []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/ca-bundle.pem",
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
		"/etc/ssl/cert.pem",
		"/etc/pki/tls/cert.pem",
	} {
		if validateSystemCABundle(candidate) == nil {
			return candidate, nil
		}
	}
	return "", errors.New("no system CA bundle was found")
}

// MergeStoragePools merges comma-separated "<pool-uuid>=<path>" entries.
// Entries from additions override existing entries with the same pool ID while
// preserving the original ordering.
func MergeStoragePools(existing, additions string) string {
	order := make([]string, 0)
	entries := make(map[string]string)
	add := func(raw string) {
		if strings.TrimSpace(raw) == "" {
			return
		}
		for index, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			key := item
			if item == "" {
				key = ""
				item = "="
			} else if id, _, ok := strings.Cut(item, "="); ok {
				key = strings.ToLower(strings.TrimSpace(id))
				if key == "" {
					key = fmt.Sprintf("\x00invalid-%d", index)
				}
			}
			if _, exists := entries[key]; !exists {
				order = append(order, key)
			}
			entries[key] = item
		}
	}
	add(existing)
	add(additions)
	result := make([]string, 0, len(order))
	for _, key := range order {
		result = append(result, entries[key])
	}
	return strings.Join(result, ",")
}

type envFileContent struct {
	lines  []string
	values map[string]string
}

func parseEnvFile(data []byte) envFileContent {
	content := envFileContent{values: make(map[string]string)}
	if len(data) == 0 {
		return content
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return content
	}
	content.lines = strings.Split(text, "\n")
	for _, line := range content.lines {
		line = strings.TrimSuffix(line, "\r")
		if key, value, ok := parseEnvLine(line); ok {
			content.values[key] = value
		}
	}
	return content
}

func parseEnvLine(line string) (string, string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	if strings.HasPrefix(trimmed, "export ") {
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
	}
	key, value, ok := strings.Cut(trimmed, "=")
	if !ok {
		return "", "", false
	}
	key = strings.TrimSpace(key)
	if !validEnvKey(key) {
		return "", "", false
	}
	return key, value, true
}

func validEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for index, r := range key {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '_':
		case index > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

func renderEnvFile(existing envFileContent, managed map[string]string) []byte {
	emitted := make(map[string]bool, len(managed))
	lines := make([]string, 0, len(existing.lines)+len(managed))
	for _, line := range existing.lines {
		if strings.Contains(line, envEnrollmentToken) {
			continue
		}
		key, _, ok := parseEnvLine(line)
		if !ok {
			lines = append(lines, line)
			continue
		}
		if _, isManaged := managedEnvKeySet[key]; !isManaged {
			lines = append(lines, line)
			continue
		}
		if emitted[key] {
			continue
		}
		value, present := managed[key]
		if !present || value == "" {
			continue
		}
		lines = append(lines, key+"="+value)
		emitted[key] = true
	}
	for _, key := range managedEnvKeys {
		if emitted[key] {
			continue
		}
		value, present := managed[key]
		if !present || value == "" {
			continue
		}
		lines = append(lines, key+"="+value)
		emitted[key] = true
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func writeFileAtomic(path string, contents []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".latticeve-agent-config-*")
	if err != nil {
		return err
	}
	name := file.Name()
	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(name)
	}
	if err := file.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		cleanup()
		return err
	}
	if err := file.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := syncParentDirectory(path); err != nil {
		return err
	}
	return nil
}

func warnf(writer io.Writer, format string, args ...any) {
	if writer == nil {
		return
	}
	fmt.Fprintf(writer, "warning: "+format+"\n", args...)
}
