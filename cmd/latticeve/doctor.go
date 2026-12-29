package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/hostagent"
	"github.com/latticeve/latticeve/internal/ovn"
)

type doctorStatus string

const (
	doctorStatusOK   doctorStatus = "ok"
	doctorStatusWarn doctorStatus = "warn"
	doctorStatusFail doctorStatus = "fail"
)

type doctorCheck struct {
	ID     string       `json:"id"`
	Status doctorStatus `json:"status"`
	Detail string       `json:"detail"`
}

type doctorOptions struct {
	envFile string
	jsonOut bool
}

type controllerDoctorConfig struct {
	DatabaseURL     string
	Listen          string
	SecretKey       string
	TLSCertFile     string
	TLSKeyFile      string
	AgentCACertFile string
	AgentCAKeyFile  string
	TemplateDir     string
	OVNNBDB         string
	LocalAdmin      string

	DBProbe  func(ctx context.Context, dsn string) error
	OVNProbe func(ctx context.Context, db string) error
	Now      func() time.Time
}

func parseDoctorOptions(args []string) (doctorOptions, error) {
	var opts doctorOptions
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.envFile, "env-file", "", "Optional controller env file to load before running checks")
	fs.BoolVar(&opts.jsonOut, "json", false, "Emit JSON report")
	if err := fs.Parse(args); err != nil {
		return doctorOptions{}, fmt.Errorf("usage: latticeve doctor [--env-file PATH] [--json]: %w", err)
	}
	if fs.NArg() > 0 {
		return doctorOptions{}, fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	return opts, nil
}

func loadEnvFile(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		val := strings.TrimSpace(v)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		out[key] = val
	}
	return out, nil
}

func doctorConfigFromEnv(envFile string) (controllerDoctorConfig, error) {
	envVals := make(map[string]string)
	if envFile != "" {
		loaded, err := loadEnvFile(envFile)
		if err != nil {
			return controllerDoctorConfig{}, fmt.Errorf("read env file %s: %w", envFile, err)
		}
		envVals = loaded
	}
	get := func(key string) string {
		if v, ok := os.LookupEnv(key); ok {
			return v
		}
		return envVals[key]
	}
	return controllerDoctorConfig{
		DatabaseURL:     get("LATTICEVE_DATABASE_URL"),
		Listen:          get("LATTICEVE_LISTEN"),
		SecretKey:       get("LATTICEVE_SECRET_KEY"),
		TLSCertFile:     get("LATTICEVE_TLS_CERT_FILE"),
		TLSKeyFile:      get("LATTICEVE_TLS_KEY_FILE"),
		AgentCACertFile: get("LATTICEVE_AGENT_CA_CERT_FILE"),
		AgentCAKeyFile:  get("LATTICEVE_AGENT_CA_KEY_FILE"),
		TemplateDir:     get("LATTICEVE_TEMPLATE_STORE_DIR"),
		OVNNBDB:         get("LATTICEVE_OVN_NB_DB"),
		LocalAdmin:      get("LATTICEVE_LOCAL_ADMIN"),
		DBProbe:         defaultDoctorDBProbe,
		OVNProbe:        defaultDoctorOVNProbe,
		Now:             time.Now,
	}, nil
}

func defaultDoctorDBProbe(ctx context.Context, dsn string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(probeCtx, dsn)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	defer pool.Close()
	if err := pool.Ping(probeCtx); err != nil {
		return err
	}
	var one int
	return pool.QueryRow(probeCtx, "SELECT 1").Scan(&one)
}

func defaultDoctorOVNProbe(ctx context.Context, db string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cli, err := ovn.NewCLI(db)
	if err != nil {
		return err
	}
	_, err = cli.Run(probeCtx, "ls-list")
	return err
}

func runDoctor(args []string) error {
	opts, err := parseDoctorOptions(args)
	if err != nil {
		return err
	}
	cfg, err := doctorConfigFromEnv(opts.envFile)
	if err != nil {
		return err
	}
	checks := evaluateControllerDoctor(context.Background(), cfg)
	hasFail := false
	for _, c := range checks {
		if c.Status == doctorStatusFail {
			hasFail = true
			break
		}
	}
	if opts.jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"checks": checks}); err != nil {
			return err
		}
	} else {
		for _, c := range checks {
			fmt.Printf("[%s] %-16s %s\n", c.Status, c.ID, c.Detail)
		}
	}
	if hasFail {
		return errors.New("one or more controller preflight checks failed")
	}
	return nil
}

func evaluateControllerDoctor(ctx context.Context, cfg controllerDoctorConfig) []doctorCheck {
	if ctx == nil {
		ctx = context.Background()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	dbProbe := cfg.DBProbe
	if dbProbe == nil {
		dbProbe = defaultDoctorDBProbe
	}
	ovnProbe := cfg.OVNProbe
	if ovnProbe == nil {
		ovnProbe = defaultDoctorOVNProbe
	}

	checks := make([]doctorCheck, 0, 7)

	// 1. secret_key
	sk := strings.TrimSpace(cfg.SecretKey)
	switch {
	case sk == "":
		checks = append(checks, doctorCheck{ID: "secret_key", Status: doctorStatusFail, Detail: "LATTICEVE_SECRET_KEY is not set"})
	case len(sk) < 32:
		checks = append(checks, doctorCheck{ID: "secret_key", Status: doctorStatusWarn, Detail: "LATTICEVE_SECRET_KEY is shorter than 32 characters"})
	default:
		checks = append(checks, doctorCheck{ID: "secret_key", Status: doctorStatusOK, Detail: "configured"})
	}

	// 2. database
	dsn := strings.TrimSpace(cfg.DatabaseURL)
	if dsn == "" {
		checks = append(checks, doctorCheck{ID: "database", Status: doctorStatusFail, Detail: "LATTICEVE_DATABASE_URL is not set"})
	} else if err := dbProbe(ctx, dsn); err != nil {
		checks = append(checks, doctorCheck{ID: "database", Status: doctorStatusFail, Detail: fmt.Sprintf("PostgreSQL check failed: %v", err)})
	} else if isRemoteInsecurePostgresDSN(dsn) {
		checks = append(checks, doctorCheck{ID: "database", Status: doctorStatusWarn, Detail: "PostgreSQL reachable, but sslmode=disable is set on a non-loopback host"})
	} else {
		checks = append(checks, doctorCheck{ID: "database", Status: doctorStatusOK, Detail: "PostgreSQL reachable"})
	}

	// 3. listener_tls
	addr, _, useTLS, listenErr := httpListenerConfig(cfg.Listen, cfg.TLSCertFile, cfg.TLSKeyFile)
	if listenErr != nil {
		checks = append(checks, doctorCheck{ID: "listener_tls", Status: doctorStatusFail, Detail: listenErr.Error()})
	} else if !useTLS {
		checks = append(checks, doctorCheck{ID: "listener_tls", Status: doctorStatusWarn, Detail: fmt.Sprintf("loopback plaintext HTTP (%s); TLS required for remote listeners and host enrollment", addr)})
	} else {
		leaf, err := parseFirstCertFromConfig(cfg.TLSCertFile)
		if err != nil {
			checks = append(checks, doctorCheck{ID: "listener_tls", Status: doctorStatusFail, Detail: fmt.Sprintf("invalid TLS leaf certificate: %v", err)})
		} else if !now.Before(leaf.NotAfter) {
			checks = append(checks, doctorCheck{ID: "listener_tls", Status: doctorStatusFail, Detail: fmt.Sprintf("TLS certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))})
		} else if warn, mode := keyFilePermTooOpen(cfg.TLSKeyFile); warn {
			checks = append(checks, doctorCheck{ID: "listener_tls", Status: doctorStatusWarn, Detail: fmt.Sprintf("HTTPS listener %s active, but TLS key %s has mode %04o (recommend 0600)", addr, cfg.TLSKeyFile, mode)})
		} else if leaf.NotAfter.Sub(now) < 30*24*time.Hour {
			checks = append(checks, doctorCheck{ID: "listener_tls", Status: doctorStatusWarn, Detail: fmt.Sprintf("HTTPS listener %s certificate expires soon (%s)", addr, leaf.NotAfter.Format(time.RFC3339))})
		} else {
			checks = append(checks, doctorCheck{ID: "listener_tls", Status: doctorStatusOK, Detail: fmt.Sprintf("HTTPS TLS 1.3 configured (%s, expires %s)", addr, leaf.NotAfter.Format("2006-01-02"))})
		}
	}

	// 4. agent_ca
	caCertFile := strings.TrimSpace(cfg.AgentCACertFile)
	caKeyFile := strings.TrimSpace(cfg.AgentCAKeyFile)
	switch {
	case caCertFile == "" && caKeyFile == "":
		checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusWarn, Detail: "host-agent CA is not configured (host enrollment disabled)"})
	case caCertFile == "" || caKeyFile == "":
		checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusFail, Detail: "both LATTICEVE_AGENT_CA_CERT_FILE and LATTICEVE_AGENT_CA_KEY_FILE are required"})
	case !useTLS:
		checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusFail, Detail: "host-agent CA requires an HTTPS controller listener"})
	default:
		if _, err := hostagent.LoadCertificateAuthority(caCertFile, caKeyFile); err != nil {
			checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusFail, Detail: fmt.Sprintf("load agent CA: %v", err)})
		} else if caCert, err := parseFirstCertFromConfig(caCertFile); err != nil {
			checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusFail, Detail: fmt.Sprintf("parse agent CA cert: %v", err)})
		} else if !now.Before(caCert.NotAfter) {
			checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusFail, Detail: fmt.Sprintf("agent CA expired at %s", caCert.NotAfter.Format(time.RFC3339))})
		} else if warn, mode := keyFilePermTooOpen(caKeyFile); warn {
			checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusWarn, Detail: fmt.Sprintf("agent CA loaded, but key %s has mode %04o (recommend 0600)", caKeyFile, mode)})
		} else if caCert.NotAfter.Sub(now) < 30*24*time.Hour {
			checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusWarn, Detail: fmt.Sprintf("agent CA expires soon (%s)", caCert.NotAfter.Format(time.RFC3339))})
		} else {
			checks = append(checks, doctorCheck{ID: "agent_ca", Status: doctorStatusOK, Detail: fmt.Sprintf("valid (expires %s)", caCert.NotAfter.Format("2006-01-02"))})
		}
	}

	// 5. template_store
	tplDir := strings.TrimSpace(cfg.TemplateDir)
	if tplDir == "" {
		checks = append(checks, doctorCheck{ID: "template_store", Status: doctorStatusWarn, Detail: "LATTICEVE_TEMPLATE_STORE_DIR is not set"})
	} else if err := probeWritableDir(tplDir); err != nil {
		checks = append(checks, doctorCheck{ID: "template_store", Status: doctorStatusFail, Detail: fmt.Sprintf("%s not writable: %v", tplDir, err)})
	} else {
		checks = append(checks, doctorCheck{ID: "template_store", Status: doctorStatusOK, Detail: fmt.Sprintf("writable (%s)", tplDir)})
	}

	// 6. ovn_nb_db
	ovnDB := strings.TrimSpace(cfg.OVNNBDB)
	if ovnDB == "" {
		checks = append(checks, doctorCheck{ID: "ovn_nb_db", Status: doctorStatusWarn, Detail: "LATTICEVE_OVN_NB_DB is not set (OVN SDN reconciliation disabled)"})
	} else if _, err := ovn.NewCLI(ovnDB); err != nil {
		checks = append(checks, doctorCheck{ID: "ovn_nb_db", Status: doctorStatusFail, Detail: err.Error()})
	} else if err := ovnProbe(ctx, ovnDB); err != nil {
		checks = append(checks, doctorCheck{ID: "ovn_nb_db", Status: doctorStatusFail, Detail: fmt.Sprintf("OVN northbound DB unreachable (%s): %v", ovnDB, err)})
	} else {
		checks = append(checks, doctorCheck{ID: "ovn_nb_db", Status: doctorStatusOK, Detail: fmt.Sprintf("reachable (%s)", ovnDB)})
	}

	// 7. local_admin
	if strings.EqualFold(strings.TrimSpace(cfg.LocalAdmin), "true") && !isLoopbackListen(addr) {
		checks = append(checks, doctorCheck{ID: "local_admin", Status: doctorStatusWarn, Detail: "LATTICEVE_LOCAL_ADMIN=true on non-loopback listener; prefer OIDC in production"})
	} else {
		checks = append(checks, doctorCheck{ID: "local_admin", Status: doctorStatusOK, Detail: "safe posture"})
	}

	return checks
}

func isRemoteInsecurePostgresDSN(dsn string) bool {
	if !strings.Contains(dsn, "sslmode=disable") {
		return false
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return false
	}
	host := strings.TrimSpace(cfg.ConnConfig.Host)
	if host == "" || host == "localhost" || strings.HasPrefix(host, "/") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return false
	}
	return true
}

func parseFirstCertFromConfig(certFile string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM certificate block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func keyFilePermTooOpen(path string) (bool, os.FileMode) {
	info, err := os.Stat(path)
	if err != nil {
		return false, 0
	}
	perm := info.Mode().Perm()
	return perm&0o077 != 0, perm
}

func probeWritableDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("path is not a directory")
	}
	f, err := os.CreateTemp(dir, ".latticeve-doctor-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
