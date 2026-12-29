package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/database"
	"github.com/latticeve/latticeve/internal/ovn"
)

var pgIdentifierPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$`)

type initOptions struct {
	databaseURL      string
	adminDatabaseURL string
	agentCADir       string
	tlsDir           string
	tlsSANs          string
	templateStoreDir string
	ovnNBDB          string
	envFile          string
	listen           string
	publicURL        string
	localAdmin       string
	force            bool
	skipToken        bool
}

func parseInitOptions(args []string) (initOptions, error) {
	var opts initOptions
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.databaseURL, "database-url", os.Getenv("LATTICEVE_DATABASE_URL"), "PostgreSQL connection string")
	fs.StringVar(&opts.adminDatabaseURL, "admin-database-url", os.Getenv("LATTICEVE_ADMIN_DATABASE_URL"), "Optional PostgreSQL admin/superuser DSN to create the target role and database")
	fs.StringVar(&opts.agentCADir, "agent-ca-dir", "", "Directory to initialize the agent mTLS CA if absent")
	fs.StringVar(&opts.tlsDir, "tls-dir", "", "Optional directory to initialize controller TLS CA and server cert/key if absent")
	fs.StringVar(&opts.tlsSANs, "tls-san", "", "Comma-separated DNS names or IPs added to generated controller TLS SANs")
	fs.StringVar(&opts.templateStoreDir, "template-store-dir", "/var/lib/latticeve/templates", "Template store directory written to --env-file")
	fs.StringVar(&opts.ovnNBDB, "ovn-nb-db", os.Getenv("LATTICEVE_OVN_NB_DB"), "Optional OVN Northbound DB address written to --env-file")
	fs.StringVar(&opts.envFile, "env-file", "", "Optional path to write a starter controller env file (mode 0600)")
	fs.StringVar(&opts.listen, "listen", "127.0.0.1:8080", "Controller HTTP listen address for starter env and instructions")
	fs.StringVar(&opts.publicURL, "public-url", os.Getenv("LATTICEVE_PUBLIC_URL"), "External controller base URL written to the starter env file")
	fs.StringVar(&opts.localAdmin, "local-admin", "auto", "Local administrator bootstrap in starter env: auto, true, or false")
	fs.BoolVar(&opts.force, "force", false, "Overwrite --env-file if it already exists")
	fs.BoolVar(&opts.skipToken, "skip-token", false, "Skip issuing a one-time setup token")
	if err := fs.Parse(args); err != nil {
		return initOptions{}, fmt.Errorf("usage: latticeve init [--database-url DSN] [--admin-database-url DSN] [--agent-ca-dir DIR] [--tls-dir DIR] [--tls-san SANS] [--template-store-dir DIR] [--ovn-nb-db ADDR] [--env-file PATH] [--listen ADDR] [--public-url URL] [--local-admin auto|true|false] [--force] [--skip-token]: %w", err)
	}
	if fs.NArg() > 0 {
		return initOptions{}, fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	opts.publicURL = strings.TrimSpace(opts.publicURL)
	if opts.publicURL != "" && !strings.HasPrefix(opts.publicURL, "https://") && !strings.HasPrefix(opts.publicURL, "http://") {
		return initOptions{}, errors.New("--public-url must start with http:// or https://")
	}
	opts.localAdmin = strings.ToLower(strings.TrimSpace(opts.localAdmin))
	if opts.localAdmin == "" {
		opts.localAdmin = "auto"
	}
	if opts.localAdmin != "auto" && opts.localAdmin != "true" && opts.localAdmin != "false" {
		return initOptions{}, errors.New("--local-admin must be auto, true, or false")
	}
	opts.ovnNBDB = strings.TrimSpace(opts.ovnNBDB)
	if opts.ovnNBDB != "" {
		if _, err := ovn.NewCLI(opts.ovnNBDB); err != nil {
			return initOptions{}, fmt.Errorf("invalid --ovn-nb-db: %w", err)
		}
	}
	return opts, nil
}

func runInit(args []string) error {
	opts, err := parseInitOptions(args)
	if err != nil {
		return err
	}
	if strings.TrimSpace(opts.databaseURL) == "" {
		return errors.New("LATTICEVE_DATABASE_URL or --database-url is required")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if strings.TrimSpace(opts.adminDatabaseURL) != "" {
		bootCtx, bootCancel := context.WithTimeout(ctx, 30*time.Second)
		err := bootstrapPostgresDatabase(bootCtx, opts.adminDatabaseURL, opts.databaseURL)
		bootCancel()
		if err != nil {
			return fmt.Errorf("bootstrap database: %w", err)
		}
		fmt.Println("PostgreSQL role and database verified.")
	}

	pool, err := pgxpool.New(ctx, opts.databaseURL)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	defer pool.Close()

	migrateCtx, migrateCancel := context.WithTimeout(ctx, 30*time.Second)
	defer migrateCancel()
	if err := database.Migrate(migrateCtx, pool); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	fmt.Println("Database schema migrated.")

	if opts.agentCADir != "" {
		caCert := filepath.Join(opts.agentCADir, "host-agent-ca.crt")
		if _, statErr := os.Stat(caCert); errors.Is(statErr, os.ErrNotExist) {
			if err := initializeAgentCA(opts.agentCADir); err != nil {
				return fmt.Errorf("initialize agent CA: %w", err)
			}
			fmt.Printf("Agent CA initialized in %s\n", opts.agentCADir)
		} else if statErr != nil {
			return fmt.Errorf("check agent CA %s: %w", caCert, statErr)
		} else {
			fmt.Printf("Agent CA already present in %s (kept existing)\n", opts.agentCADir)
		}
	}

	if opts.tlsDir != "" {
		fp, created, err := initializeControllerTLS(opts.tlsDir, opts.publicURL, opts.tlsSANs)
		if err != nil {
			return fmt.Errorf("initialize controller TLS: %w", err)
		}
		if created {
			fmt.Printf("Controller TLS certificates initialized in %s\n", opts.tlsDir)
		} else {
			fmt.Printf("Controller TLS certificates already present in %s (kept existing)\n", opts.tlsDir)
		}
		fmt.Printf("Controller TLS SHA-256: %s\n", fp)
	}

	if opts.envFile != "" {
		if err := writeStarterEnvFile(opts.envFile, opts); err != nil {
			return err
		}
		fmt.Printf("Starter env file written to %s (mode 0600)\n", opts.envFile)
	}

	if !opts.skipToken {
		fmt.Println("One-time setup token:")
		if err := issueLocalAccessCode(ctx, pool, "setup-token"); err != nil {
			return fmt.Errorf("issue setup token: %w", err)
		}
	}

	uiURL := "http://" + opts.listen
	if opts.publicURL != "" {
		uiURL = strings.TrimRight(opts.publicURL, "/")
	}
	fmt.Printf("\nNext steps:\n1. Start the controller: latticeve serve\n2. Open %s/#/setup in your browser and sign in with the setup token above.\n", uiURL)
	return nil
}

func writeStarterEnvFile(path string, opts initOptions) error {
	if !opts.force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("env file %s already exists (pass --force to overwrite)", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# LatticeVE controller environment\n")
	fmt.Fprintf(&b, "LATTICEVE_DATABASE_URL=%s\n", opts.databaseURL)
	fmt.Fprintf(&b, "LATTICEVE_LISTEN=%s\n", opts.listen)
	fmt.Fprintf(&b, "LATTICEVE_SECRET_KEY=%s\n", hex.EncodeToString(secretBytes))
	if opts.publicURL != "" {
		fmt.Fprintf(&b, "LATTICEVE_PUBLIC_URL=%s\n", opts.publicURL)
	}
	if strings.TrimSpace(opts.templateStoreDir) != "" {
		fmt.Fprintf(&b, "LATTICEVE_TEMPLATE_STORE_DIR=%s\n", strings.TrimSpace(opts.templateStoreDir))
	}
	if opts.ovnNBDB != "" {
		fmt.Fprintf(&b, "LATTICEVE_OVN_NB_DB=%s\n", opts.ovnNBDB)
	}
	localAdmin := opts.localAdmin
	if localAdmin == "" || localAdmin == "auto" {
		// A TLS bootstrap listener defaults local admin off, but the documented
		// setup-token flow needs it enabled until OIDC is configured.
		localAdmin = "false"
		if opts.tlsDir != "" {
			localAdmin = "true"
		} else if host, _, err := net.SplitHostPort(opts.listen); err == nil {
			host = strings.Trim(host, "[]")
			if strings.EqualFold(host, "localhost") {
				localAdmin = "true"
			} else if addr, parseErr := netip.ParseAddr(host); parseErr == nil && addr.Unmap().IsLoopback() {
				localAdmin = "true"
			}
		}
	}
	fmt.Fprintf(&b, "LATTICEVE_LOCAL_ADMIN=%s\n", localAdmin)
	if opts.tlsDir != "" {
		fmt.Fprintf(&b, "LATTICEVE_TLS_CERT_FILE=%s\n", filepath.Join(opts.tlsDir, "server.crt"))
		fmt.Fprintf(&b, "LATTICEVE_TLS_KEY_FILE=%s\n", filepath.Join(opts.tlsDir, "server.key"))
		if opts.agentCADir != "" {
			fmt.Fprintf(&b, "LATTICEVE_AGENT_CA_CERT_FILE=%s\n", filepath.Join(opts.agentCADir, "host-agent-ca.crt"))
			fmt.Fprintf(&b, "LATTICEVE_AGENT_CA_KEY_FILE=%s\n", filepath.Join(opts.agentCADir, "host-agent-ca.key"))
		}
	} else if opts.agentCADir != "" {
		b.WriteString("# Enable with LATTICEVE_TLS_CERT_FILE and LATTICEVE_TLS_KEY_FILE for HTTPS + agent mTLS:\n")
		fmt.Fprintf(&b, "# LATTICEVE_AGENT_CA_CERT_FILE=%s\n", filepath.Join(opts.agentCADir, "host-agent-ca.crt"))
		fmt.Fprintf(&b, "# LATTICEVE_AGENT_CA_KEY_FILE=%s\n", filepath.Join(opts.agentCADir, "host-agent-ca.key"))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(b.String()), 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".latticeve-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func validPGIdentifier(name string) bool {
	return pgIdentifierPattern.MatchString(name)
}

func bootstrapPostgresDatabase(ctx context.Context, adminDSN, targetDSN string) error {
	cfg, err := pgxpool.ParseConfig(targetDSN)
	if err != nil {
		return errors.New("invalid target PostgreSQL DSN")
	}
	user := cfg.ConnConfig.User
	pass := cfg.ConnConfig.Password
	dbName := cfg.ConnConfig.Database
	if !validPGIdentifier(user) || !validPGIdentifier(dbName) {
		return errors.New("target DSN user and database must match ^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$")
	}
	if pass == "" {
		return errors.New("target DSN must include a non-empty password when using --admin-database-url")
	}

	adminPool, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		return errors.New("invalid admin PostgreSQL DSN")
	}
	defer adminPool.Close()

	var roleExists bool
	if err := adminPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, user).Scan(&roleExists); err != nil {
		return fmt.Errorf("check PostgreSQL role: %w", err)
	}
	if !roleExists {
		escapedPass := strings.ReplaceAll(pass, "'", "''")
		roleSQL := fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", pgx.Identifier{user}.Sanitize(), escapedPass)
		if _, err := adminPool.Exec(ctx, roleSQL); err != nil {
			return errors.New("create PostgreSQL role failed")
		}
	}

	var dbExists bool
	if err := adminPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, dbName).Scan(&dbExists); err != nil {
		return fmt.Errorf("check PostgreSQL database: %w", err)
	}
	if !dbExists {
		dbSQL := fmt.Sprintf("CREATE DATABASE %s OWNER %s", pgx.Identifier{dbName}.Sanitize(), pgx.Identifier{user}.Sanitize())
		if _, err := adminPool.Exec(ctx, dbSQL); err != nil {
			return fmt.Errorf("create PostgreSQL database: %w", err)
		}
	}
	return nil
}

func initializeControllerTLS(dir, publicURL, rawSANs string) (sha256Hex string, created bool, err error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", false, err
	}
	serverCertPath := filepath.Join(dir, "server.crt")
	serverKeyPath := filepath.Join(dir, "server.key")
	if _, err1 := os.Stat(serverCertPath); err1 == nil {
		if _, err2 := os.Stat(serverKeyPath); err2 == nil {
			raw, err := os.ReadFile(serverCertPath)
			if err != nil {
				return "", false, err
			}
			block, _ := pem.Decode(raw)
			if block == nil {
				return "", false, errors.New("existing server.crt is not valid PEM")
			}
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return "", false, err
			}
			sum := sha256.Sum256(leaf.Raw)
			return hex.EncodeToString(sum[:]), false, nil
		}
	}

	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	var caCertPEM []byte

	if rawCA, err1 := os.ReadFile(caCertPath); err1 == nil {
		if rawCAKey, err2 := os.ReadFile(caKeyPath); err2 == nil {
			caBlock, _ := pem.Decode(rawCA)
			keyBlock, _ := pem.Decode(rawCAKey)
			if caBlock == nil || keyBlock == nil {
				return "", false, errors.New("existing ca.crt or ca.key is not valid PEM")
			}
			caCert, err = x509.ParseCertificate(caBlock.Bytes)
			if err != nil {
				return "", false, err
			}
			parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
			if err != nil {
				parsedKey, err = x509.ParseECPrivateKey(keyBlock.Bytes)
				if err != nil {
					return "", false, err
				}
			}
			ecKey, ok := parsedKey.(*ecdsa.PrivateKey)
			if !ok {
				return "", false, errors.New("existing ca.key must be an ECDSA private key")
			}
			caKey = ecKey
			caCertPEM = rawCA
		}
	}

	if caCert == nil {
		caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", false, err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return "", false, err
		}
		now := time.Now().UTC()
		caTpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "LatticeVE Controller Root CA"},
			NotBefore:             now.Add(-5 * time.Minute),
			NotAfter:              now.AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
		if err != nil {
			return "", false, err
		}
		caCert, err = x509.ParseCertificate(caDER)
		if err != nil {
			return "", false, err
		}
		caCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
		caKeyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
		if err != nil {
			return "", false, err
		}
		caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKeyDER})
		if err := writeFileAtomic(caCertPath, caCertPEM, 0o644); err != nil {
			return "", false, err
		}
		if err := writeFileAtomic(caKeyPath, caKeyPEM, 0o600); err != nil {
			return "", false, err
		}
	}

	dnsNames, ipAddrs := collectControllerSANs(publicURL, rawSANs)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", false, err
	}
	now := time.Now().UTC()
	cn := "latticeve"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else if len(ipAddrs) > 0 {
		cn = ipAddrs[0].String()
	}
	leafTpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return "", false, err
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return "", false, err
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	fullChain := append(leafPEM, caCertPEM...)
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})

	if err := writeFileAtomic(serverCertPath, fullChain, 0o644); err != nil {
		return "", false, err
	}
	if err := writeFileAtomic(serverKeyPath, leafKeyPEM, 0o600); err != nil {
		return "", false, err
	}
	sum := sha256.Sum256(leafDER)
	return hex.EncodeToString(sum[:]), true, nil
}

func collectControllerSANs(publicURL, rawSANs string) ([]string, []net.IP) {
	dnsSeen := make(map[string]struct{})
	ipSeen := make(map[string]struct{})
	var dnsNames []string
	var ips []net.IP

	add := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		candidate = strings.TrimPrefix(candidate, "[")
		candidate = strings.TrimSuffix(candidate, "]")
		if candidate == "" {
			return
		}
		if ip := net.ParseIP(candidate); ip != nil {
			key := ip.String()
			if _, ok := ipSeen[key]; !ok {
				ipSeen[key] = struct{}{}
				ips = append(ips, ip)
			}
			return
		}
		if _, ok := dnsSeen[candidate]; !ok {
			dnsSeen[candidate] = struct{}{}
			dnsNames = append(dnsNames, candidate)
		}
	}

	for _, item := range strings.Split(rawSANs, ",") {
		add(item)
	}
	if publicURL != "" {
		if u, err := url.Parse(publicURL); err == nil {
			add(u.Hostname())
		}
	}
	add("localhost")
	add("127.0.0.1")
	add("::1")
	return dnsNames, ips
}
