package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/database"
)

type initOptions struct {
	databaseURL string
	agentCADir  string
	envFile     string
	listen      string
	publicURL   string
	force       bool
	skipToken   bool
}

func parseInitOptions(args []string) (initOptions, error) {
	var opts initOptions
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.databaseURL, "database-url", os.Getenv("LATTICEVE_DATABASE_URL"), "PostgreSQL connection string")
	fs.StringVar(&opts.agentCADir, "agent-ca-dir", "", "Directory to initialize the agent mTLS CA if absent")
	fs.StringVar(&opts.envFile, "env-file", "", "Optional path to write a starter controller env file (mode 0600)")
	fs.StringVar(&opts.listen, "listen", "127.0.0.1:8080", "Controller HTTP listen address for starter env and instructions")
	fs.StringVar(&opts.publicURL, "public-url", os.Getenv("LATTICEVE_PUBLIC_URL"), "External controller base URL written to the starter env file")
	fs.BoolVar(&opts.force, "force", false, "Overwrite --env-file if it already exists")
	fs.BoolVar(&opts.skipToken, "skip-token", false, "Skip issuing a one-time setup token")
	if err := fs.Parse(args); err != nil {
		return initOptions{}, fmt.Errorf("usage: latticeve init [--database-url DSN] [--agent-ca-dir DIR] [--env-file PATH] [--listen ADDR] [--public-url URL] [--force] [--skip-token]: %w", err)
	}
	if fs.NArg() > 0 {
		return initOptions{}, fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	opts.publicURL = strings.TrimSpace(opts.publicURL)
	if opts.publicURL != "" && !strings.HasPrefix(opts.publicURL, "https://") && !strings.HasPrefix(opts.publicURL, "http://") {
		return initOptions{}, errors.New("--public-url must start with http:// or https://")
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
	if opts.agentCADir != "" {
		b.WriteString("# Enable with LATTICEVE_TLS_CERT_FILE and LATTICEVE_TLS_KEY_FILE for HTTPS + agent mTLS:\n")
		fmt.Fprintf(&b, "# LATTICEVE_AGENT_CA_CERT_FILE=%s\n", filepath.Join(opts.agentCADir, "host-agent-ca.crt"))
		fmt.Fprintf(&b, "# LATTICEVE_AGENT_CA_KEY_FILE=%s\n", filepath.Join(opts.agentCADir, "host-agent-ca.key"))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}
