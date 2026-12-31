package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/database"
	"golang.org/x/term"
)

type createAdminConfig struct {
	username           string
	email              string
	displayName        string
	mustChangePassword bool
	allowExisting      bool
	passwordStdin      bool
	passwordFile       string
}

func parseCreateAdminFlags(args []string) (createAdminConfig, error) {
	var cfg createAdminConfig
	fs := flag.NewFlagSet("create-admin", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&cfg.username, "username", "", "Local administrator username (2-64 chars: a-z, 0-9, ., _, -)")
	fs.StringVar(&cfg.email, "email", "", "Optional administrator email address")
	fs.StringVar(&cfg.displayName, "display-name", "", "Optional display name")
	fs.BoolVar(&cfg.mustChangePassword, "must-change-password", false, "Require password change on first sign-in")
	fs.BoolVar(&cfg.allowExisting, "allow-existing", false, "Allow creating an additional admin when an active system_admin already exists")
	fs.BoolVar(&cfg.passwordStdin, "password-stdin", false, "Read password from stdin instead of prompting interactively")
	fs.StringVar(&cfg.passwordFile, "password-file", "", "Read password from a file instead of prompting interactively")
	if err := fs.Parse(args); err != nil {
		return createAdminConfig{}, err
	}
	if fs.NArg() > 0 {
		return createAdminConfig{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(cfg.username) == "" {
		return createAdminConfig{}, errors.New("--username is required")
	}
	if _, err := authn.ValidateUsername(cfg.username); err != nil {
		return createAdminConfig{}, fmt.Errorf("invalid --username: %w", err)
	}
	if cfg.passwordStdin && strings.TrimSpace(cfg.passwordFile) != "" {
		return createAdminConfig{}, errors.New("specify at most one of --password-stdin or --password-file")
	}
	return cfg, nil
}

func readLinePassword(r io.Reader) (string, error) {
	lr := io.LimitReader(r, 1024)
	br := bufio.NewReader(lr)
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	pw := strings.TrimRight(line, "\r\n")
	if err := authn.ValidatePassword(pw); err != nil {
		return "", err
	}
	return pw, nil
}

func readCreateAdminPassword(cfg createAdminConfig, stdin io.Reader, stderr io.Writer, isTTY func() bool, readHidden func() ([]byte, error)) (string, error) {
	if path := strings.TrimSpace(cfg.passwordFile); path != "" {
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("open --password-file: %w", err)
		}
		defer f.Close()
		return readLinePassword(f)
	}
	if cfg.passwordStdin {
		return readLinePassword(stdin)
	}
	if !isTTY() {
		return "", errors.New("stdin is not a terminal; use --password-stdin or --password-file")
	}
	fmt.Fprint(stderr, "Password (min 12 characters): ")
	first, err := readHidden()
	fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	pw := string(first)
	if err := authn.ValidatePassword(pw); err != nil {
		return "", err
	}
	fmt.Fprint(stderr, "Confirm password: ")
	second, err := readHidden()
	fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("read password confirmation: %w", err)
	}
	if pw != string(second) {
		return "", errors.New("passwords do not match")
	}
	return pw, nil
}

func runCreateAdmin(args []string) error {
	cfg, err := parseCreateAdminFlags(args)
	if err != nil {
		return err
	}
	dsn := os.Getenv("LATTICEVE_DATABASE_URL")
	if dsn == "" {
		return errors.New("LATTICEVE_DATABASE_URL is required")
	}
	password, err := readCreateAdminPassword(
		cfg,
		os.Stdin,
		os.Stderr,
		func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) },
	)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	defer pool.Close()

	opCtx, opCancel := context.WithTimeout(ctx, 15*time.Second)
	defer opCancel()
	user, err := database.NewCatalog(pool).BootstrapLocalAdmin(opCtx, catalog.LocalUserCreateSpec{
		Username:           cfg.username,
		Password:           password,
		Email:              cfg.email,
		DisplayName:        cfg.displayName,
		SystemRole:         "system_admin",
		MustChangePassword: cfg.mustChangePassword,
	}, cfg.allowExisting)
	if err != nil {
		return err
	}
	if user.MustChangePassword {
		fmt.Printf("Created local system administrator %q (password change required on first sign-in).\n", user.Username)
	} else {
		fmt.Printf("Created local system administrator %q.\n", user.Username)
	}
	return nil
}

func parseResetPasswordFlags(args []string) (createAdminConfig, error) {
	var cfg createAdminConfig
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&cfg.username, "username", "", "Local username whose password to reset")
	fs.BoolVar(&cfg.mustChangePassword, "must-change-password", false, "Require password change on next sign-in")
	fs.BoolVar(&cfg.passwordStdin, "password-stdin", false, "Read new password from stdin instead of prompting interactively")
	fs.StringVar(&cfg.passwordFile, "password-file", "", "Read new password from a file instead of prompting interactively")
	if err := fs.Parse(args); err != nil {
		return createAdminConfig{}, err
	}
	if fs.NArg() > 0 {
		return createAdminConfig{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(cfg.username) == "" {
		return createAdminConfig{}, errors.New("--username is required")
	}
	if _, err := authn.ValidateUsername(cfg.username); err != nil {
		return createAdminConfig{}, fmt.Errorf("invalid --username: %w", err)
	}
	if cfg.passwordStdin && strings.TrimSpace(cfg.passwordFile) != "" {
		return createAdminConfig{}, errors.New("specify at most one of --password-stdin or --password-file")
	}
	return cfg, nil
}

func runResetPassword(args []string) error {
	cfg, err := parseResetPasswordFlags(args)
	if err != nil {
		return err
	}
	dsn := os.Getenv("LATTICEVE_DATABASE_URL")
	if dsn == "" {
		return errors.New("LATTICEVE_DATABASE_URL is required")
	}
	password, err := readCreateAdminPassword(
		cfg,
		os.Stdin,
		os.Stderr,
		func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) },
	)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	defer pool.Close()

	opCtx, opCancel := context.WithTimeout(ctx, 15*time.Second)
	defer opCancel()
	user, err := database.NewCatalog(pool).ResetLocalUserPasswordCLI(opCtx, cfg.username, password, cfg.mustChangePassword)
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("Reset password for local user %q (cleared lockout and revoked active sessions and API keys).", user.Username)
	if user.MustChangePassword {
		msg += " Password change required on next sign-in."
	}
	if user.State != "active" {
		msg += fmt.Sprintf(" Note: account state is currently %q.", user.State)
	}
	fmt.Println(msg)
	return nil
}
