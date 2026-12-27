package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/database"
)

func localAdminEnabled(address, override string) (bool, error) {
	if override != "" {
		enabled, err := strconv.ParseBool(override)
		if err != nil {
			return false, errors.New("LATTICEVE_LOCAL_ADMIN must be true or false")
		}
		return enabled, nil
	}
	endpoint, err := netip.ParseAddrPort(address)
	return err == nil && endpoint.Addr().Unmap().IsLoopback(), nil
}

func issueLocalAccessCode(ctx context.Context, pool *pgxpool.Pool, command string) error {
	purpose := authn.LocalAccessSetup
	if command == "login-token" {
		purpose = authn.LocalAccessLogin
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := database.Ready(ctx, pool); err != nil {
		return errors.New("LatticeVE database is unavailable or not migrated; run latticeve migrate")
	}
	var code [authn.LocalAccessCodeBytes]byte
	if _, err := rand.Read(code[:]); err != nil {
		return fmt.Errorf("generate local access code: %w", err)
	}
	hash := sha256.Sum256(code[:])
	err := database.NewCatalog(pool).IssueLocalAccessCode(ctx, purpose, hash[:])
	if errors.Is(err, catalog.ErrConflict) {
		if purpose == authn.LocalAccessSetup {
			return errors.New("initial setup is closed: an administrator already exists or local setup already ran")
		}
		return errors.New("local administrator sign-in requires an active administrator created through initial setup")
	}
	if err != nil {
		return fmt.Errorf("issue local access code: %w", err)
	}
	_, err = fmt.Fprintln(os.Stdout, base64.RawURLEncoding.EncodeToString(code[:]))
	return err
}
