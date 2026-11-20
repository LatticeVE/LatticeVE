package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/controller"
	"github.com/latticeve/latticeve/internal/database"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 || (os.Args[1] != "serve" && os.Args[1] != "migrate") {
		return errors.New("usage: latticeve serve|migrate")
	}
	dsn := os.Getenv("LATTICEVE_DATABASE_URL")
	if dsn == "" {
		return errors.New("LATTICEVE_DATABASE_URL is required")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	defer pool.Close()
	if os.Args[1] == "migrate" {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return database.Migrate(ctx, pool)
	}
	address, err := loopbackAddress(os.Getenv("LATTICEVE_LISTEN"))
	if err != nil {
		return err
	}
	check := func(ctx context.Context) error { return database.Ready(ctx, pool) }
	startup, stop := context.WithTimeout(ctx, 5*time.Second)
	err = check(startup)
	stop()
	if err != nil {
		return errors.New("LatticeVE database is unavailable or not migrated")
	}
	authenticator, err := oauth2IntrospectorFromEnv()
	if err != nil {
		return err
	}
	catalogStore := database.NewCatalog(pool)
	policy := authz.New(pool)
	srv := &http.Server{Addr: address, Handler: controller.Handler(check, catalogStore, catalogStore, catalogStore, catalogStore, authenticator, policy, policy), ReadHeaderTimeout: 5 * time.Second}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		err := srv.Shutdown(shutdown)
		if err != nil {
			_ = srv.Close()
		}
		serveErr := <-done
		if err != nil {
			return err
		}
		if !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	}
}

func oauth2IntrospectorFromEnv() (*authn.Introspector, error) {
	config := authn.IntrospectionConfig{
		Endpoint:     os.Getenv("LATTICEVE_OAUTH2_INTROSPECTION_URL"),
		ClientID:     os.Getenv("LATTICEVE_OAUTH2_CLIENT_ID"),
		ClientSecret: os.Getenv("LATTICEVE_OAUTH2_CLIENT_SECRET"),
		Issuer:       os.Getenv("LATTICEVE_OAUTH2_ISSUER"),
		Audience:     os.Getenv("LATTICEVE_OAUTH2_AUDIENCE"),
	}
	values := []string{config.Endpoint, config.ClientID, config.ClientSecret, config.Issuer, config.Audience}
	configured := 0
	for _, value := range values {
		if value != "" {
			configured++
		}
	}
	if configured == 0 {
		return nil, nil
	}
	if configured != len(values) {
		return nil, errors.New("OAuth2 introspection requires URL, client credentials, issuer, and audience")
	}
	introspector, err := authn.NewIntrospector(config)
	if err != nil {
		return nil, fmt.Errorf("invalid OAuth2 introspection configuration: %w", err)
	}
	return introspector, nil
}

func loopbackAddress(address string) (string, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Addr().Zone() != "" || endpoint.Port() == 0 {
		return "", errors.New("LATTICEVE_LISTEN must be an explicit loopback IP and nonzero port")
	}
	return address, nil
}
