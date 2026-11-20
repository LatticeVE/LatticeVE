package main

import (
	"context"
	"crypto/tls"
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
	"github.com/latticeve/latticeve/internal/hostagent"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) == 4 && os.Args[1] == "agent-ca" && os.Args[2] == "init" {
		return initializeAgentCA(os.Args[3])
	}
	if len(os.Args) != 2 || (os.Args[1] != "serve" && os.Args[1] != "migrate") {
		return errors.New("usage: latticeve serve|migrate | latticeve agent-ca init <directory>")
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
	address, tlsConfig, useTLS, err := httpListenerConfig(os.Getenv("LATTICEVE_LISTEN"), os.Getenv("LATTICEVE_TLS_CERT_FILE"), os.Getenv("LATTICEVE_TLS_KEY_FILE"))
	if err != nil {
		return err
	}
	caCertFile, caKeyFile := os.Getenv("LATTICEVE_AGENT_CA_CERT_FILE"), os.Getenv("LATTICEVE_AGENT_CA_KEY_FILE")
	var enrollment *controller.HostEnrollmentService
	var agentCAFingerprint []byte
	if caCertFile != "" || caKeyFile != "" {
		if caCertFile == "" || caKeyFile == "" || !useTLS {
			return errors.New("host-agent CA requires both CA files and an HTTPS listener")
		}
		ca, err := hostagent.LoadCertificateAuthority(caCertFile, caKeyFile)
		if err != nil {
			return err
		}
		fingerprint, err := ca.CertificateFingerprint()
		if err != nil {
			return err
		}
		agentCAFingerprint = append([]byte(nil), fingerprint[:]...)
		tlsConfig.ClientCAs = ca.CertPool()
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
		enrollment, err = controller.NewHostEnrollmentService(database.NewCatalog(pool), ca)
		if err != nil {
			return err
		}
	}
	check := func(ctx context.Context) error { return database.Ready(ctx, pool) }
	startup, stop := context.WithTimeout(ctx, 5*time.Second)
	err = check(startup)
	stop()
	if err != nil {
		return errors.New("LatticeVE database is unavailable or not migrated")
	}
	identityCtx, identityCancel := context.WithTimeout(ctx, 5*time.Second)
	err = database.ValidateHostAgentCA(identityCtx, pool, agentCAFingerprint)
	identityCancel()
	if err != nil {
		return fmt.Errorf("validate installation identity: %w", err)
	}
	authenticator, err := oauth2IntrospectorFromEnv()
	if err != nil {
		return err
	}
	if useTLS && authenticator == nil {
		return errors.New("OAuth2 introspection must be configured before enabling a non-loopback TLS listener")
	}
	catalogStore := database.NewCatalog(pool)
	unreachableAfter, err := hostUnreachableAfter(os.Getenv("LATTICEVE_HOST_UNREACHABLE_AFTER"))
	if err != nil {
		return err
	}
	go controller.RunHostLiveness(ctx, catalogStore, unreachableAfter, func(err error) {
		log.Printf("host liveness sweep failed: %v", err)
	})
	policy := authz.New(pool)
	apiHandler := controller.Handler(check, catalogStore, catalogStore, catalogStore, catalogStore, authenticator, policy, policy)
	if enrollment != nil {
		apiHandler = controller.Handler(check, catalogStore, catalogStore, catalogStore, catalogStore, authenticator, policy, policy, enrollment)
	}
	srv := &http.Server{Addr: address, Handler: apiHandler, ReadHeaderTimeout: 5 * time.Second, TLSConfig: tlsConfig}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		if useTLS {
			done <- srv.ServeTLS(listener, os.Getenv("LATTICEVE_TLS_CERT_FILE"), os.Getenv("LATTICEVE_TLS_KEY_FILE"))
			return
		}
		done <- srv.Serve(listener)
	}()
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

func initializeAgentCA(directory string) error {
	if directory == "" {
		return errors.New("agent CA output directory is required")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create agent CA directory: %w", err)
	}
	certificateFile, keyFile, err := hostagent.CreateCertificateAuthorityFiles(directory)
	if err != nil {
		return err
	}
	fmt.Printf("Created host-agent CA certificate: %s\n", certificateFile)
	fmt.Printf("Created host-agent CA private key: %s\n", keyFile)
	return nil
}

func hostUnreachableAfter(raw string) (time.Duration, error) {
	if raw == "" {
		return 3 * time.Minute, nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < 30*time.Second || duration > time.Hour {
		return 0, errors.New("LATTICEVE_HOST_UNREACHABLE_AFTER must be between 30s and 1h")
	}
	return duration, nil
}

func httpListenerConfig(address, certFile, keyFile string) (string, *tls.Config, bool, error) {
	if certFile == "" && keyFile == "" {
		listenAddress, err := loopbackAddress(address)
		return listenAddress, nil, false, err
	}
	if certFile == "" || keyFile == "" {
		return "", nil, false, errors.New("both TLS certificate and key files are required")
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || endpoint.Addr().Zone() != "" || endpoint.Port() == 0 {
		return "", nil, false, errors.New("TLS LATTICEVE_LISTEN must be an explicit IP address and nonzero port")
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return "", nil, false, errors.New("invalid TLS certificate or key pair")
	}
	return address, &tls.Config{MinVersion: tls.VersionTLS13}, true, nil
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
