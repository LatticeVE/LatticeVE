package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/authn"
)

func TestLoopbackAddress(t *testing.T) {
	for _, tc := range []struct {
		address string
		ok      bool
	}{
		{"127.0.0.1:8080", true}, {"[::1]:8080", true},
		{":8080", false}, {"0.0.0.0:8080", false}, {"localhost:8080", false},
		{"127.0.0.1:0", false}, {"", false},
		{"127.0.0.1:http", false}, {"127.0.0.1:65536", false},
	} {
		_, err := loopbackAddress(tc.address)
		if (err == nil) != tc.ok {
			t.Fatalf("%q: %v", tc.address, err)
		}
	}
}

func TestLocalAdminEnabled(t *testing.T) {
	for _, tc := range []struct {
		address, override string
		enabled, invalid  bool
	}{
		{"127.0.0.1:8080", "", true, false},
		{"[::1]:8080", "", true, false},
		{"0.0.0.0:8443", "", false, false},
		{"[::]:8443", "true", true, false},
		{"127.0.0.1:8080", "false", false, false},
		{"127.0.0.1:8080", "typo", false, true},
	} {
		got, err := localAdminEnabled(tc.address, tc.override)
		if got != tc.enabled || (err != nil) != tc.invalid {
			t.Errorf("localAdminEnabled(%q, %q) = %t, %v", tc.address, tc.override, got, err)
		}
	}
}

func TestHTTPListenerConfigRequiresTLSCredentialsForNonLoopback(t *testing.T) {
	if _, tlsConfig, useTLS, err := httpListenerConfig("127.0.0.1:8080", "", ""); err != nil || useTLS || tlsConfig != nil {
		t.Fatalf("loopback config: tls=%v useTLS=%t err=%v", tlsConfig, useTLS, err)
	}
	for _, tc := range []struct{ address, cert, key string }{
		{"0.0.0.0:8443", "", ""},
		{"0.0.0.0:8443", "cert.pem", ""},
		{"localhost:8443", "cert.pem", "key.pem"},
	} {
		if _, _, _, err := httpListenerConfig(tc.address, tc.cert, tc.key); err == nil {
			t.Fatalf("accepted invalid TLS config %#v", tc)
		}
	}
}

func TestHTTPListenerConfigEnablesTLS13(t *testing.T) {
	certFile, keyFile := writeTestCertificate(t)
	address, config, useTLS, err := httpListenerConfig("0.0.0.0:8443", certFile, keyFile)
	if err != nil || !useTLS || config == nil || config.MinVersion != tls.VersionTLS13 || address != "0.0.0.0:8443" {
		t.Fatalf("address=%q tls=%v useTLS=%t err=%v", address, config, useTLS, err)
	}
}

func writeTestCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKey}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestOAuth2IntrospectionEnvironment(t *testing.T) {
	keys := []string{
		"LATTICEVE_OAUTH2_INTROSPECTION_URL", "LATTICEVE_OAUTH2_CLIENT_ID",
		"LATTICEVE_OAUTH2_CLIENT_SECRET", "LATTICEVE_OAUTH2_ISSUER", "LATTICEVE_OAUTH2_AUDIENCE",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
	if authenticator, err := oauth2IntrospectorFromEnv(); err != nil || authenticator != nil {
		t.Fatalf("empty OAuth config = %v, %v; want nil, nil", authenticator, err)
	}
	t.Setenv(keys[0], "https://idp.example/introspect")
	if _, err := oauth2IntrospectorFromEnv(); err == nil {
		t.Fatal("partial OAuth config accepted")
	}
	for i, value := range []string{"http://idp.example/introspect", "client", "secret", "https://idp.example", "latticeve-api"} {
		t.Setenv(keys[i], value)
	}
	if _, err := oauth2IntrospectorFromEnv(); err == nil {
		t.Fatal("non-HTTPS provider accepted")
	}
}

func TestHostUnreachableAfterConfig(t *testing.T) {
	if got, err := hostUnreachableAfter(""); err != nil || got != 3*time.Minute {
		t.Fatalf("default timeout=%s err=%v", got, err)
	}
	if got, err := hostUnreachableAfter("45s"); err != nil || got != 45*time.Second {
		t.Fatalf("configured timeout=%s err=%v", got, err)
	}
	for _, value := range []string{"invalid", "29s", "61m"} {
		if _, err := hostUnreachableAfter(value); err == nil {
			t.Errorf("accepted timeout %q", value)
		}
	}
}

type stubOIDCStateStore struct{}

func (stubOIDCStateStore) SaveOIDCState(context.Context, []byte, authn.OIDCState) error { return nil }
func (stubOIDCStateStore) ConsumeOIDCState(context.Context, []byte) (authn.OIDCState, error) {
	return authn.OIDCState{}, nil
}

func TestAuthFromEnvMultiProviderFile(t *testing.T) {
	for _, key := range []string{
		"LATTICEVE_OAUTH2_INTROSPECTION_URL", "LATTICEVE_OAUTH2_CLIENT_ID",
		"LATTICEVE_OAUTH2_CLIENT_SECRET", "LATTICEVE_OAUTH2_ISSUER", "LATTICEVE_OAUTH2_AUDIENCE",
	} {
		t.Setenv(key, "")
	}
	cfgPath := filepath.Join(t.TempDir(), "providers.json")
	cfg := `[
		{"name":"api-jwt","type":"jwt","issuer":"https://jwt.example.test","audience":"latticeve-api","jwks_url":"https://jwt.example.test/jwks"},
		{"name":"api-opaque","type":"introspection","issuer":"https://opaque.example.test","audience":"latticeve-api","endpoint":"https://opaque.example.test/introspect","client_id":"c","client_secret":"s"},
		{"name":"browser-oidc","type":"oidc","issuer":"https://oidc.example.test","client_id":"ui","client_secret":"sec","redirect_url":"https://latticeve.example/auth/callback"}
	]`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LATTICEVE_AUTH_PROVIDERS_FILE", cfgPath)
	auth, oidcMgr, err := authFromEnv(stubOIDCStateStore{})
	if err != nil || auth == nil || oidcMgr == nil {
		t.Fatalf("authFromEnv = auth=%v oidc=%v err=%v", auth, oidcMgr, err)
	}
	if len(oidcMgr.Providers()) != 1 || oidcMgr.Providers()[0] != "browser-oidc" {
		t.Fatalf("OIDC providers = %v", oidcMgr.Providers())
	}

	if err := os.WriteFile(cfgPath, []byte(`[{"name":"bad","type":"saml"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := authFromEnv(stubOIDCStateStore{}); err == nil {
		t.Fatal("accepted unsupported provider type")
	}
}

func TestRunVersion(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	for _, arg := range []string{"version", "--version", "-v"} {
		os.Args = []string{"latticeve", arg}
		if err := run(); err != nil {
			t.Fatalf("run(%q) error = %v", arg, err)
		}
	}
}

func TestConfigureDBPool(t *testing.T) {
	baseDSN := "postgres://user:pass@localhost:5432/latticeve"
	noEnv := func(string) string { return "" }

	cfg, err := pgxpool.ParseConfig(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	if err := configureDBPool(cfg, baseDSN, noEnv); err != nil {
		t.Fatalf("default configureDBPool: %v", err)
	}
	if cfg.MaxConns < 32 || cfg.MaxConns > 128 || cfg.MinConns != 4 {
		t.Fatalf("unexpected defaults: max=%d min=%d", cfg.MaxConns, cfg.MinConns)
	}

	dsnOverride := baseDSN + "?pool_max_conns=12&pool_min_conns=2"
	cfgDSN, err := pgxpool.ParseConfig(dsnOverride)
	if err != nil {
		t.Fatal(err)
	}
	if err := configureDBPool(cfgDSN, dsnOverride, noEnv); err != nil {
		t.Fatalf("dsn override configureDBPool: %v", err)
	}
	if cfgDSN.MaxConns != 12 || cfgDSN.MinConns != 2 {
		t.Fatalf("DSN pool params were overwritten: max=%d min=%d", cfgDSN.MaxConns, cfgDSN.MinConns)
	}

	cfgEnv, err := pgxpool.ParseConfig(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{"LATTICEVE_DB_MAX_CONNS": "64", "LATTICEVE_DB_MIN_CONNS": "8"}
	if err := configureDBPool(cfgEnv, baseDSN, func(k string) string { return envMap[k] }); err != nil {
		t.Fatalf("env override configureDBPool: %v", err)
	}
	if cfgEnv.MaxConns != 64 || cfgEnv.MinConns != 8 {
		t.Fatalf("unexpected env overrides: max=%d min=%d", cfgEnv.MaxConns, cfgEnv.MinConns)
	}

	for _, bad := range []map[string]string{
		{"LATTICEVE_DB_MAX_CONNS": "2"},
		{"LATTICEVE_DB_MAX_CONNS": "501"},
		{"LATTICEVE_DB_MAX_CONNS": "abc"},
		{"LATTICEVE_DB_MAX_CONNS": "10", "LATTICEVE_DB_MIN_CONNS": "11"},
		{"LATTICEVE_DB_MIN_CONNS": "-1"},
	} {
		c, _ := pgxpool.ParseConfig(baseDSN)
		if err := configureDBPool(c, baseDSN, func(k string) string { return bad[k] }); err == nil {
			t.Errorf("expected error for invalid env %v", bad)
		}
	}
}
