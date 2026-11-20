package main

import (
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
