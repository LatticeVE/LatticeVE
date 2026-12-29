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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/hostagent"
)

type fakeHostAgentCAStore struct {
	activeFingerprint string
}

func (s *fakeHostAgentCAStore) TrustedAgentCABundle(context.Context) (catalog.AgentCABundle, error) {
	return catalog.AgentCABundle{ActiveFingerprint: s.activeFingerprint}, nil
}

func writeTestCA(t *testing.T, dir string) (string, *hostagent.CertificateAuthority) {
	t.Helper()
	certPEM, keyPEM, err := hostagent.GenerateCertificateAuthority()
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "host-agent-ca.crt")
	keyFile := filepath.Join(dir, "host-agent-ca.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ca, err := hostagent.LoadCertificateAuthority(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := ca.CertificateFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(fingerprint[:]), ca
}

func testHostCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func parseLeafCertificate(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("issued certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func parseCACertificate(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	return parseLeafCertificate(t, certPEM)
}

func TestDynamicHostAgentCAReloadsOnPromotion(t *testing.T) {
	dir := t.TempDir()
	firstFP, firstCA := writeTestCA(t, dir)
	certFile := filepath.Join(dir, "host-agent-ca.crt")
	keyFile := filepath.Join(dir, "host-agent-ca.key")
	store := &fakeHostAgentCAStore{activeFingerprint: firstFP}
	provider := newDynamicHostAgentCA(certFile, keyFile, store, firstCA)
	ctx := context.Background()
	hostID := "00000000-0000-4000-8000-000000000101"
	csr := testHostCSR(t)

	firstIssued, err := provider.IssueContext(ctx, hostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseLeafCertificate(t, firstIssued.PEM).CheckSignatureFrom(parseCACertificate(t, firstCA.CertificatePEM())); err != nil {
		t.Fatalf("initial certificate not signed by initial CA: %v", err)
	}

	// Replace CA files before promotion: the running service must keep signing
	// with the still-active CA until the database active fingerprint changes.
	secondFP, secondCA := writeTestCA(t, dir)
	stillFirst, err := provider.IssueContext(ctx, hostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseLeafCertificate(t, stillFirst.PEM).CheckSignatureFrom(parseCACertificate(t, firstCA.CertificatePEM())); err != nil {
		t.Fatalf("pre-promotion certificate was not signed by active CA: %v", err)
	}

	store.activeFingerprint = secondFP
	promoted, err := provider.IssueContext(ctx, hostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseLeafCertificate(t, promoted.PEM).CheckSignatureFrom(parseCACertificate(t, secondCA.CertificatePEM())); err != nil {
		t.Fatalf("post-promotion certificate not signed by promoted CA: %v", err)
	}
	if string(provider.CertificatePEM(ctx)) != string(secondCA.CertificatePEM()) {
		t.Fatal("dynamic CA PEM did not follow promoted CA")
	}

	wrong := sha256.Sum256([]byte("missing CA material"))
	store.activeFingerprint = hex.EncodeToString(wrong[:])
	if _, err := provider.IssueContext(ctx, hostID, csr); err == nil {
		t.Fatal("signed with CA files that do not match the active database CA")
	}
	if provider.CertificatePEM(ctx) != nil {
		t.Fatal("published a CA PEM that does not match the active database CA")
	}
}

func TestStarterEnvLocalAdminBootstrapMatchesTLSListener(t *testing.T) {
	opts := initOptions{databaseURL: "postgres://u:p@127.0.0.1:5432/latticeve", listen: "0.0.0.0:8443", tlsDir: "/etc/latticeve/pki"}
	dir := t.TempDir()
	envPath := filepath.Join(dir, "controller.env")
	// Ensure an explicit auto resolution enables local admin for TLS bootstrap.
	opts.localAdmin = "auto"
	if err := writeStarterEnvFile(envPath, opts); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if !containsLine(string(raw), "LATTICEVE_LOCAL_ADMIN=true") {
		t.Fatalf("TLS bootstrap env did not enable local admin:\n%s", raw)
	}
}

func containsLine(text, line string) bool {
	for _, candidate := range splitLines(text) {
		if candidate == line {
			return true
		}
	}
	return false
}

func splitLines(text string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			lines = append(lines, text[start:i])
			start = i + 1
		}
	}
	if start < len(text) {
		lines = append(lines, text[start:])
	}
	return lines
}

func TestDynamicHostAgentCAConcurrentIssue(t *testing.T) {
	dir := t.TempDir()
	fp, ca := writeTestCA(t, dir)
	store := &fakeHostAgentCAStore{activeFingerprint: fp}
	provider := newDynamicHostAgentCA(filepath.Join(dir, "host-agent-ca.crt"), filepath.Join(dir, "host-agent-ca.key"), store, ca)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	csr := testHostCSR(t)
	errs := make(chan error, 8)
	for range cap(errs) {
		go func() {
			_, err := provider.IssueContext(ctx, "00000000-0000-4000-8000-000000000102", csr)
			errs <- err
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent issue failed: %v", err)
		}
	}
}
