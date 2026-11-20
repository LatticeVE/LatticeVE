package hostagent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIssueBindsCertificateIdentityToRegisteredHost(t *testing.T) {
	ca, _, _, _ := createTestCA(t)
	fingerprint, err := ca.CertificateFingerprint()
	if err != nil || fingerprint != sha256.Sum256(ca.certificate.Raw) {
		t.Fatalf("CA fingerprint=%x err=%v", fingerprint, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	maliciousURI, _ := url.Parse("spiffe://attacker/host/other")
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "attacker"}, DNSNames: []string{"attacker.example"}, URIs: []*url.URL{maliciousURI}}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue("00000000-0000-4000-8000-000000000001", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(issued.PEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "spiffe://latticeve/host/00000000-0000-4000-8000-000000000001" || len(cert.DNSNames) != 0 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("issued certificate has unexpected identity or usages: %#v", cert)
	}
	if cert.SerialNumber.Text(16) != issued.Serial || issued.NotAfter.Unix() != cert.NotAfter.Unix() {
		t.Fatal("certificate metadata differs from issue result")
	}
	if cert.NotAfter.After(ca.certificate.NotAfter) {
		t.Fatal("host certificate outlives its issuing CA")
	}
}

func TestCreateCertificateAuthorityFilesIsSecureAndNoOverwrite(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "pki")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	certificateFile, keyFile, err := CreateCertificateAuthorityFiles(directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertificateAuthority(certificateFile, keyFile); err != nil {
		t.Fatalf("generated CA is not loadable: %v", err)
	}
	for _, path := range []string{certificateFile, keyFile} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("permissions for %s: mode=%v err=%v", path, info, err)
		}
	}
	if _, _, err := CreateCertificateAuthorityFiles(directory); err == nil {
		t.Fatal("overwrote existing installation CA")
	}
}

func TestIssueRejectsInvalidCSRAndHostID(t *testing.T) {
	ca, key, _, _ := createTestCA(t)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	badSignature := append([]byte(nil), csrDER...)
	badSignature[len(badSignature)-1] ^= 0xff
	for _, tc := range []struct {
		host string
		csr  []byte
	}{
		{"bad", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})},
		{"00000000-0000-4000-8000-000000000001", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: badSignature})},
	} {
		if _, err := ca.Issue(tc.host, tc.csr); err == nil {
			t.Fatalf("accepted invalid enrollment input %#v", tc)
		}
	}
}

func TestLoadCARejectsNonCAAndMismatchedKey(t *testing.T) {
	_, _, cert, key := createTestCA(t)
	_, _, _, otherKey := createTestCA(t)
	if _, err := LoadCertificateAuthority(cert, otherKey); err == nil {
		t.Fatal("accepted CA certificate with mismatched key")
	}
	if _, err := LoadCertificateAuthority(key, cert); err == nil {
		t.Fatal("accepted swapped certificate and key files")
	}
}

func createTestCA(t *testing.T) (*CertificateAuthority, *ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "test host agent CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadCertificateAuthority(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key, certFile, keyFile
}
