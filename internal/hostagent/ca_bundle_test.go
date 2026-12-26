package hostagent

import (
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

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestPersistCABundleAndNeedsCARotationRenewal(t *testing.T) {
	ca1CertPEM, ca1KeyPEM, err := GenerateCertificateAuthority()
	if err != nil {
		t.Fatal(err)
	}
	ca2CertPEM, _, err := GenerateCertificateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	ca1File := filepath.Join(dir, "ca1.crt")
	ca1KeyFile := filepath.Join(dir, "ca1.key")
	if err := os.WriteFile(ca1File, ca1CertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca1KeyFile, ca1KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	ca1, err := LoadCertificateAuthority(ca1File, ca1KeyFile)
	if err != nil {
		t.Fatal(err)
	}

	// Issue a host cert from ca1.
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}}, hostKey)
	issued, err := ca1.Issue("00000000-0000-4000-8000-000000000001", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(issued.PEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	fp1, _ := ca1.CertificateFingerprint()
	ca2Block, _ := pem.Decode(ca2CertPEM)
	ca2Cert, _ := x509.ParseCertificate(ca2Block.Bytes)
	fp2 := [32]byte{}
	if sum := x509.Certificate(*ca2Cert).Raw; len(sum) > 0 {
		bundlePEM := append(append([]byte(nil), ca1CertPEM...), ca2CertPEM...)
		bundlePath := filepath.Join(dir, "bundle.crt")
		if err := os.WriteFile(bundlePath, ca1CertPEM, 0600); err != nil {
			t.Fatal(err)
		}
		pool, err := PersistCABundle(bundlePath, bundlePEM)
		if err != nil || pool == nil {
			t.Fatalf("PersistCABundle err=%v", err)
		}
		// While ca1 is active, renewal is not forced.
		if NeedsCARotationRenewal(leaf, catalog.AgentCABundle{
			ActiveFingerprint: hex.EncodeToString(fp1[:]),
			BundlePEM:         string(bundlePEM),
		}) {
			t.Fatal("should not force renewal when active CA matches leaf issuer")
		}
		// When ca2 is promoted active, renewal IS forced.
		fp2 = sha256.Sum256(ca2Cert.Raw)
		if !NeedsCARotationRenewal(leaf, catalog.AgentCABundle{
			ActiveFingerprint: hex.EncodeToString(fp2[:]),
			BundlePEM:         string(bundlePEM),
		}) {
			t.Fatal("expected forced renewal after CA2 promotion")
		}
	}
}
