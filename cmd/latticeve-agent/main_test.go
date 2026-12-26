package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

type fakeRenewer struct{ calls int }

func (f *fakeRenewer) Renew(context.Context, string, crypto.Signer, *x509.CertPool) error {
	f.calls++
	return nil
}

func TestMaybeRenewCertificatePreservesCurrentOnReloadFailure(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "host"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	current := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	renewer := &fakeRenewer{}
	missing := filepath.Join(t.TempDir(), "missing")
	got, err := maybeRenewCertificate(context.Background(), renewer, current, missing+".crt", missing+".key", key, x509.NewCertPool(), false)
	if err == nil {
		t.Fatal("expected reload error for missing certificate files")
	}
	if len(got.Certificate) != 1 || renewer.calls != 1 {
		t.Fatalf("expected original certificate preserved, got %d certs and %d calls", len(got.Certificate), renewer.calls)
	}
	got2, err2 := maybeRenewCertificate(context.Background(), renewer, got, missing+".crt", missing+".key", key, x509.NewCertPool(), false)
	if err2 == nil || len(got2.Certificate) != 1 || renewer.calls != 2 {
		t.Fatalf("second attempt failed unexpectedly: len=%d calls=%d err=%v", len(got2.Certificate), renewer.calls, err2)
	}
}
