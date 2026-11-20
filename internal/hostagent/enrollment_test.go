package hostagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestEnrollmentClientPersistsVerifiedCredentialsWithoutOverwrite(t *testing.T) {
	ca, _, _, _ := createTestCA(t)
	client, err := NewEnrollmentClient("https://controller.example", ca.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	hostID := "00000000-0000-4000-8000-000000000001"
	requests := 0
	client.client.Transport = heartbeatRoundTripper(func(request *http.Request) (*http.Response, error) {
		requests++
		var body struct {
			Token string `json:"token"`
			CSR   string `json:"csr_pem"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil || body.Token == "" || request.URL.Path != "/api/agent/v1/enroll" {
			t.Fatalf("enrollment request token=%q csr_len=%d path=%q err=%v", body.Token, len(body.CSR), request.URL.Path, err)
		}
		issued, err := ca.Issue(hostID, []byte(body.CSR))
		if err != nil {
			t.Fatal(err)
		}
		responseBody, _ := json.Marshal(map[string]string{"certificate_pem": string(issued.PEM)})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(responseBody)), Header: make(http.Header), Request: request}, nil
	})
	directory := t.TempDir()
	certificateFile, keyFile := filepath.Join(directory, "agent.crt"), filepath.Join(directory, "agent.key")
	if err := client.Enroll(context.Background(), "one-time-token", certificateFile, keyFile, ca.CertPool()); err != nil {
		t.Fatal(err)
	}
	certificate, err := os.ReadFile(certificateFile)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(certificate, privateKey); err != nil {
		t.Fatalf("installed certificate/key pair: %v", err)
	}
	block, _ := pem.Decode(certificate)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if identity, err := HostIDFromCertificate(leaf); err != nil || identity != hostID {
		t.Fatalf("issued identity=%q err=%v", identity, err)
	}
	for _, path := range []string{certificateFile, keyFile} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("credential permissions %s = %v, %v", path, info, err)
		}
	}
	if err := client.Enroll(context.Background(), "another-token", certificateFile, keyFile, ca.CertPool()); err == nil {
		t.Fatal("existing credentials were overwritten")
	}
	if requests != 1 {
		t.Fatalf("enrollment requests=%d, want 1", requests)
	}
}

func TestNewEnrollmentClientRequiresVerifiedHTTPS(t *testing.T) {
	if _, err := NewEnrollmentClient("http://controller.example", x509.NewCertPool()); err == nil {
		t.Fatal("accepted non-HTTPS controller URL")
	}
	if _, err := NewEnrollmentClient("https://controller.example", x509.NewCertPool()); err == nil {
		t.Fatal("accepted empty trust roots")
	}
}
