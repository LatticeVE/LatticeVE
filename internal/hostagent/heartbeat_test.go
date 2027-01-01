package hostagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestHeartbeatClientSendsHostIdentityAndCapabilities(t *testing.T) {
	ca, _, _, _ := createTestCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostID := "00000000-0000-4000-8000-000000000001"
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}, URIs: mustHostURI(t, hostID)}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue(hostID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.X509KeyPair(issued.PEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, key)}))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(clientCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if identity, err := HostIDFromCertificate(leaf); err != nil || identity != hostID {
		t.Fatalf("client certificate identity=%q err=%v", identity, err)
	}
	client, err := NewHeartbeatClient("https://controller.example", clientCert, ca.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	var received bool
	client.client.Transport = heartbeatRoundTripper(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.String() != "https://controller.example/api/agent/v1/heartbeat" || r.Header.Get("Content-Type") != "application/json" || !strings.Contains(string(body), `"kvm_available":true`) {
			t.Errorf("request method=%s url=%s headers=%v body=%s err=%v", r.Method, r.URL, r.Header, body, err)
		}
		received = true
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"host":{"id":"` + hostID + `"}}`)), Header: make(http.Header), Request: r}, nil
	})
	caps := Capabilities{Architecture: "amd64", CPUs: 4, MemoryBytes: 8 << 30, KVMAvailable: true, LibvirtVersion: "libvirt 10"}
	if err := client.Send(context.Background(), "0.1.0", caps); err != nil {
		t.Fatal(err)
	}
	if !received {
		t.Fatal("controller did not receive heartbeat")
	}
	for _, tc := range []struct {
		version string
		caps    Capabilities
	}{
		{"bad\x00version", caps},
		{"0.1.0", Capabilities{Architecture: "amd64", CPUs: 65537, MemoryBytes: 1024}},
	} {
		if err := client.Send(context.Background(), tc.version, tc.caps); err == nil {
			t.Errorf("accepted invalid heartbeat: %#v", tc)
		}
	}
	if err := client.Send(context.Background(), "0.1.0", Capabilities{Architecture: "amd64", CPUs: 1, MemoryBytes: 1024, KVMAvailable: true}); err != nil {
		t.Fatalf("KVM without libvirt should be reportable as discovered: %v", err)
	}
}

func TestHeartbeatClientRunningVMIDsAndFencibleVMIDs(t *testing.T) {
	ca, _, _, _ := createTestCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostID := "00000000-0000-4000-8000-000000000001"
	vmID := "11111111-1111-4111-8111-111111111111"
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}, URIs: mustHostURI(t, hostID)}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue(hostID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.X509KeyPair(issued.PEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, key)}))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewHeartbeatClient("https://controller.example", clientCert, ca.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	baseCaps := Capabilities{Architecture: "amd64", CPUs: 4, MemoryBytes: 8 << 30, KVMAvailable: true, LibvirtVersion: "libvirt 10"}
	var lastBody string
	var nextResp string
	client.client.Transport = heartbeatRoundTripper(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		lastBody = string(body)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(nextResp)), Header: make(http.Header), Request: r}, nil
	})

	nextResp = `{"host":{"id":"` + hostID + `"}}`
	resp, err := client.SendWithResponse(context.Background(), "0.4.0", baseCaps)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(lastBody, `"running_vm_ids"`) {
		t.Fatalf("nil RunningVMIDs should be omitted from payload: %s", lastBody)
	}
	if resp.FencibleVMIDs != nil {
		t.Fatalf("absent fencible_vm_ids should decode as nil, got %#v", resp.FencibleVMIDs)
	}

	empty := []string{}
	capsEmpty := baseCaps
	capsEmpty.RunningVMIDs = &empty
	nextResp = `{"host":{"id":"` + hostID + `"},"fencible_vm_ids":[],"failover_delay_seconds":300}`
	resp, err = client.SendWithResponse(context.Background(), "0.4.0", capsEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastBody, `"running_vm_ids":[]`) {
		t.Fatalf("non-nil empty RunningVMIDs must serialize as []: %s", lastBody)
	}
	if resp.FencibleVMIDs == nil || len(*resp.FencibleVMIDs) != 0 || resp.FailoverDelaySeconds != 300 {
		t.Fatalf("unexpected empty fencible response: %#v", resp)
	}

	running := []string{vmID}
	capsWithVM := baseCaps
	capsWithVM.RunningVMIDs = &running
	nextResp = `{"host":{"id":"` + hostID + `"},"fencible_vm_ids":["` + vmID + `"],"failover_delay_seconds":300}`
	resp, err = client.SendWithResponse(context.Background(), "0.4.0", capsWithVM)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastBody, `"running_vm_ids":["`+vmID+`"]`) {
		t.Fatalf("expected running_vm_ids in payload: %s", lastBody)
	}
	if resp.FencibleVMIDs == nil || len(*resp.FencibleVMIDs) != 1 || (*resp.FencibleVMIDs)[0] != vmID {
		t.Fatalf("unexpected fencible_vm_ids: %#v", resp.FencibleVMIDs)
	}
}

func TestLibvirtVersionTruncatesRunesSafely(t *testing.T) {
	input := strings.Repeat("é", 150)
	got := libvirtVersion(input)
	if !utf8.ValidString(got) || len([]rune(got)) != 128 {
		t.Fatalf("libvirtVersion produced invalid UTF-8 or wrong rune count: valid=%t runes=%d", utf8.ValidString(got), len([]rune(got)))
	}
}

type heartbeatRoundTripper func(*http.Request) (*http.Response, error)

func (f heartbeatRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestNewHeartbeatClientRequiresHTTPSAndHostCertificate(t *testing.T) {
	if _, err := NewHeartbeatClient("http://controller.example", tls.Certificate{Certificate: [][]byte{{1}}}, x509.NewCertPool()); err == nil {
		t.Fatal("accepted non-HTTPS controller URL")
	}
	if _, err := NewHeartbeatClient("https://controller.example", tls.Certificate{}, x509.NewCertPool()); err == nil {
		t.Fatal("accepted missing client certificate")
	}
}

func TestPersistRenewedCertificateChecksIdentityCAAndKeyBeforeReplacing(t *testing.T) {
	ca, _, _, _ := createTestCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostID := "00000000-0000-4000-8000-000000000001"
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "host"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue(hostID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.crt")
	if err := os.WriteFile(path, []byte("old-certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	certificate, err := persistRenewedCertificate(path, issued.PEM, hostID, key, ca.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	if identity, err := HostIDFromCertificate(certificate.Leaf); err != nil || identity != hostID {
		t.Fatalf("persisted cert identity=%q err=%v", identity, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != string(issued.PEM) {
		t.Fatalf("persisted cert bytes mismatch: err=%v", err)
	}
	if _, err := persistRenewedCertificate(path, issued.PEM, "00000000-0000-4000-8000-000000000002", key, ca.CertPool()); err == nil {
		t.Fatal("accepted certificate for a different host")
	}
	contents, err = os.ReadFile(path)
	if err != nil || string(contents) != string(issued.PEM) {
		t.Fatalf("invalid renewal changed existing certificate: err=%v", err)
	}
}

func mustHostURI(t *testing.T, hostID string) []*url.URL {
	t.Helper()
	u, err := url.Parse("spiffe://latticeve/host/" + hostID)
	if err != nil {
		t.Fatal(err)
	}
	return []*url.URL{u}
}

func mustECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
