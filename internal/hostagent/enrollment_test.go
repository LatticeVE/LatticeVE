package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func newTestEnrollmentTLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func TestNewEnrollmentClientWithOptionsTLSModes(t *testing.T) {
	client, err := NewEnrollmentClientWithOptions(EnrollmentOptions{ControllerURL: "https://controller.example"})
	if err != nil {
		t.Fatalf("system roots client: %v", err)
	}
	defer client.CloseIdleConnections()
	cfg := client.client.Transport.(*http.Transport).TLSClientConfig
	if cfg.MinVersion != tls.VersionTLS13 || cfg.InsecureSkipVerify || cfg.RootCAs != nil || cfg.VerifyPeerCertificate != nil {
		t.Fatalf("unexpected system-root TLS config: %#v", cfg)
	}
	if client.client.Timeout != 10*time.Second {
		t.Fatalf("default timeout=%s, want 10s", client.client.Timeout)
	}
	timed, err := NewEnrollmentClientWithOptions(EnrollmentOptions{ControllerURL: "https://controller.example", Timeout: 3 * time.Second})
	if err != nil || timed.client.Timeout != 3*time.Second {
		t.Fatalf("custom timeout client: timeout=%v err=%v", timed, err)
	}
	timed.CloseIdleConnections()

	pinnedCA, _, _, _ := createTestCA(t)
	pinnedCACerts, err := parseCertificatePEMCerts(pinnedCA.CertificatePEM())
	if err != nil || len(pinnedCACerts) != 1 {
		t.Fatalf("parse pinned CA: %v", err)
	}
	otherCA, _, _, _ := createTestCA(t)
	otherCACerts, err := parseCertificatePEMCerts(otherCA.CertificatePEM())
	if err != nil || len(otherCACerts) != 1 {
		t.Fatalf("parse other CA: %v", err)
	}
	fingerprint := sha256.Sum256(pinnedCACerts[0].Raw)
	pinned, err := NewEnrollmentClientWithOptions(EnrollmentOptions{ControllerURL: "https://controller.example", Fingerprint: fingerprint, HasFingerprint: true})
	if err != nil {
		t.Fatalf("pinned client: %v", err)
	}
	defer pinned.CloseIdleConnections()
	pinnedConfig := pinned.client.Transport.(*http.Transport).TLSClientConfig
	if pinnedConfig.MinVersion != tls.VersionTLS13 || !pinnedConfig.InsecureSkipVerify || pinnedConfig.VerifyPeerCertificate == nil || pinnedConfig.RootCAs != nil {
		t.Fatalf("unexpected pinned TLS config: %#v", pinnedConfig)
	}
	if err := pinnedConfig.VerifyPeerCertificate([][]byte{pinnedCACerts[0].Raw}, nil); err != nil {
		t.Fatalf("exact pinned certificate rejected: %v", err)
	}
	if err := pinnedConfig.VerifyPeerCertificate([][]byte{otherCACerts[0].Raw, pinnedCACerts[0].Raw}, nil); err == nil {
		t.Fatal("pinned certificate verifier accepted an unverified leaf with appended pinned CA")
	}
	if err := pinnedConfig.VerifyPeerCertificate([][]byte{otherCACerts[0].Raw}, nil); err == nil {
		t.Fatal("pinned certificate verifier accepted a different chain")
	}

	rootsCA, _, _, _ := createTestCA(t)
	withRoots, err := NewEnrollmentClientWithOptions(EnrollmentOptions{ControllerURL: "https://controller.example", Roots: rootsCA.CertPool(), Fingerprint: fingerprint, HasFingerprint: true})
	if err != nil {
		t.Fatalf("roots+fingerprint client: %v", err)
	}
	defer withRoots.CloseIdleConnections()
	rootsConfig := withRoots.client.Transport.(*http.Transport).TLSClientConfig
	if rootsConfig.InsecureSkipVerify || rootsConfig.RootCAs == nil || rootsConfig.VerifyPeerCertificate != nil {
		t.Fatalf("roots should take precedence over pin: %#v", rootsConfig)
	}

	for index, opts := range []EnrollmentOptions{
		{ControllerURL: "http://controller.example"},
		{ControllerURL: "https://controller.example/path"},
		{ControllerURL: "https://controller.example", Roots: x509.NewCertPool()},
		{ControllerURL: "https://controller.example", HasFingerprint: true},
		{ControllerURL: "https://controller.example", Timeout: -time.Second},
	} {
		if _, err := NewEnrollmentClientWithOptions(opts); err == nil {
			t.Fatalf("invalid case %d accepted: %#v", index, opts)
		}
	}
	if _, err := NewEnrollmentClient("https://controller.example", nil); err == nil {
		t.Fatal("NewEnrollmentClient accepted nil trust roots")
	}
}

func TestFetchEnrollmentCAWithPinnedController(t *testing.T) {
	agentCA, _, _, _ := createTestCA(t)
	var response map[string]string
	server := newTestEnrollmentTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/agent/v1/enrollment-ca" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	serverCert := server.Certificate()
	sum := sha256.Sum256(serverCert.Raw)
	response = map[string]string{
		"controller_ca_pem":    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Raw})),
		"controller_ca_sha256": hex.EncodeToString(sum[:]),
		"agent_ca_pem":         string(agentCA.CertificatePEM()),
	}
	fetched, err := FetchEnrollmentCA(context.Background(), EnrollmentOptions{ControllerURL: server.URL, Fingerprint: sum, HasFingerprint: true})
	if err != nil {
		t.Fatalf("fetch pinned enrollment CA: %v", err)
	}
	if fetched.ControllerCAPEM != response["controller_ca_pem"] || fetched.ControllerCASHA256 != response["controller_ca_sha256"] || fetched.AgentCAPEM != response["agent_ca_pem"] {
		t.Fatalf("unexpected enrollment CA response: %#v", fetched)
	}
	wrong := sum
	wrong[0] ^= 0xff
	if _, err := FetchEnrollmentCA(context.Background(), EnrollmentOptions{ControllerURL: server.URL, Fingerprint: wrong, HasFingerprint: true}); err == nil {
		t.Fatal("fetch succeeded with wrong pinned fingerprint")
	}
}

func TestFetchEnrollmentCARejectsInvalidResponses(t *testing.T) {
	agentCA, _, _, _ := createTestCA(t)
	validResponse := func(cert *x509.Certificate) map[string]string {
		sum := sha256.Sum256(cert.Raw)
		return map[string]string{
			"controller_ca_pem":    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			"controller_ca_sha256": hex.EncodeToString(sum[:]),
			"agent_ca_pem":         string(agentCA.CertificatePEM()),
		}
	}
	marshal := func(t *testing.T, value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	cases := []struct {
		name   string
		status int
		body   func(cert *x509.Certificate) []byte
	}{
		{
			name:   "HTTP error",
			status: http.StatusNotFound,
			body:   func(*x509.Certificate) []byte { return []byte("not found") },
		},
		{
			name:   "malformed JSON",
			status: http.StatusOK,
			body:   func(*x509.Certificate) []byte { return []byte("{") },
		},
		{
			name:   "unknown field",
			status: http.StatusOK,
			body: func(cert *x509.Certificate) []byte {
				value := validResponse(cert)
				value["extra"] = "field"
				return marshal(t, value)
			},
		},
		{
			name:   "fingerprint mismatch",
			status: http.StatusOK,
			body: func(cert *x509.Certificate) []byte {
				value := validResponse(cert)
				value["controller_ca_sha256"] = strings.Repeat("0", 64)
				return marshal(t, value)
			},
		},
		{
			name:   "invalid controller CA PEM",
			status: http.StatusOK,
			body: func(cert *x509.Certificate) []byte {
				value := validResponse(cert)
				value["controller_ca_pem"] = "not a certificate"
				return marshal(t, value)
			},
		},
		{
			name:   "invalid controller CA fingerprint",
			status: http.StatusOK,
			body: func(cert *x509.Certificate) []byte {
				value := validResponse(cert)
				value["controller_ca_sha256"] = "zz"
				return marshal(t, value)
			},
		},
		{
			name:   "invalid agent CA PEM",
			status: http.StatusOK,
			body: func(cert *x509.Certificate) []byte {
				value := validResponse(cert)
				value["agent_ca_pem"] = "not a CA"
				return marshal(t, value)
			},
		},
		{
			name:   "oversized response",
			status: http.StatusOK,
			body:   func(*x509.Certificate) []byte { return bytes.Repeat([]byte("a"), 64*1024+1) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var server *httptest.Server
			server = newTestEnrollmentTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body(server.Certificate()))
			}))
			sum := sha256.Sum256(server.Certificate().Raw)
			_, err := FetchEnrollmentCA(context.Background(), EnrollmentOptions{ControllerURL: server.URL, Fingerprint: sum, HasFingerprint: true})
			if err == nil {
				t.Fatalf("invalid response accepted: %s", tc.name)
			}
		})
	}
}

func TestEnrollWithAgentCAUsesResponseAgentCA(t *testing.T) {
	agentCA, _, _, _ := createTestCA(t)
	controllerCA, _, _, _ := createTestCA(t)
	hostID := "00000000-0000-4000-8000-000000000011"
	requests := 0
	client, err := NewEnrollmentClient("https://controller.example", controllerCA.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	client.client.Transport = heartbeatRoundTripper(func(request *http.Request) (*http.Response, error) {
		requests++
		var body struct {
			Token string `json:"token"`
			CSR   string `json:"csr_pem"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil || body.Token != "one-time-token" || body.CSR == "" {
			t.Fatalf("unexpected enrollment request: token=%q csr_len=%d err=%v", body.Token, len(body.CSR), err)
		}
		issued, err := agentCA.Issue(hostID, []byte(body.CSR))
		if err != nil {
			t.Fatal(err)
		}
		responseBody, _ := json.Marshal(map[string]string{
			"certificate_pem": string(issued.PEM),
			"agent_ca_pem":    string(agentCA.CertificatePEM()),
		})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(responseBody)), Header: make(http.Header), Request: request}, nil
	})
	directory := t.TempDir()
	certificateFile, keyFile := filepath.Join(directory, "agent.crt"), filepath.Join(directory, "agent.key")
	returned, err := client.EnrollWithAgentCA(context.Background(), "one-time-token", certificateFile, keyFile, nil)
	if err != nil {
		t.Fatalf("enroll with response agent CA: %v", err)
	}
	if !bytes.Equal(returned, agentCA.CertificatePEM()) {
		t.Fatal("returned agent CA does not match enrollment response")
	}
	certificate, err := os.ReadFile(certificateFile)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certificate, privateKey)
	if err != nil || len(pair.Certificate) == 0 {
		t.Fatalf("installed credential pair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, err := HostIDFromCertificate(leaf); err != nil || got != hostID {
		t.Fatalf("certificate identity=%q err=%v", got, err)
	}
	if requests != 1 {
		t.Fatalf("enrollment requests=%d, want 1", requests)
	}
}

func TestEnrollWithAgentCARequiresAgentCAWhenRootsAbsent(t *testing.T) {
	controllerCA, _, _, _ := createTestCA(t)
	agentCA, _, _, _ := createTestCA(t)
	hostID := "00000000-0000-4000-8000-000000000012"
	client, err := NewEnrollmentClient("https://controller.example", controllerCA.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	client.client.Transport = heartbeatRoundTripper(func(request *http.Request) (*http.Response, error) {
		var body struct {
			CSR string `json:"csr_pem"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		issued, err := agentCA.Issue(hostID, []byte(body.CSR))
		if err != nil {
			t.Fatal(err)
		}
		responseBody, _ := json.Marshal(map[string]string{"certificate_pem": string(issued.PEM)})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(responseBody)), Header: make(http.Header), Request: request}, nil
	})
	directory := t.TempDir()
	certificateFile, keyFile := filepath.Join(directory, "agent.crt"), filepath.Join(directory, "agent.key")
	for index, roots := range []*x509.CertPool{nil, x509.NewCertPool()} {
		if _, err := client.EnrollWithAgentCA(context.Background(), "token", certificateFile, keyFile, roots); err == nil {
			t.Fatalf("case %d accepted enrollment without agent CA", index)
		}
	}
	if _, err := os.Stat(certificateFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credential written despite missing agent CA: %v", err)
	}
	if _, err := os.Stat(keyFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key written despite missing agent CA: %v", err)
	}
}

func TestEnrollWithAgentCARejectsInvalidResponseAgentCA(t *testing.T) {
	controllerCA, _, _, _ := createTestCA(t)
	agentCA, _, _, _ := createTestCA(t)
	hostID := "00000000-0000-4000-8000-000000000013"
	client, err := NewEnrollmentClient("https://controller.example", controllerCA.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	client.client.Transport = heartbeatRoundTripper(func(request *http.Request) (*http.Response, error) {
		var body struct {
			CSR string `json:"csr_pem"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		issued, err := agentCA.Issue(hostID, []byte(body.CSR))
		if err != nil {
			t.Fatal(err)
		}
		responseBody, _ := json.Marshal(map[string]string{"certificate_pem": string(issued.PEM), "agent_ca_pem": "not a CA bundle"})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(responseBody)), Header: make(http.Header), Request: request}, nil
	})
	directory := t.TempDir()
	certificateFile, keyFile := filepath.Join(directory, "agent.crt"), filepath.Join(directory, "agent.key")
	if _, err := client.EnrollWithAgentCA(context.Background(), "token", certificateFile, keyFile, nil); err == nil {
		t.Fatal("invalid response agent CA accepted")
	}
	if _, err := os.Stat(certificateFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credential written despite invalid agent CA: %v", err)
	}
}

func TestEnrollWithAgentCAUsesCallerRootsWhenProvided(t *testing.T) {
	agentCA, _, _, _ := createTestCA(t)
	otherCA, _, _, _ := createTestCA(t)
	controllerCA, _, _, _ := createTestCA(t)
	hostID := "00000000-0000-4000-8000-000000000014"
	client, err := NewEnrollmentClient("https://controller.example", controllerCA.CertPool())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	responseAgentCA := agentCA
	client.client.Transport = heartbeatRoundTripper(func(request *http.Request) (*http.Response, error) {
		var body struct {
			CSR string `json:"csr_pem"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		issued, err := agentCA.Issue(hostID, []byte(body.CSR))
		if err != nil {
			t.Fatal(err)
		}
		responseBody, _ := json.Marshal(map[string]string{
			"certificate_pem": string(issued.PEM),
			"agent_ca_pem":    string(responseAgentCA.CertificatePEM()),
		})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(responseBody)), Header: make(http.Header), Request: request}, nil
	})
	directory := t.TempDir()
	certificateFile, keyFile := filepath.Join(directory, "agent.crt"), filepath.Join(directory, "agent.key")
	if _, err := client.EnrollWithAgentCA(context.Background(), "token", certificateFile, keyFile, agentCA.CertPool()); err != nil {
		t.Fatalf("matching caller and response agent roots should verify issued certificate: %v", err)
	}
	responseAgentCA = otherCA
	secondCert, secondKey := filepath.Join(directory, "agent2.crt"), filepath.Join(directory, "agent2.key")
	if _, err := client.EnrollWithAgentCA(context.Background(), "token", secondCert, secondKey, agentCA.CertPool()); err == nil {
		t.Fatal("mismatched response agent CA was accepted despite caller roots")
	}
}

func TestVerifyPinnedCertificateRejectsUnverifiedChainElement(t *testing.T) {
	realCA, _, _, _ := createTestCA(t)
	attackerCA, _, _, _ := createTestCA(t)
	realCerts, err := parseCertificatePEMCerts(realCA.CertificatePEM())
	if err != nil || len(realCerts) != 1 {
		t.Fatalf("parse real cert: %v", err)
	}
	attackerCerts, err := parseCertificatePEMCerts(attackerCA.CertificatePEM())
	if err != nil || len(attackerCerts) != 1 {
		t.Fatalf("parse attacker cert: %v", err)
	}
	realFP := sha256.Sum256(realCerts[0].Raw)
	verifier := verifyPinnedCertificate(realFP)

	// Leaf signed by attacker with real pinned cert appended as unverified second chain element must fail.
	if err := verifier([][]byte{attackerCerts[0].Raw, realCerts[0].Raw}, nil); err == nil {
		t.Fatal("accepted unverified pinned certificate appended behind attacker leaf")
	}
	// Exact leaf match must succeed.
	if err := verifier([][]byte{realCerts[0].Raw}, nil); err != nil {
		t.Fatalf("rejected exact pinned leaf certificate: %v", err)
	}
}
