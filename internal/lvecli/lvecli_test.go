package lvecli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	"github.com/latticeve/latticeve/internal/catalog"
)

func TestConfigSaveLoadPermissionsAndContexts(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	var out, errBuf bytes.Buffer

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/me":
			if r.Header.Get("Authorization") != "Bearer lve_ak_test" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": "local", "subject": "admin", "principal_type": "user",
				"capabilities": map[string]any{"system_view": true, "system_admin": true},
			})
		case "/api/v1/projects":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"projects": []map[string]any{
					{"id": "11111111-1111-4111-8111-111111111111", "name": "homelab", "state": "enabled"},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
	if err := app.Run(context.Background(), []string{"--config", cfgPath, "login", "--endpoint", server.URL, "--api-key", "lve_ak_test", "--context", "lab"}); err != nil {
		t.Fatalf("login: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config permissions = %o, want 600", perm)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CurrentContext != "lab" || cfg.Contexts["lab"].ProjectID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("unexpected saved config: %+v", cfg)
	}
	out.Reset()
	if err := app.Run(context.Background(), []string{"--config", cfgPath, "login", "--endpoint", server.URL, "--api-key", "lve_ak_test", "--context", "lab", "--json"}); err != nil {
		t.Fatalf("login --json: %v", err)
	}
	if !strings.Contains(out.String(), `"system_admin": true`) || strings.Contains(out.String(), `"system_role"`) {
		t.Fatalf("unexpected login JSON: %s", out.String())
	}

	out.Reset()
	if err := app.Run(context.Background(), []string{"--config", cfgPath, "context", "list"}); err != nil {
		t.Fatalf("context list: %v", err)
	}
	if !strings.Contains(out.String(), "*        lab") && !strings.Contains(out.String(), "lab") {
		t.Fatalf("unexpected context list output: %q", out.String())
	}

	// Second context and switch/delete
	cfg.Contexts["prod"] = &ContextConfig{Endpoint: server.URL, APIKey: "lve_ak_prod"}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := app.Run(context.Background(), []string{"--config", cfgPath, "context", "use", "prod"}); err != nil {
		t.Fatalf("context use: %v", err)
	}
	out.Reset()
	if err := app.Run(context.Background(), []string{"--config", cfgPath, "context", "current"}); err != nil {
		t.Fatalf("context current: %v", err)
	}
	if strings.TrimSpace(out.String()) != "prod" {
		t.Fatalf("current context = %q, want prod", out.String())
	}
	if err := app.Run(context.Background(), []string{"--config", cfgPath, "context", "delete", "prod"}); err != nil {
		t.Fatalf("context delete: %v", err)
	}
}

func TestMergeKubeconfigPreservesExistingEntries(t *testing.T) {
	existing := []byte(`apiVersion: v1
kind: Config
current-context: minikube
preferences: {}
clusters:
- name: minikube
  cluster:
    certificate-authority: /home/user/.minikube/ca.crt
    server: https://127.0.0.1:8443
contexts:
- name: minikube
  context:
    cluster: minikube
    user: minikube
users:
- name: minikube
  user:
    client-certificate: /home/user/.minikube/client.crt
`)
	incoming := []byte(`apiVersion: v1
kind: Config
current-context: default
preferences: {}
clusters:
- name: default
  cluster:
    certificate-authority-data: LS0tLS1CRUdJTi==
    server: https://10.20.1.50:6443
contexts:
- name: default
  context:
    cluster: default
    user: default
users:
- name: default
  user:
    client-certificate-data: Q0VSVA==
    client-key-data: S0VZ
`)

	merged, err := MergeKubeconfig(existing, incoming, "lve-prod", true)
	if err != nil {
		t.Fatalf("MergeKubeconfig: %v", err)
	}
	text := string(merged)
	for _, want := range []string{
		"current-context: lve-prod",
		"name: minikube",
		"server: https://127.0.0.1:8443",
		"name: lve-prod",
		"server: https://10.20.1.50:6443",
		"certificate-authority-data: LS0tLS1CRUdJTi==",
		"client-key-data: S0VZ",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("merged kubeconfig missing %q:\n%s", want, text)
		}
	}

	// Re-merging is idempotent (no duplicate lve-prod entries).
	mergedAgain, err := MergeKubeconfig(merged, incoming, "lve-prod", false)
	if err != nil {
		t.Fatalf("MergeKubeconfig idempotent: %v", err)
	}
	if count := strings.Count(string(mergedAgain), "name: lve-prod"); count != 3 {
		t.Fatalf("expected exactly 3 lve-prod entries (cluster/context/user), got %d:\n%s", count, string(mergedAgain))
	}
}

func TestVMLifecycleSSHConsoleTemplateDNSAndPCI(t *testing.T) {
	const (
		projID    = "11111111-1111-4111-8111-111111111111"
		vmID      = "22222222-2222-4222-8222-222222222222"
		jobID     = "33333333-3333-4333-8333-333333333333"
		tplID     = "44444444-4444-4444-8444-444444444444"
		offID     = "55555555-5555-4555-8555-555555555555"
		netID     = "66666666-6666-4666-8666-666666666666"
		clusterID = "77777777-7777-4777-8777-777777777777"
		vpcID     = "88888888-8888-4888-8888-888888888888"
		dnsRecID  = "99999999-9999-4999-8999-999999999999"
		pciID     = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	)

	var uploadedBytes []byte
	var capturedSSHArgs []string
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/vms":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vms": []catalog.VM{{
					ID: vmID, ProjectID: projID, Name: "web-01", State: "running", Runtime: "firecracker",
					CPUs: 2, MemoryBytes: 2 << 30, RootDiskBytes: 20 << 30,
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/vms":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vm":     catalog.VM{ID: vmID, ProjectID: projID, Name: "web-01", State: "queued", Runtime: "libvirt"},
				"job_id": jobID,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/jobs/"+jobID:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"job": map[string]any{"id": jobID, "action": "create", "status": "succeeded"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/templates":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"templates": []catalog.Template{{ID: tplID, Name: "ubuntu-24", OSType: "linux", Format: "raw", Architecture: "amd64", State: "ready"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/templates":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"template": catalog.Template{ID: tplID, Name: "custom-img", State: "preparing"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/templates/"+tplID+"/import":
			uploadedBytes, _ = io.ReadAll(r.Body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"template_id": tplID, "raw_size_bytes": len(uploadedBytes), "raw_sha256": "abcd1234", "state": "ready",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/instance-types":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"instance_types": []catalog.VMOffering{{ID: offID, Name: "small", CPUs: 1, MemoryBytes: 2 << 30}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/networks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"networks": []catalog.Network{{ID: netID, Name: "app-net"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/vms/"+vmID+"/nics":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nics": []catalog.Port{{ID: netID, IPAddresses: []string{"10.20.1.10"}, FloatingIP: "203.0.113.25"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/vms/"+vmID+"/actions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vm": catalog.VM{ID: vmID, Name: "web-01", State: "provisioning"}, "job_id": jobID,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/vms/"+vmID+"/console":
			_ = json.NewEncoder(w).Encode(ConsoleTicket{
				WSURL: "/api/v1/projects/" + projID + "/vms/" + vmID + "/console/ws",
				Token: "tok-123", Protocol: "serial",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/vms/"+vmID+"/console/ws":
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"binary"}})
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "done")
			_ = conn.Write(r.Context(), websocket.MessageBinary, []byte("boot> "))
			_, msg, err := conn.Read(r.Context())
			if err == nil {
				_ = conn.Write(r.Context(), websocket.MessageBinary, append([]byte("echo:"), msg...))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clusters": []catalog.K3sCluster{{ID: clusterID, ProjectID: projID, Name: "homelab-k3s", State: "ready", K3sVersion: "v1.31.2+k3s1", Runtime: "libvirt", ControlPlaneCount: 1, WorkerCount: 2, CNI: "cilium"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID+"/kubeconfig":
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write([]byte("apiVersion: v1\nkind: Config\nclusters:\n- name: default\n  cluster:\n    server: https://10.20.1.50:6443\nusers:\n- name: default\n  user:\n    token: abc\ncontexts:\n- name: default\n  context:\n    cluster: default\n    user: default\n"))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/vpcs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vpcs": []catalog.VPC{{ID: vpcID, Name: "app-vpc"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/dns-records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"records":      []catalog.VPCDNSRecord{{ID: dnsRecID, VPCID: vpcID, Hostname: "api.app.internal", IPAddresses: []string{"10.20.1.50"}}},
				"auto_records": []catalog.AutoDNSRecord{{Hostname: "web-01.app-vpc.internal", IPAddresses: []string{"10.20.1.10"}, SourceType: "vm", SourceName: "web-01"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/dns-records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"record": catalog.VPCDNSRecord{ID: dnsRecID, VPCID: vpcID, Hostname: "db.app.internal", IPAddresses: []string{"10.20.2.20"}},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/projects/"+projID+"/vpcs/"+vpcID+"/dns-records/"+dnsRecID:
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/pci-devices":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"pci_devices": []catalog.HostPCIDevice{{ID: pciID, HostName: "gpu-1", PCIAddress: "0000:01:00.0", DeviceType: "gpu", IOMMUGroup: 12, DeviceName: "GeForce RTX 4090"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	var out, errBuf bytes.Buffer
	base := []string{"--endpoint", server.URL, "--api-key", "lve_ak_test", "--project", projID}
	app := &App{
		Stdin:  strings.NewReader("uname\x1d"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return false },
		ExecSSH: func(_ context.Context, args []string) error {
			capturedSSHArgs = append([]string(nil), args...)
			return nil
		},
	}

	// vm list
	if err := app.Run(context.Background(), append(base, "vm", "list")); err != nil {
		t.Fatalf("vm list: %v", err)
	}
	if !strings.Contains(out.String(), "web-01") {
		t.Fatalf("vm list missing web-01: %s", out.String())
	}

	// vm create (resolving names + --wait)
	out.Reset()
	if err := app.Run(context.Background(), append(base, "vm", "create", "web-01", "--template", "ubuntu-24", "--instance-type", "small", "--network", "app-net", "--wait")); err != nil {
		t.Fatalf("vm create: %v", err)
	}

	// vm ssh prefers floating IP
	out.Reset()
	if err := app.Run(context.Background(), append(base, "vm", "ssh", "web-01", "--user", "ubuntu", "-i", "/tmp/key", "-p", "2222", "--", "uptime")); err != nil {
		t.Fatalf("vm ssh: %v", err)
	}
	wantSSH := []string{"-p", "2222", "-i", "/tmp/key", "ubuntu@203.0.113.25", "uptime"}
	if !reflect.DeepEqual(capturedSSHArgs, wantSSH) {
		t.Fatalf("ssh args = %v, want %v", capturedSSHArgs, wantSSH)
	}

	// vm console serial round-trip + Ctrl-] detach
	pr, pw := io.Pipe()
	promptSeen := make(chan struct{})
	var consoleMu sync.Mutex
	var consoleOut bytes.Buffer
	consoleWriter := writerFunc(func(p []byte) (int, error) {
		consoleMu.Lock()
		n, err := consoleOut.Write(p)
		seen := strings.Contains(consoleOut.String(), "boot> ")
		consoleMu.Unlock()
		if seen {
			select {
			case <-promptSeen:
			default:
				close(promptSeen)
			}
		}
		return n, err
	})
	consoleErr := make(chan error, 1)
	go func() {
		var errBuf2 bytes.Buffer
		cApp := &App{Stdin: pr, Stdout: consoleWriter, Stderr: &errBuf2, IsTTY: func() bool { return false }}
		consoleErr <- cApp.Run(context.Background(), append(base, "vm", "console", "web-01"))
	}()
	<-promptSeen
	_, _ = pw.Write([]byte("uname\x1d"))
	_ = pw.Close()
	if err := <-consoleErr; err != nil {
		t.Fatalf("vm console: %v", err)
	}
	consoleMu.Lock()
	gotConsole := consoleOut.String()
	consoleMu.Unlock()
	if !strings.Contains(gotConsole, "boot> ") {
		t.Fatalf("serial console missing prompt: %q", gotConsole)
	}

	// k3s kubeconfig --merge
	kcPath := filepath.Join(t.TempDir(), "kubeconfig")
	out.Reset()
	if err := app.Run(context.Background(), append(base, "k3s", "kubeconfig", "homelab-k3s", "--merge", "--kubeconfig", kcPath)); err != nil {
		t.Fatalf("k3s kubeconfig --merge: %v", err)
	}
	kcBytes, err := os.ReadFile(kcPath)
	if err != nil || !strings.Contains(string(kcBytes), "lve-homelab-k3s") {
		t.Fatalf("unexpected merged kubeconfig: %q err=%v", string(kcBytes), err)
	}

	// template upload
	imgFile := filepath.Join(t.TempDir(), "custom.raw")
	payload := bytes.Repeat([]byte("A"), 512)
	if err := os.WriteFile(imgFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := app.Run(context.Background(), append(base, "template", "upload", imgFile, "--name", "custom-img")); err != nil {
		t.Fatalf("template upload: %v", err)
	}
	if !bytes.Equal(uploadedBytes, payload) {
		t.Fatalf("uploaded %d bytes, want %d", len(uploadedBytes), len(payload))
	}

	// dns list/add/delete
	out.Reset()
	if err := app.Run(context.Background(), append(base, "dns", "list", "app-vpc")); err != nil {
		t.Fatalf("dns list: %v", err)
	}
	if !strings.Contains(out.String(), "api.app.internal") || !strings.Contains(out.String(), "web-01.app-vpc.internal") {
		t.Fatalf("dns list missing records: %s", out.String())
	}
	if err := app.Run(context.Background(), append(base, "dns", "add", "app-vpc", "db.app.internal", "10.20.2.20")); err != nil {
		t.Fatalf("dns add: %v", err)
	}
	if err := app.Run(context.Background(), append(base, "dns", "delete", "app-vpc", "api.app.internal")); err != nil {
		t.Fatalf("dns delete: %v", err)
	}

	// pci list
	out.Reset()
	if err := app.Run(context.Background(), append(base, "pci", "list", "--type", "gpu", "--available")); err != nil {
		t.Fatalf("pci list: %v", err)
	}
	if !strings.Contains(out.String(), "GeForce RTX 4090") {
		t.Fatalf("pci list missing GPU: %s", out.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestContextListJSONRedactsAPIKey(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfg := &Config{
		CurrentContext: "lab",
		Contexts: map[string]*ContextConfig{
			"lab": {Endpoint: "https://controller.example", APIKey: "lve_ak_super_secret", ProjectID: "p1"},
		},
	}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
	if err := app.Run(context.Background(), []string{"--config", cfgPath, "context", "list", "--json"}); err != nil {
		t.Fatalf("context list --json: %v", err)
	}
	if strings.Contains(out.String(), "lve_ak_super_secret") || strings.Contains(out.String(), `"api_key"`) {
		t.Fatalf("context JSON leaked API key: %s", out.String())
	}
	if !strings.Contains(out.String(), `"api_key_configured": true`) || !strings.Contains(out.String(), `"current_context": "lab"`) {
		t.Fatalf("unexpected redacted context JSON: %s", out.String())
	}
}

func TestMergeKubeconfigPreservesExecPluginAndNestedFields(t *testing.T) {
	existing := []byte(`apiVersion: v1
kind: Config
current-context: eks
clusters:
- name: eks
  cluster:
    server: https://eks.example.com
contexts:
- name: eks
  context:
    cluster: eks
    user: eks
users:
- name: eks
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      args:
      - eks
      - get-token
      - --cluster-name
      - prod
      env:
      - name: AWS_PROFILE
        value: prod
`)
	incoming := []byte(`apiVersion: v1
kind: Config
clusters:
- name: default
  cluster:
    server: https://10.0.0.1:6443
users:
- name: default
  user:
    token: abc
contexts:
- name: default
  context:
    cluster: default
    user: default
`)
	merged, err := MergeKubeconfig(existing, incoming, "lve-test", true)
	if err != nil {
		t.Fatalf("MergeKubeconfig: %v", err)
	}
	text := string(merged)
	for _, want := range []string{
		"exec:", "apiVersion: client.authentication.k8s.io/v1beta1", "command: aws",
		"args:", "- eks", "- get-token", "--cluster-name", "- prod",
		"env:", "- name: AWS_PROFILE", "value: prod",
		"name: lve-test",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("merged kubeconfig missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "name: \"\"") {
		t.Fatalf("merged kubeconfig contains unnamed entries:\n%s", text)
	}
}

func TestTemplateGlobalUploadDoesNotRequireProject(t *testing.T) {
	const tplID = "44444444-4444-4444-8444-444444444444"
	var globalCreate, globalImport bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/templates":
			globalCreate = true
			_ = json.NewEncoder(w).Encode(map[string]any{"template": catalog.Template{ID: tplID, Name: "global-img", State: "preparing"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/templates/"+tplID+"/import":
			globalImport = true
			_ = json.NewEncoder(w).Encode(map[string]any{"template_id": tplID, "raw_size_bytes": 4, "raw_sha256": "abcd", "state": "ready"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects":
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	img := filepath.Join(t.TempDir(), "global.raw")
	if err := os.WriteFile(img, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
	if err := app.Run(context.Background(), []string{"--endpoint", server.URL, "--api-key", "lve_ak_test", "template", "upload", img, "--global", "--name", "global-img"}); err != nil {
		t.Fatalf("global template upload: %v", err)
	}
	if !globalCreate || !globalImport {
		t.Fatalf("expected global create/import, got create=%v import=%v", globalCreate, globalImport)
	}
}

func TestSubcommandHelpDoesNotRequireCredentials(t *testing.T) {
	for _, args := range [][]string{{"vm", "--help"}, {"template", "upload", "--help"}, {"k3s", "kubeconfig", "--help"}} {
		var out, errBuf bytes.Buffer
		app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
		if err := app.Run(context.Background(), args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(errBuf.String(), "usage: lve") {
			t.Fatalf("%v missing usage: %q", args, errBuf.String())
		}
	}
}

func TestBuildSSHArgsSeparatesOptionsFromRemoteCommand(t *testing.T) {
	got := BuildSSHArgs("203.0.113.25", "ubuntu", "/tmp/key", 22, []string{"-L", "8080:localhost:80", "uptime"})
	want := []string{"-i", "/tmp/key", "-L", "8080:localhost:80", "ubuntu@203.0.113.25", "uptime"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ssh args = %v, want %v", got, want)
	}
}

func TestURLOnlyConsoleDoesNotIssueTicket(t *testing.T) {
	client := &Client{Endpoint: "https://controller.example"}
	var out bytes.Buffer
	err := RunConsole(context.Background(), client, "p", catalog.VM{ID: "vm-id", Runtime: "libvirt"}, ConsoleOptions{
		URLOnly: true, Stdout: &out, Stderr: io.Discard, IsTTY: func() bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "https://controller.example/#/vms/vm-id/console") {
		t.Fatalf("unexpected URL output: %q", out.String())
	}
}

func TestNewClientRejectsRemotePlaintextHTTP(t *testing.T) {
	if _, err := NewClient("http://controller.example", "key", "", false, false); err == nil {
		t.Fatal("expected remote plaintext HTTP rejection")
	}
	if _, err := NewClient("http://127.0.0.1:8443", "key", "", false, false); err != nil {
		t.Fatalf("loopback HTTP should be allowed: %v", err)
	}
	if _, err := NewClient("http://controller.example", "key", "", false, true); err != nil {
		t.Fatalf("explicit allow-http should be allowed: %v", err)
	}
}

func TestK3sReplaceNodeCommand(t *testing.T) {
	const (
		projID    = "11111111-1111-4111-8111-111111111111"
		clusterID = "22222222-2222-4222-8222-222222222222"
		nodeID    = "33333333-3333-4333-8333-333333333333"
	)
	var gotReason string
	var gotList, gotDetail, gotReplace bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters":
			gotList = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clusters": []catalog.K3sCluster{{ID: clusterID, ProjectID: projID, Name: "prod-k3s", State: "ready"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID:
			gotDetail = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cluster": catalog.K3sCluster{ID: clusterID, ProjectID: projID, Name: "prod-k3s", State: "ready"},
				"nodes": []catalog.K3sNode{{
					ID: nodeID, ClusterID: clusterID, ProjectID: projID, Role: "agent", Ordinal: 0,
					NodeName: "k3s-prod-agent-0", State: "ready",
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID+"/nodes/"+nodeID+"/replace":
			gotReplace = true
			var body struct {
				Reason string `json:"reason"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode replace body: %v", err)
			}
			gotReason = body.Reason
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"node": catalog.K3sNode{
					ID: nodeID, ClusterID: clusterID, ProjectID: projID, Role: "agent", Ordinal: 0,
					NodeName: "k3s-prod-agent-0", State: "ready", ReplaceReason: body.Reason,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	var out, errBuf bytes.Buffer
	app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
	base := []string{"--endpoint", server.URL, "--api-key", "lve_ak_test", "--project", projID}
	if err := app.Run(context.Background(), append(base, "k3s", "replace-node", "prod-k3s", "k3s-prod-agent-0", "--reason", "kernel upgrade")); err != nil {
		t.Fatalf("k3s replace-node: %v", err)
	}
	if !gotList || !gotDetail || !gotReplace {
		t.Fatalf("expected list/detail/replace requests, got list=%v detail=%v replace=%v", gotList, gotDetail, gotReplace)
	}
	if gotReason != "kernel upgrade" {
		t.Fatalf("reason = %q, want %q", gotReason, "kernel upgrade")
	}
	if !strings.Contains(out.String(), "Queued replacement for agent node k3s-prod-agent-0") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	out.Reset()
	if err := app.Run(context.Background(), append(base, "k3s", "replace-node", "prod-k3s", "k3s-prod-agent-0", "--reason", "json check", "--json")); err != nil {
		t.Fatalf("k3s replace-node --json: %v", err)
	}
	var gotNode catalog.K3sNode
	if err := json.Unmarshal(out.Bytes(), &gotNode); err != nil {
		t.Fatalf("decode --json output: %v\n%s", err, out.String())
	}
	if gotNode.ID != nodeID || gotNode.ReplaceReason != "json check" {
		t.Fatalf("unexpected --json node: %+v", gotNode)
	}
}

func TestK3sNodePoolCommands(t *testing.T) {
	const (
		projID    = "11111111-1111-4111-8111-111111111111"
		clusterID = "22222222-2222-4222-8222-222222222222"
		offID     = "33333333-3333-4333-8333-333333333333"
		poolID    = "44444444-4444-4444-8444-444444444444"
	)
	var pools []catalog.K3sNodePool
	var createdReq K3sNodePoolCreateRequest
	var patchedCount int
	var deleted bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clusters": []catalog.K3sCluster{{ID: clusterID, ProjectID: projID, Name: "prod-k3s", State: "ready"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/instance-types":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"instance_types": []catalog.VMOffering{{ID: offID, Name: "large"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID+"/node-pools":
			_ = json.NewEncoder(w).Encode(map[string]any{"node_pools": pools})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID+"/node-pools":
			_ = json.NewDecoder(r.Body).Decode(&createdReq)
			p := catalog.K3sNodePool{
				ID: poolID, ClusterID: clusterID, ProjectID: projID, Name: createdReq.Name,
				OfferingID: createdReq.OfferingID, Architecture: createdReq.Architecture,
				DesiredCount: createdReq.DesiredCount, Labels: createdReq.Labels, Taints: createdReq.Taints, State: "reconciling",
			}
			pools = []catalog.K3sNodePool{p}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"node_pool": p})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID+"/node-pools/"+poolID:
			var body struct {
				DesiredCount int `json:"desired_count"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			patchedCount = body.DesiredCount
			pools[0].DesiredCount = body.DesiredCount
			_ = json.NewEncoder(w).Encode(map[string]any{"node_pool": pools[0]})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID+"/node-pools/"+poolID:
			deleted = true
			pools[0].State = "deleting"
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"node_pool": pools[0]})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	var out, errBuf bytes.Buffer
	app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
	base := []string{"--endpoint", server.URL, "--api-key", "lve_ak_test", "--project", projID}

	if err := app.Run(context.Background(), append(base, "k3s", "pool", "create", "prod-k3s", "gpu", "--instance-type", "large", "--arch", "arm64", "--count", "2", "--label", "workload=gpu", "--taint", "nvidia.com/gpu=true:NoSchedule")); err != nil {
		t.Fatalf("k3s pool create: %v", err)
	}
	if createdReq.Name != "gpu" || createdReq.Architecture != "arm64" || createdReq.Labels["workload"] != "gpu" || len(createdReq.Taints) != 1 {
		t.Fatalf("unexpected create request: %+v", createdReq)
	}

	out.Reset()
	if err := app.Run(context.Background(), append(base, "k3s", "pool", "list", "prod-k3s")); err != nil {
		t.Fatalf("k3s pool list: %v", err)
	}
	if !strings.Contains(out.String(), "gpu") || !strings.Contains(out.String(), "arm64") {
		t.Fatalf("unexpected pool list output: %s", out.String())
	}

	if err := app.Run(context.Background(), append(base, "k3s", "pool", "scale", "prod-k3s", "gpu", "--count", "4")); err != nil {
		t.Fatalf("k3s pool scale: %v", err)
	}
	if patchedCount != 4 {
		t.Fatalf("patched desired_count = %d, want 4", patchedCount)
	}

	if err := app.Run(context.Background(), append(base, "k3s", "pool", "delete", "prod-k3s", "gpu")); err != nil {
		t.Fatalf("k3s pool delete: %v", err)
	}
	if !deleted {
		t.Fatal("expected pool delete request")
	}
}

func TestK3sCSIManifestCommand(t *testing.T) {
	const (
		projID    = "11111111-1111-4111-8111-111111111111"
		clusterID = "22222222-2222-4222-8222-222222222222"
	)
	var gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clusters": []catalog.K3sCluster{{ID: clusterID, ProjectID: projID, Name: "prod-k3s", State: "ready"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects/"+projID+"/k3s-clusters/"+clusterID+"/csi-manifest":
			gotQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write([]byte("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata:\n  name: latticeve-block\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	var out, errBuf bytes.Buffer
	app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
	base := []string{"--endpoint", server.URL, "--api-key", "lve_ak_test", "--project", projID}
	if err := app.Run(context.Background(), append(base, "k3s", "csi-manifest", "prod-k3s", "--image", "registry.example/csi:v1")); err != nil {
		t.Fatalf("k3s csi-manifest: %v", err)
	}
	if !strings.Contains(out.String(), "name: latticeve-block") || !strings.Contains(gotQuery, "image=registry.example%2Fcsi%3Av1") {
		t.Fatalf("unexpected csi-manifest output=%q query=%q", out.String(), gotQuery)
	}
}

func TestBackupTargetCommands(t *testing.T) {
	const targetID = "33333333-3333-4333-8333-333333333333"
	var deleted bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/backup-targets":
			var body BackupTargetCreateRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"backup_target": catalog.BackupTarget{
					ID: targetID, Name: body.Name, Kind: body.Kind, Enabled: true, IsDefault: body.IsDefault,
					S3Endpoint: body.S3Endpoint, S3Bucket: body.S3Bucket, HasSecretKey: body.S3SecretAccessKey != "",
					NFSServer: body.NFSServer, NFSExportPath: body.NFSExportPath,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/backup-targets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"backup_targets": []catalog.BackupTarget{
					{ID: targetID, Name: "minio-lab", Kind: "s3", Enabled: true, IsDefault: true, S3Endpoint: "https://minio.lab:9000", S3Bucket: "backups"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/backup-targets/"+targetID+"/test":
			_ = json.NewEncoder(w).Encode(BackupTargetTestResult{OK: true, Message: "Connected to s3://backups", LatencyMs: 9})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/backup-targets/"+targetID:
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		var out, errBuf bytes.Buffer
		app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
		base := []string{"--endpoint", server.URL, "--api-key", "lve_ak_test"}
		if err := app.Run(context.Background(), append(base, args...)); err != nil {
			t.Fatalf("args %v: %v (stderr=%s)", args, err, errBuf.String())
		}
		return out.String()
	}

	if got := run("backup", "target", "create", "minio-lab", "--kind", "s3", "--s3-endpoint", "https://minio.lab:9000", "--bucket", "backups", "--access-key", "ak", "--secret-key", "sk", "--default"); !strings.Contains(got, "Created backup target minio-lab") {
		t.Fatalf("unexpected create output: %q", got)
	}
	if got := run("backup", "target", "list"); !strings.Contains(got, "minio-lab") {
		t.Fatalf("unexpected list output: %q", got)
	}
	if got := run("backup", "target", "test", "minio-lab"); !strings.Contains(got, "OK (9ms)") {
		t.Fatalf("unexpected test output: %q", got)
	}
	run("backup", "target", "delete", "minio-lab")
	if !deleted {
		t.Fatal("expected delete request")
	}
}

func TestBackupAndPolicyCommands(t *testing.T) {
	const (
		projID   = "11111111-1111-4111-8111-111111111111"
		targetID = "22222222-2222-4222-8222-222222222222"
		policyID = "33333333-3333-4333-8333-333333333333"
		backupID = "44444444-4444-4444-8444-444444444444"
		volID    = "55555555-5555-4555-8555-555555555555"
	)
	var restored bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "/api/v1/projects/" + projID
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/backup-targets":
			_ = json.NewEncoder(w).Encode(map[string]any{"backup_targets": []catalog.BackupTarget{{ID: targetID, Name: "minio"}}})
		case r.Method == http.MethodPost && r.URL.Path == base+"/backup-policies":
			_ = json.NewEncoder(w).Encode(map[string]any{"backup_policy": catalog.BackupPolicy{ID: policyID, Name: "nightly", SourceType: "volume", SourceID: volID, IntervalMinutes: 60}})
		case r.Method == http.MethodGet && r.URL.Path == base+"/backup-policies":
			_ = json.NewEncoder(w).Encode(map[string]any{"backup_policies": []catalog.BackupPolicy{{ID: policyID, Name: "nightly", SourceType: "volume", SourceID: volID, IntervalMinutes: 60, RetentionCount: 7, RetentionDays: 30, Enabled: true}}})
		case r.Method == http.MethodPost && r.URL.Path == base+"/backup-policies/"+policyID+"/run":
			_ = json.NewEncoder(w).Encode(map[string]any{"backup": catalog.Backup{ID: backupID, Name: "nightly-1", SourceType: "volume", SourceName: "data", State: "queued"}})
		case r.Method == http.MethodGet && r.URL.Path == base+"/backups":
			_ = json.NewEncoder(w).Encode(map[string]any{"backups": []catalog.Backup{{ID: backupID, Name: "nightly-1", SourceType: "volume", SourceName: "data", State: "ready", SizeBytes: 1024}}})
		case r.Method == http.MethodPost && r.URL.Path == base+"/backups/"+backupID+"/restore":
			restored = true
			_ = json.NewEncoder(w).Encode(catalog.BackupRestoreResult{Backup: catalog.Backup{ID: backupID, Name: "nightly-1", State: "restoring"}, JobID: "job-1"})
		case r.Method == http.MethodDelete && r.URL.Path == base+"/backups/"+backupID:
			_ = json.NewEncoder(w).Encode(map[string]any{"backup": catalog.Backup{ID: backupID, Name: "nightly-1", State: "deleted"}})
		case r.Method == http.MethodDelete && r.URL.Path == base+"/backup-policies/"+policyID:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		var out, errBuf bytes.Buffer
		app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
		base := []string{"--endpoint", server.URL, "--api-key", "lve_ak_test", "--project", projID}
		if err := app.Run(context.Background(), append(base, args...)); err != nil {
			t.Fatalf("args %v: %v", args, err)
		}
		return out.String()
	}
	if !strings.Contains(run("backup", "policy", "create", "nightly", "--source-type", "volume", "--source", volID, "--target", "minio", "--interval", "60"), "Created backup policy nightly") {
		t.Fatal("unexpected policy create output")
	}
	if !strings.Contains(run("backup", "policy", "run", "nightly"), "Triggered backup nightly-1") {
		t.Fatal("unexpected policy run output")
	}
	if !strings.Contains(run("backup", "list"), "nightly-1") {
		t.Fatal("unexpected backup list output")
	}
	run("backup", "restore", "nightly-1", "--name", "restored-data")
	if !restored {
		t.Fatal("expected restore request")
	}
	run("backup", "delete", "nightly-1")
	run("backup", "policy", "delete", "nightly")
}

func TestVMCloneAndSnapshotTemplateCommands(t *testing.T) {
	const (
		projID = "11111111-1111-4111-8111-111111111111"
		vmID   = "22222222-2222-4222-8222-222222222222"
		snapID = "33333333-3333-4333-8333-333333333333"
		tplID  = "44444444-4444-4444-8444-444444444444"
	)
	var gotVMClone, gotVMTpl, gotSnapClone, gotSnapTpl bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "/api/v1/projects/" + projID
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base+"/vms":
			_ = json.NewEncoder(w).Encode(map[string]any{"vms": []catalog.VM{{ID: vmID, Name: "web-01", State: "stopped"}}})
		case r.Method == http.MethodPost && r.URL.Path == base+"/vms/"+vmID+"/clone":
			gotVMClone = true
			_ = json.NewEncoder(w).Encode(map[string]any{"vm": catalog.VM{ID: "55555555-5555-4555-8555-555555555555", Name: "web-02", State: "provisioning"}})
		case r.Method == http.MethodPost && r.URL.Path == base+"/vms/"+vmID+"/create-template":
			gotVMTpl = true
			_ = json.NewEncoder(w).Encode(map[string]any{"template": catalog.Template{ID: tplID, Name: "web-gold", State: "preparing"}})
		case r.Method == http.MethodGet && r.URL.Path == base+"/vm-snapshots":
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshots": []catalog.VMSnapshot{{ID: snapID, VMID: vmID, Name: "snap-1", State: "ready", SizeBytes: 4096}}})
		case r.Method == http.MethodPost && r.URL.Path == base+"/vm-snapshots/"+snapID+"/clone":
			gotSnapClone = true
			_ = json.NewEncoder(w).Encode(map[string]any{"vm": catalog.VM{ID: "66666666-6666-4666-8666-666666666666", Name: "web-from-snap", State: "provisioning"}})
		case r.Method == http.MethodPost && r.URL.Path == base+"/vm-snapshots/"+snapID+"/create-template":
			gotSnapTpl = true
			_ = json.NewEncoder(w).Encode(map[string]any{"template": catalog.Template{ID: tplID, Name: "snap-gold", State: "preparing"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	run := func(args ...string) string {
		var out, errBuf bytes.Buffer
		app := &App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}
		base := []string{"--endpoint", server.URL, "--api-key", "lve_ak_test", "--project", projID}
		if err := app.Run(context.Background(), append(base, args...)); err != nil {
			t.Fatalf("args %v: %v", args, err)
		}
		return out.String()
	}
	if !strings.Contains(run("vm", "clone", "web-01", "--name", "web-02", "--include-volumes", "--quiesce"), "Cloning VM web-02") || !gotVMClone {
		t.Fatal("expected vm clone call")
	}
	if !strings.Contains(run("vm", "create-template", "web-01", "--name", "web-gold"), "Queued template web-gold") || !gotVMTpl {
		t.Fatal("expected vm create-template call")
	}
	if !strings.Contains(run("snapshot", "list"), "snap-1") {
		t.Fatal("expected snapshot list output")
	}
	if !strings.Contains(run("snapshot", "clone", "snap-1", "--name", "web-from-snap"), "Cloning VM web-from-snap") || !gotSnapClone {
		t.Fatal("expected snapshot clone call")
	}
	if !strings.Contains(run("snapshot", "create-template", "snap-1", "--name", "snap-gold"), "Queued template snap-gold") || !gotSnapTpl {
		t.Fatal("expected snapshot create-template call")
	}
}
