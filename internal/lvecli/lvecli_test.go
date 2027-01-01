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
				"issuer": "local", "subject": "admin", "principal_type": "user", "system_role": "system_admin",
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
