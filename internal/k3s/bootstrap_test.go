package k3s

import (
	"strings"
	"testing"
)

func TestRenderCloudInitUserDataWithSSHKeys(t *testing.T) {
	raw, err := RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:       "lab",
		NodeName:          "k3s-lab-server-0",
		Role:              "server",
		K3sVersion:        "v1.31.4+k3s1",
		JoinToken:         "super-secret-token",
		NodeIP:            "192.168.1.201",
		IsInitServer:      true,
		SANs:              []string{"192.168.1.201"},
		SSHAuthorizedKeys: []string{"ssh-ed25519 AAAA... user@host"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "ssh_authorized_keys:\n  - \"ssh-ed25519 AAAA... user@host\"\n") {
		t.Fatalf("missing ssh_authorized_keys in cloud-config:\n%s", s)
	}

	_, err = RenderCloudInitUserData(NodeBootstrapSpec{
		ClusterName:       "lab",
		NodeName:          "k3s-lab-server-0",
		Role:              "server",
		K3sVersion:        "v1.31.4+k3s1",
		JoinToken:         "super-secret-token",
		IsInitServer:      true,
		SSHAuthorizedKeys: []string{"ssh-ed25519 AAAA\nbad"},
	})
	if err == nil {
		t.Fatal("expected newline in SSH key to be rejected")
	}
}
