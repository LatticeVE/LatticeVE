package database

import "testing"

func TestSelectK3sAPIEndpointRequiresRunningServer(t *testing.T) {
	clusterVersion := "v1.32.2+k3s1"
	tests := []struct {
		name            string
		candidates      []k3sAPIEndpointCandidate
		currentEndpoint string
		keepCurrent     bool
		want            string
	}{
		{
			name: "running old server beats provisioning target version",
			candidates: []k3sAPIEndpointCandidate{
				{IP: "10.0.0.2", Version: clusterVersion, VMState: "provisioning", Ordinal: 1},
				{IP: "10.0.0.1", Version: "v1.31.4+k3s1", VMState: "running", Ordinal: 0},
			},
			want: "https://10.0.0.1:6443",
		},
		{
			name: "running old server beats errored target version",
			candidates: []k3sAPIEndpointCandidate{
				{IP: "10.0.0.2", Version: clusterVersion, VMState: "error", Ordinal: 1},
				{IP: "10.0.0.1", Version: "v1.31.4+k3s1", VMState: "running", Ordinal: 0},
			},
			want: "https://10.0.0.1:6443",
		},
		{
			name: "running target version wins when not upgrading",
			candidates: []k3sAPIEndpointCandidate{
				{IP: "10.0.0.1", Version: "v1.31.4+k3s1", VMState: "running", Ordinal: 0},
				{IP: "10.0.0.2", Version: clusterVersion, VMState: "running", Ordinal: 1},
			},
			want: "https://10.0.0.2:6443",
		},
		{
			name: "keepCurrent pins running old endpoint during control plane upgrade",
			candidates: []k3sAPIEndpointCandidate{
				{IP: "10.0.0.1", Version: "v1.31.4+k3s1", VMState: "running", Ordinal: 0},
				{IP: "10.0.0.2", Version: clusterVersion, VMState: "running", Ordinal: 1},
			},
			currentEndpoint: "https://10.0.0.1:6443",
			keepCurrent:     true,
			want:            "https://10.0.0.1:6443",
		},
		{
			name: "keepCurrent switches to target version once old endpoint is gone",
			candidates: []k3sAPIEndpointCandidate{
				{IP: "10.0.0.2", Version: clusterVersion, VMState: "running", Ordinal: 1},
			},
			currentEndpoint: "https://10.0.0.1:6443",
			keepCurrent:     true,
			want:            "https://10.0.0.2:6443",
		},
		{
			name: "ties use lowest ordinal",
			candidates: []k3sAPIEndpointCandidate{
				{IP: "10.0.0.2", Version: clusterVersion, VMState: "running", Ordinal: 2},
				{IP: "10.0.0.1", Version: clusterVersion, VMState: "running", Ordinal: 1},
			},
			want: "https://10.0.0.1:6443",
		},
		{
			name: "no running server yields empty endpoint",
			candidates: []k3sAPIEndpointCandidate{
				{IP: "10.0.0.1", Version: clusterVersion, VMState: "queued", Ordinal: 0},
				{IP: "10.0.0.2", Version: clusterVersion, VMState: "error", Ordinal: 1},
			},
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := selectK3sAPIEndpoint(tc.candidates, clusterVersion, tc.currentEndpoint, tc.keepCurrent); got != tc.want {
				t.Fatalf("selectK3sAPIEndpoint() = %q, want %q", got, tc.want)
			}
		})
	}
}
