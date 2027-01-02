package k3s

import (
	"strings"
	"testing"
)

func TestRenderCSIManifest(t *testing.T) {
	yamlOut, err := RenderCSIManifest(CSIManifestOptions{
		ControllerURL: "https://cloud.example.com:8443",
		ProjectID:     "11111111-1111-4111-8111-111111111111",
		ZoneID:        "44444444-4444-4444-8444-444444444444",
		ClusterID:     "22222222-2222-4222-8222-222222222222",
		StoragePoolID: "33333333-3333-4333-8333-333333333333",
		DefaultClass:  true,
	})
	if err != nil {
		t.Fatalf("RenderCSIManifest: %v", err)
	}
	for _, want := range []string{
		"kind: CSIDriver",
		"name: csi.latticeve.io",
		"name: latticeve-csi-controller",
		"name: latticeve-csi-node",
		"name: latticeve-csi-credentials",
		"name: latticeve-block",
		`storageclass.kubernetes.io/is-default-class: "true"`,
		"volumeBindingMode: WaitForFirstConsumer",
		"allowVolumeExpansion: true",
		"csi.storage.k8s.io/fstype: ext4",
		"LATTICEVE_ZONE_ID",
		`value: "44444444-4444-4444-8444-444444444444"`,
		`zoneId: "44444444-4444-4444-8444-444444444444"`,
		`storagePoolId: "33333333-3333-4333-8333-333333333333"`,
		`value: "https://cloud.example.com:8443"`,
	} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("manifest missing %q:\n%s", want, yamlOut)
		}
	}
	if _, err := RenderCSIManifest(CSIManifestOptions{Image: "bad image; rm -rf /"}); err == nil {
		t.Fatal("expected unsafe image reference to be rejected")
	}
}
