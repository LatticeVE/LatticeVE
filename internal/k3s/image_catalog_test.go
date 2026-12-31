package k3s

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type imageRoundTripFunc func(*http.Request) (*http.Response, error)

func (f imageRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func validImageEntry() ImageManifestEntry {
	return ImageManifestEntry{
		K3sVersion:         "v1.37.4+k3s1",
		Arch:               "amd64",
		Format:             "firecracker_ext4",
		Name:               "almalinux10-k3s-v1.37.4-k3s1-amd64",
		OSType:             "almalinux-10-k3s",
		MinimumCPUs:        1,
		MinimumMemoryBytes: 512 << 20,
		Rootfs: ImageArtifact{
			URL:       "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/k3s-v1.37.4-k3s1/almalinux10-k3s-v1.37.4-k3s1-amd64.ext4",
			SHA256:    strings.Repeat("a", 64),
			SizeBytes: 4096,
		},
		Kernel: ImageKernel{
			Version:   "6.1.155",
			URL:       "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/kernel-v6.1.155/vmlinux-6.1.155-k8s",
			SHA256:    strings.Repeat("b", 64),
			SizeBytes: 1024,
		},
		CiliumVersion: "1.20.6",
	}
}

func marshalManifest(t *testing.T, manifest ImageManifest) []byte {
	t.Helper()
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestParseImageManifestNormalizesDefaults(t *testing.T) {
	entry := validImageEntry()
	entry.Name = ""
	entry.OSType = ""
	entry.MinimumCPUs = 0
	entry.MinimumMemoryBytes = 0
	manifest, err := ParseImageManifest(marshalManifest(t, ImageManifest{Schema: 1, Images: []ImageManifestEntry{entry}}))
	if err != nil {
		t.Fatalf("ParseImageManifest: %v", err)
	}
	got := manifest.Images[0]
	if got.Name != "almalinux10-k3s-v1.37.4-k3s1-amd64" || got.OSType != "linux" || got.MinimumCPUs != 1 || got.MinimumMemoryBytes != 512<<20 {
		t.Fatalf("normalized entry = %#v", got)
	}
}

func TestParseImageManifestAllowsMultiArch(t *testing.T) {
	amd := validImageEntry()
	arm := validImageEntry()
	arm.Arch = "arm64"
	arm.Name = ""
	arm.OSType = ""
	manifest, err := ParseImageManifest(marshalManifest(t, ImageManifest{Schema: 1, Images: []ImageManifestEntry{amd, arm}}))
	if err != nil {
		t.Fatalf("ParseImageManifest multi-arch: %v", err)
	}
	if len(manifest.Images) != 2 || manifest.Images[1].Arch != "arm64" || manifest.Images[1].Name != "almalinux10-k3s-v1.37.4-k3s1-arm64" || manifest.Images[1].OSType != "linux" {
		t.Fatalf("unexpected multi-arch manifest: %#v", manifest.Images)
	}
}

func TestParseImageManifestRejectsInvalid(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ImageManifest)
	}{
		{name: "schema", mutate: func(m *ImageManifest) { m.Schema = 2 }},
		{name: "empty", mutate: func(m *ImageManifest) { m.Images = nil }},
		{name: "version", mutate: func(m *ImageManifest) { m.Images[0].K3sVersion = "1.37.4" }},
		{name: "arch", mutate: func(m *ImageManifest) { m.Images[0].Arch = "riscv64" }},
		{name: "format", mutate: func(m *ImageManifest) { m.Images[0].Format = "raw" }},
		{name: "rootfs-url", mutate: func(m *ImageManifest) { m.Images[0].Rootfs.URL = "http://example.com/rootfs.ext4" }},
		{name: "rootfs-sha", mutate: func(m *ImageManifest) { m.Images[0].Rootfs.SHA256 = "not-a-sha" }},
		{name: "rootfs-size", mutate: func(m *ImageManifest) { m.Images[0].Rootfs.SizeBytes = 1000 }},
		{name: "kernel-version", mutate: func(m *ImageManifest) { m.Images[0].Kernel.Version = "bad version" }},
		{name: "kernel-url", mutate: func(m *ImageManifest) { m.Images[0].Kernel.URL = "http://example.com/vmlinux" }},
		{name: "kernel-sha", mutate: func(m *ImageManifest) { m.Images[0].Kernel.SHA256 = "" }},
		{name: "kernel-size", mutate: func(m *ImageManifest) { m.Images[0].Kernel.SizeBytes = 0 }},
		{name: "duplicate", mutate: func(m *ImageManifest) { m.Images = append(m.Images, m.Images[0]) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manifest := ImageManifest{Schema: 1, Images: []ImageManifestEntry{validImageEntry()}}
			tc.mutate(&manifest)
			if _, err := ParseImageManifest(marshalManifest(t, manifest)); err == nil {
				t.Fatal("expected manifest validation error")
			}
		})
	}
}

func TestFetchImageManifest(t *testing.T) {
	body := marshalManifest(t, ImageManifest{Schema: 1, Images: []ImageManifestEntry{validImageEntry()}})
	var gotAccept string
	client := &http.Client{Transport: imageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotAccept = r.Header.Get("Accept")
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
	manifest, err := FetchImageManifest(context.Background(), "https://images.example.test/index.json", client)
	if err != nil {
		t.Fatalf("FetchImageManifest: %v", err)
	}
	if gotAccept != "application/json" || len(manifest.Images) != 1 || manifest.Images[0].K3sVersion != "v1.37.4+k3s1" {
		t.Fatalf("manifest/headers = %#v accept=%q", manifest, gotAccept)
	}
}

func TestFetchImageManifestErrors(t *testing.T) {
	if _, err := FetchImageManifest(context.Background(), "http://images.example.test/index.json", &http.Client{}); err == nil {
		t.Fatal("accepted non-HTTPS manifest URL")
	}
	for _, unsafeURL := range []string{
		"https://127.0.0.1/index.json",
		"https://10.0.0.5/index.json",
		"https://169.254.169.254/latest/meta-data/",
		"https://metadata.google.internal/computeMetadata/v1/",
	} {
		if _, err := FetchImageManifest(context.Background(), unsafeURL, &http.Client{}); err == nil {
			t.Fatalf("accepted unsafe manifest URL %q", unsafeURL)
		}
	}
	downgradeClient := &http.Client{Transport: imageRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"http://images.example.test/index.json"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})}
	if _, err := FetchImageManifest(context.Background(), "https://images.example.test/index.json", downgradeClient); err == nil {
		t.Fatal("followed HTTPS downgrade redirect")
	}
	privateRedirectClient := &http.Client{Transport: imageRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://127.0.0.1/index.json"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})}
	if _, err := FetchImageManifest(context.Background(), "https://images.example.test/index.json", privateRedirectClient); err == nil {
		t.Fatal("followed redirect to private address")
	}
	notFound := &http.Client{Transport: imageRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("missing"))}, nil
	})}
	if _, err := FetchImageManifest(context.Background(), "https://images.example.test/index.json", notFound); err == nil {
		t.Fatal("accepted HTTP 404 manifest")
	}
	oversized := &http.Client{Transport: imageRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(strings.Repeat(" ", maxImageManifestBytes+1)))}, nil
	})}
	if _, err := FetchImageManifest(context.Background(), "https://images.example.test/index.json", oversized); err == nil {
		t.Fatal("accepted oversized manifest")
	}
}
