package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

type fakeOfficialTemplateStore struct {
	specs   []catalog.OfficialK3sTemplateSpec
	failFor string
}

func (f *fakeOfficialTemplateStore) UpsertOfficialK3sTemplate(_ context.Context, spec catalog.OfficialK3sTemplateSpec) (catalog.Template, error) {
	f.specs = append(f.specs, spec)
	if f.failFor != "" && spec.Name == f.failFor {
		return catalog.Template{}, errors.New("upsert failed")
	}
	return catalog.Template{Name: spec.Name, State: "preparing", OfficialK3s: true, K3sVersion: spec.K3sVersion}, nil
}

func imageManifestResponse(t *testing.T, images []k3s.ImageManifestEntry) *http.Client {
	t.Helper()
	body, err := json.Marshal(k3s.ImageManifest{Schema: 1, Images: images})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
}

func testImageEntry(version, name string) k3s.ImageManifestEntry {
	return k3s.ImageManifestEntry{
		K3sVersion:         version,
		Arch:               "amd64",
		Format:             "firecracker_ext4",
		Name:               name,
		OSType:             "almalinux-10-k3s",
		MinimumCPUs:        1,
		MinimumMemoryBytes: 512 << 20,
		Rootfs: k3s.ImageArtifact{
			URL:       "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/k3s-" + strings.ReplaceAll(version, "+", "-") + "/" + name + ".ext4",
			SHA256:    strings.Repeat("a", 64),
			SizeBytes: 4096,
		},
		Kernel: k3s.ImageKernel{
			Version:   "6.1.155",
			URL:       "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/download/kernel-v6.1.155/vmlinux-6.1.155-k8s",
			SHA256:    strings.Repeat("b", 64),
			SizeBytes: 1024,
		},
		CiliumVersion: "1.20.6",
	}
}

func TestK3sImageSyncerSyncOnce(t *testing.T) {
	store := &fakeOfficialTemplateStore{}
	syncer := &K3sImageSyncer{
		Store:       store,
		ManifestURL: "https://images.example.test/index.json",
		HTTPClient: imageManifestResponse(t, []k3s.ImageManifestEntry{
			testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-amd64"),
			testImageEntry("v1.36.2+k3s1", "almalinux10-k3s-v1.36.2-k3s1-amd64"),
		}),
	}
	count, err := syncer.SyncOnce(context.Background())
	if err != nil || count != 2 || len(store.specs) != 2 {
		t.Fatalf("SyncOnce = count=%d err=%v specs=%d", count, err, len(store.specs))
	}
	got := store.specs[0]
	if got.Name != "almalinux10-k3s-v1.37.4-k3s1-amd64" || got.K3sVersion != "v1.37.4+k3s1" ||
		got.ImageRef != got.SourceURL || got.SourceSHA256 != strings.Repeat("a", 64) ||
		got.KernelVersion != "6.1.155" || got.KernelURL == "" || got.KernelSHA256 != strings.Repeat("b", 64) ||
		got.CiliumVersion != "1.20.6" || got.Format != "firecracker_ext4" {
		t.Fatalf("upserted spec = %#v", got)
	}
}

func TestK3sImageSyncerPartialFailure(t *testing.T) {
	store := &fakeOfficialTemplateStore{failFor: "almalinux10-k3s-v1.36.2-k3s1-amd64"}
	syncer := &K3sImageSyncer{
		Store:       store,
		ManifestURL: "https://images.example.test/index.json",
		HTTPClient: imageManifestResponse(t, []k3s.ImageManifestEntry{
			testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-amd64"),
			testImageEntry("v1.36.2+k3s1", "almalinux10-k3s-v1.36.2-k3s1-amd64"),
		}),
	}
	count, err := syncer.SyncOnce(context.Background())
	if count != 1 || err == nil || !strings.Contains(err.Error(), "almalinux10-k3s-v1.36.2-k3s1-amd64") {
		t.Fatalf("SyncOnce partial failure = count=%d err=%v", count, err)
	}
}

func TestK3sImageSyncerDisabled(t *testing.T) {
	store := &fakeOfficialTemplateStore{}
	syncer := &K3sImageSyncer{Store: store, ManifestURL: "off", HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("disabled syncer made an HTTP request")
		return nil, nil
	})}}
	count, err := syncer.SyncOnce(context.Background())
	if err != nil || count != 0 || len(store.specs) != 0 {
		t.Fatalf("disabled SyncOnce = count=%d err=%v specs=%d", count, err, len(store.specs))
	}
}

func TestSyncK3sImageCatalogRoute(t *testing.T) {
	store := &fakeOfficialTemplateStore{}
	syncer := &K3sImageSyncer{
		Store:       store,
		ManifestURL: "https://images.example.test/index.json",
		HTTPClient: imageManifestResponse(t, []k3s.ImageManifestEntry{
			testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-amd64"),
		}),
	}
	isAdmin := false
	h := HandlerWithOptions(HandlerOptions{
		Ready:          func(context.Context) error { return nil },
		Authorizer:     dynamicSysAuth{allowFn: func() bool { return isAdmin }},
		Authenticator:  fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "admin", Type: "user"}},
		K3sImageSyncer: syncer,
	})

	// Non-admin -> 403
	req := httptest.NewRequest(http.MethodPost, "/api/v1/cluster/k3s-images/sync", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin sync = %d, want 403", rec.Code)
	}

	// Admin -> 200 with synced count
	isAdmin = true
	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/k3s-images/sync", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"synced":1`) {
		t.Fatalf("admin sync = %d body=%s", rec.Code, rec.Body.String())
	}

	// Unconfigured syncer -> 503
	hDisabled := HandlerWithOptions(HandlerOptions{
		Ready:         func(context.Context) error { return nil },
		Authorizer:    dynamicSysAuth{allowFn: func() bool { return true }},
		Authenticator: fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "admin", Type: "user"}},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/k3s-images/sync", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec = httptest.NewRecorder()
	hDisabled.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled sync = %d, want 503", rec.Code)
	}
}
