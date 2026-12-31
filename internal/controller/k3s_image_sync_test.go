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

type lockingFakeStore struct {
	fakeOfficialTemplateStore
	locked int
}

func (s *lockingFakeStore) WithK3sImageSyncLock(ctx context.Context, fn func(context.Context) error) error {
	s.locked++
	return fn(ctx)
}

func TestK3sImageSyncerUsesExternalLock(t *testing.T) {
	store := &lockingFakeStore{}
	syncer := &K3sImageSyncer{
		Store:       store,
		ManifestURL: "https://images.example.test/index.json",
		AutoImport:  "all",
		HTTPClient:  imageManifestResponse(t, []k3s.ImageManifestEntry{testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-amd64")}),
	}
	if count, err := syncer.SyncOnce(context.Background()); err != nil || count != 1 || store.locked != 1 {
		t.Fatalf("SyncOnce locked=%d count=%d err=%v", store.locked, count, err)
	}
}

func TestK3sImageSyncerImportRejectsAmbiguousVersion(t *testing.T) {
	amdEntry := testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-amd64")
	armEntry := testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-arm64")
	armEntry.Arch = "arm64"
	store := &fakeOfficialTemplateStore{}
	syncer := &K3sImageSyncer{
		Store:       store,
		ManifestURL: "https://images.example.test/index.json",
		HTTPClient:  imageManifestResponse(t, []k3s.ImageManifestEntry{amdEntry, armEntry}),
	}

	if _, err := syncer.ImportImage(context.Background(), "", "v1.37.4+k3s1", ""); !errors.Is(err, catalog.ErrInvalidSpecification) {
		t.Fatalf("ambiguous ImportImage error = %v, want ErrInvalidSpecification", err)
	}
	if len(store.specs) != 0 {
		t.Fatalf("ambiguous ImportImage upserted %d specs", len(store.specs))
	}
	if _, err := syncer.ImportImage(context.Background(), "", "v1.37.4+k3s1", "arm64"); err != nil {
		t.Fatalf("architecture-qualified ImportImage: %v", err)
	}
	if len(store.specs) != 1 || store.specs[0].Architecture != "arm64" || store.specs[0].Name != armEntry.Name {
		t.Fatalf("imported specs = %#v", store.specs)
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

type fakeCatalogListers struct {
	templates []catalog.Template
	zones     []catalog.Zone
	hosts     map[string][]catalog.Host
}

func (f *fakeCatalogListers) ListTemplates(context.Context) ([]catalog.Template, error) {
	return f.templates, nil
}
func (f *fakeCatalogListers) ListZones(context.Context) ([]catalog.Zone, error) {
	return f.zones, nil
}
func (f *fakeCatalogListers) ListHosts(_ context.Context, zoneID string) ([]catalog.Host, error) {
	return f.hosts[zoneID], nil
}

func TestK3sCatalogListImportAndAutoImportModes(t *testing.T) {
	amdEntry := testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-amd64")
	amdEntry.OSType = "linux"
	armEntry := testImageEntry("v1.37.4+k3s1", "almalinux10-k3s-v1.37.4-k3s1-arm64")
	armEntry.Arch = "arm64"
	armEntry.OSType = "linux"

	store := &fakeOfficialTemplateStore{}
	listers := &fakeCatalogListers{
		templates: []catalog.Template{{
			ID:           "00000000-0000-4000-8000-000000000101",
			Name:         amdEntry.Name,
			OfficialK3s:  true,
			K3sVersion:   amdEntry.K3sVersion,
			Format:       "firecracker_ext4",
			Architecture: "amd64",
			State:        "ready",
		}},
		zones: []catalog.Zone{{ID: "00000000-0000-4000-8000-000000000001", Name: "z1"}},
		hosts: map[string][]catalog.Host{
			"00000000-0000-4000-8000-000000000001": {{ID: "h1", State: "enabled", Architecture: "amd64"}},
		},
	}
	syncer := &K3sImageSyncer{
		Store:       store,
		Templates:   listers,
		Hosts:       listers,
		ManifestURL: "https://images.example.test/index.json",
		AutoImport:  "off",
		HTTPClient:  imageManifestResponse(t, []k3s.ImageManifestEntry{amdEntry, armEntry}),
	}

	// AutoImport=off refreshes cache without upserting templates.
	if synced, err := syncer.SyncOnce(context.Background()); err != nil || synced != 0 || len(store.specs) != 0 {
		t.Fatalf("AutoImport=off SyncOnce = synced=%d err=%v specs=%d", synced, err, len(store.specs))
	}

	// AutoImport=matching-arch imports only amd64 (matching enabled host).
	syncer.AutoImport = "matching-arch"
	if synced, err := syncer.SyncOnce(context.Background()); err != nil || synced != 1 || len(store.specs) != 1 || store.specs[0].Architecture != "amd64" {
		t.Fatalf("AutoImport=matching-arch SyncOnce = synced=%d err=%v specs=%#v", synced, err, store.specs)
	}
	syncer.AutoImport = "off"
	store.specs = nil

	h := HandlerWithOptions(HandlerOptions{
		Ready:          func(context.Context) error { return nil },
		Authorizer:     dynamicSysAuth{allowFn: func() bool { return true }},
		Authenticator:  fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.test", Subject: "admin", Type: "user"}},
		K3sImageSyncer: syncer,
	})

	// GET /api/v1/cluster/k3s-images/catalog annotates local state + host availability.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cluster/k3s-images/catalog", nil)
	req.Header.Set("Authorization", "Bearer good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET catalog = %d body=%s", rec.Code, rec.Body.String())
	}
	var catResp struct {
		Images     []catalog.K3sCatalogImage `json:"images"`
		AutoImport string                    `json:"auto_import"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &catResp); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if len(catResp.Images) != 2 || catResp.AutoImport != "off" {
		t.Fatalf("unexpected catalog response: %#v", catResp)
	}
	if catResp.Images[0].Architecture != "amd64" || catResp.Images[0].Status != "ready" || !catResp.Images[0].HostAvailable {
		t.Fatalf("unexpected amd64 catalog item: %#v", catResp.Images[0])
	}
	if catResp.Images[1].Architecture != "arm64" || catResp.Images[1].Status != "not_imported" || catResp.Images[1].HostAvailable {
		t.Fatalf("unexpected arm64 catalog item: %#v", catResp.Images[1])
	}

	// POST /api/v1/cluster/k3s-images/import imports only the chosen arm64 image.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/k3s-images/import", strings.NewReader(`{"name":"almalinux10-k3s-v1.37.4-k3s1-arm64"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || len(store.specs) != 1 || store.specs[0].Architecture != "arm64" {
		t.Fatalf("POST import = %d body=%s specs=%#v", rec.Code, rec.Body.String(), store.specs)
	}

	// Ambiguous k3s_version without architecture -> 400
	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/k3s-images/import", strings.NewReader(`{"k3s_version":"v1.37.4+k3s1"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST ambiguous import = %d, want 400", rec.Code)
	}

	// Unknown image -> 404
	req = httptest.NewRequest(http.MethodPost, "/api/v1/cluster/k3s-images/import", strings.NewReader(`{"name":"does-not-exist"}`))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST import missing = %d, want 404", rec.Code)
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
