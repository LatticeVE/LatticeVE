package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/templates"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func okDownloadResponse(body string) *http.Response {
	header := http.Header{}
	header.Set("Content-Type", "application/octet-stream")
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: header, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
}

type fakeTemplateStore struct {
	mu        sync.Mutex
	raw       map[string][]byte
	limits    []int64
	deleted   []string
	importErr error
}

func (f *fakeTemplateStore) ImportRaw(_ context.Context, templateID string, src io.Reader, maxBytes int64) (int64, [sha256.Size]byte, bool, error) {
	if f.importErr != nil {
		return 0, [32]byte{}, false, f.importErr
	}
	data, err := io.ReadAll(io.LimitReader(src, maxBytes+1))
	if err != nil {
		return 0, [32]byte{}, false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.raw == nil {
		f.raw = map[string][]byte{}
	}
	f.limits = append(f.limits, maxBytes)
	f.raw[templateID] = data
	return int64(len(data)), sha256.Sum256(data), true, nil
}

func (f *fakeTemplateStore) OpenRaw(string) (*os.File, int64, error) {
	return nil, 0, errors.New("not used")
}

func (f *fakeTemplateStore) Delete(templateID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, templateID)
	delete(f.raw, templateID)
	return nil
}

type fakeImportCatalog struct {
	pending       []catalog.TemplateImport
	limit         int64
	limitErr      error
	verified      map[string][32]byte
	verifiedSizes map[string]int64
	errorsByID    map[string]string
}

func newFakeImportCatalog(pending ...catalog.TemplateImport) *fakeImportCatalog {
	return &fakeImportCatalog{pending: pending, verified: map[string][32]byte{}, verifiedSizes: map[string]int64{}, errorsByID: map[string]string{}}
}

func (f *fakeImportCatalog) ListPendingTemplateImports(context.Context) ([]catalog.TemplateImport, error) {
	return f.pending, nil
}

func (f *fakeImportCatalog) ListReadyTemplatesWithKernels(context.Context) ([]catalog.TemplateImport, error) {
	return nil, nil
}

func (f *fakeImportCatalog) RecordTemplateImportError(_ context.Context, templateID, sourceURL, sourceSHA256, message string) error {
	f.errorsByID[templateID] = message
	return nil
}

func (f *fakeImportCatalog) RecordVerifiedRawTemplate(_ context.Context, templateID string, sizeBytes int64, digest [32]byte, sourceURL, sourceSHA256 string) error {
	f.verified[templateID] = digest
	f.verifiedSizes[templateID] = sizeBytes
	return nil
}

func (f *fakeImportCatalog) TemplateUploadLimit(context.Context, string) (int64, error) {
	return f.limit, f.limitErr
}

func (f *fakeImportCatalog) CreateTemplate(_ context.Context, spec catalog.TemplateSpec) (catalog.Template, error) {
	return catalog.Template{ID: "template-id", Name: spec.Name, ImageRef: spec.ImageRef, OSType: spec.OSType, State: "preparing", SourceURL: spec.SourceURL}, nil
}

func (f *fakeImportCatalog) ListTemplates(context.Context) ([]catalog.Template, error) {
	return nil, nil
}
func (f *fakeImportCatalog) ListVMOfferings(context.Context) ([]catalog.VMOffering, error) {
	return nil, nil
}
func (f *fakeImportCatalog) CreateVMOffering(_ context.Context, spec catalog.VMOfferingSpec) (catalog.VMOffering, error) {
	return catalog.VMOffering{ID: "offering-id", Name: spec.Name}, nil
}
func (f *fakeImportCatalog) ListProjectTemplates(context.Context, string) ([]catalog.Template, error) {
	return nil, nil
}
func (f *fakeImportCatalog) CreateProjectTemplate(_ context.Context, spec catalog.TemplateSpec) (catalog.Template, error) {
	return catalog.Template{ID: "project-template-id", ProjectID: spec.ProjectID, Name: spec.Name, State: "preparing"}, nil
}
func (f *fakeImportCatalog) TemplateOwnedByProject(context.Context, string, string) (bool, error) {
	return true, nil
}
func (f *fakeImportCatalog) ListProjectVMOfferings(context.Context, string) ([]catalog.VMOffering, error) {
	return nil, nil
}
func (f *fakeImportCatalog) CreateProjectVMOffering(_ context.Context, spec catalog.VMOfferingSpec) (catalog.VMOffering, error) {
	return catalog.VMOffering{ID: "project-offering-id", Name: spec.Name}, nil
}
func (f *fakeImportCatalog) ListProjectNetworkOfferings(context.Context, string) ([]catalog.NetworkOffering, error) {
	return nil, nil
}
func (f *fakeImportCatalog) CreateProjectNetworkOffering(_ context.Context, spec catalog.NetworkOfferingSpec) (catalog.NetworkOffering, error) {
	return catalog.NetworkOffering{ID: "project-net-offering-id", Name: spec.Name}, nil
}

func TestTemplateImporterProcessedPendingImport(t *testing.T) {
	payload := []byte("verified-raw-template")
	digest := sha256.Sum256(payload)
	templateID := "00000000-0000-4000-8000-000000000901"
	cat := newFakeImportCatalog(catalog.TemplateImport{
		TemplateID:   templateID,
		SourceURL:    "https://objects.example.com/base.raw?X-Amz-Signature=secret",
		SourceSHA256: hex.EncodeToString(digest[:]),
	})
	cat.limit = 4096
	store := &fakeTemplateStore{}
	importer := &TemplateImporter{
		Store:    store,
		Catalog:  cat,
		MaxBytes: 2048,
		Downloader: &templates.Downloader{Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return okDownloadResponse(string(payload)), nil
		})}},
	}
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending: %v", err)
	}
	if got := cat.verified[templateID]; got != digest || cat.verifiedSizes[templateID] != int64(len(payload)) {
		t.Fatalf("verified digest=%x size=%d", got, cat.verifiedSizes[templateID])
	}
	if len(cat.errorsByID) != 0 || len(store.deleted) != 0 {
		t.Fatalf("unexpected errors=%v deleted=%v", cat.errorsByID, store.deleted)
	}
	if len(store.limits) != 1 || store.limits[0] != 2048 {
		t.Fatalf("store limits=%v, want [2048]", store.limits)
	}

	// Project quota tighter than maxBytes is passed as the effective limit.
	cat = newFakeImportCatalog(catalog.TemplateImport{TemplateID: templateID, SourceURL: "https://objects.example.com/base.raw"})
	cat.limit = 512
	store = &fakeTemplateStore{}
	importer.Store, importer.Catalog = store, cat
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending quota: %v", err)
	}
	if len(store.limits) != 1 || store.limits[0] != 512 {
		t.Fatalf("quota-limited store limits=%v, want [512]", store.limits)
	}
}

func TestTemplateImporterImportsPairedKernel(t *testing.T) {
	rawPayload := bytes.Repeat([]byte("R"), 512)
	rawDigest := sha256.Sum256(rawPayload)
	kernelPayload := make([]byte, 64)
	copy(kernelPayload[0:4], []byte{0x7f, 'E', 'L', 'F'})
	kernelPayload[4] = 2 // ELFCLASS64
	kernelPayload[5] = 1 // ELFDATA2LSB
	kernelPayload[6] = 1
	kernelPayload[18] = 0x3e // EM_X86_64
	kernelDigest := sha256.Sum256(kernelPayload)
	templateID := "00000000-0000-4000-8000-000000000905"
	store, err := templates.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cat := newFakeImportCatalog(catalog.TemplateImport{
		TemplateID:   templateID,
		SourceURL:    "https://objects.example.com/base.raw",
		SourceSHA256: hex.EncodeToString(rawDigest[:]),
		KernelURL:    "https://objects.example.com/vmlinux",
		KernelSHA256: hex.EncodeToString(kernelDigest[:]),
	})
	cat.limit = 4096
	importer := &TemplateImporter{
		Store:    store,
		Catalog:  cat,
		MaxBytes: 4096,
		Downloader: &templates.Downloader{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/vmlinux") {
				return okDownloadResponse(string(kernelPayload)), nil
			}
			return okDownloadResponse(string(rawPayload)), nil
		})}},
	}
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending: %v", err)
	}
	if cat.verified[templateID] != rawDigest {
		t.Fatalf("verified raw digest=%x, want %x", cat.verified[templateID], rawDigest)
	}
	kernelSHA := hex.EncodeToString(kernelDigest[:])
	if !store.HasKernel(kernelSHA) {
		t.Fatalf("paired kernel %s was not cached", kernelSHA)
	}
	kernelFile, _, err := store.OpenKernel(kernelSHA)
	if err != nil {
		t.Fatalf("OpenKernel: %v", err)
	}
	gotKernel, err := io.ReadAll(kernelFile)
	_ = kernelFile.Close()
	if err != nil || !bytes.Equal(gotKernel, kernelPayload) {
		t.Fatalf("cached kernel mismatch: err=%v got=%q", err, gotKernel)
	}
}

func TestTemplateImporterReplacesExistingRawArtifact(t *testing.T) {
	templateID := "00000000-0000-4000-8000-000000000904"
	oldPayload := bytes.Repeat([]byte("old-raw-template"), 64)
	newPayload := bytes.Repeat([]byte("new-raw-template"), 64)
	newDigest := sha256.Sum256(newPayload)
	store, err := templates.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, _, _, err := store.ImportRaw(context.Background(), templateID, bytes.NewReader(oldPayload), int64(len(oldPayload))); err != nil {
		t.Fatalf("seed raw artifact: %v", err)
	}
	cat := newFakeImportCatalog(catalog.TemplateImport{
		TemplateID:   templateID,
		SourceURL:    "https://objects.example.com/base.raw",
		SourceSHA256: hex.EncodeToString(newDigest[:]),
	})
	cat.limit = 4096
	importer := &TemplateImporter{
		Store:    store,
		Catalog:  cat,
		MaxBytes: 4096,
		Downloader: &templates.Downloader{Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return okDownloadResponse(string(newPayload)), nil
		})}},
	}
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending: %v", err)
	}
	if cat.verified[templateID] != newDigest {
		t.Fatalf("verified digest=%x, want %x", cat.verified[templateID], newDigest)
	}
	file, size, err := store.OpenRaw(templateID)
	if err != nil {
		t.Fatalf("OpenRaw: %v", err)
	}
	got, err := io.ReadAll(file)
	_ = file.Close()
	if err != nil || size != int64(len(newPayload)) || !bytes.Equal(got, newPayload) {
		t.Fatalf("replaced raw content size=%d err=%v got=%q", size, err, got)
	}
}

func TestTemplateImporterRecordsBoundedErrorsAndDeletesArtifacts(t *testing.T) {
	payload := []byte("verified-raw-template")
	templateID := "00000000-0000-4000-8000-000000000902"
	cat := newFakeImportCatalog(catalog.TemplateImport{
		TemplateID:   templateID,
		SourceURL:    "https://objects.example.com/base.raw?X-Amz-Signature=secret",
		SourceSHA256: strings.Repeat("00", 32),
	})
	store := &fakeTemplateStore{}
	importer := &TemplateImporter{
		Store:    store,
		Catalog:  cat,
		MaxBytes: 4096,
		Downloader: &templates.Downloader{Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return okDownloadResponse(string(payload)), nil
		})}},
	}
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending checksum mismatch: %v", err)
	}
	if cat.errorsByID[templateID] != "template image SHA-256 checksum does not match" {
		t.Fatalf("recorded error = %q", cat.errorsByID[templateID])
	}
	if len(store.deleted) != 1 || store.deleted[0] != templateID {
		t.Fatalf("deleted artifacts=%v, want [%s]", store.deleted, templateID)
	}
	if len(cat.verified) != 0 {
		t.Fatalf("unexpected verified records: %v", cat.verified)
	}

	cat = newFakeImportCatalog(catalog.TemplateImport{TemplateID: templateID, SourceURL: "https://objects.example.com/base.raw"})
	cat.limitErr = catalog.ErrQuotaExceeded
	store = &fakeTemplateStore{}
	importer.Store, importer.Catalog = store, cat
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending quota error: %v", err)
	}
	if cat.errorsByID[templateID] != "project template storage quota would be exceeded" || len(store.limits) != 0 {
		t.Fatalf("quota errors=%v limits=%v", cat.errorsByID, store.limits)
	}

	cat = newFakeImportCatalog(catalog.TemplateImport{TemplateID: templateID, SourceURL: "https://objects.example.com/base.raw"})
	cat.limitErr = catalog.ErrNotFound
	importer.Catalog = cat
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending deleted template: %v", err)
	}
	if len(cat.errorsByID) != 0 || len(cat.verified) != 0 {
		t.Fatalf("deleted template unexpectedly processed: errors=%v verified=%v", cat.errorsByID, cat.verified)
	}
}

type fakeTemplateImportSourceStore struct {
	gotTemplateID string
	gotProjectID  string
	gotURL        string
	gotSHA        string
	err           error
}

func (f *fakeTemplateImportSourceStore) SetTemplateImportSource(_ context.Context, projectID, templateID, sourceURL, sourceSHA256 string) (catalog.Template, error) {
	f.gotProjectID, f.gotTemplateID, f.gotURL, f.gotSHA = projectID, templateID, sourceURL, sourceSHA256
	if f.err != nil {
		return catalog.Template{}, f.err
	}
	return catalog.Template{ID: templateID, ProjectID: projectID, State: "preparing", SourceURL: sourceURL}, nil
}

func TestSetTemplateImportSourceRoute(t *testing.T) {
	templateID := "00000000-0000-4000-8000-000000000903"
	store := &fakeTemplateStore{}
	record := &fakeTemplateImportSourceStore{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/templates/{templateID}/import-url", setTemplateImportSource(store, nil, record, false))
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	rec := do(http.MethodPost, "/api/v1/templates/"+templateID+"/import-url", `{"url":"http://127.0.0.1/base.raw"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unsafe URL status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/v1/templates/"+templateID+"/import-url", `{"url":"https://objects.example.com/base.raw?sig=secret","sha256":"bad"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad sha status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPost, "/api/v1/templates/"+templateID+"/import-url", `{"url":"https://objects.example.com/base.raw?sig=secret","sha256":"`+strings.Repeat("AB", 32)+`"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid import-url status=%d body=%s", rec.Code, rec.Body.String())
	}
	if record.gotTemplateID != templateID || record.gotURL == "" || !strings.Contains(record.gotURL, "secret") || record.gotSHA != strings.Repeat("ab", 32) {
		t.Fatalf("recorded source=%+v", record)
	}
	if strings.Contains(rec.Body.String(), "sig=secret") || strings.Contains(rec.Body.String(), "source_url") {
		t.Fatalf("response leaked source URL: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"importing":true`) {
		t.Fatalf("expected importing:true in import-url response: %s", rec.Body.String())
	}
	record.err = catalog.ErrConflict
	rec = do(http.MethodPost, "/api/v1/templates/"+templateID+"/import-url", `{"url":"https://objects.example.com/base.raw"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict status=%d body=%s", rec.Code, rec.Body.String())
	}
	record.err = catalog.ErrNotFound
	rec = do(http.MethodPost, "/api/v1/templates/"+templateID+"/import-url", `{"url":"https://objects.example.com/base.raw"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("not found status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestCreateTemplateSourceURLValidation(t *testing.T) {
	store := &fakeImportCatalog{}
	handler := createTemplate(store, true)
	do := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/templates", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	base := `{"name":"img","image_ref":"local://img","os_type":"linux","minimum_cpus":1,"minimum_memory_bytes":536870912`
	rec := do(base + `,"source_url":"http://10.0.0.1/image.raw"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("private source URL status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(base + `,"source_url":"https://objects.example.com/image.raw","source_sha256":"zz"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad source_sha256 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(base + `,"source_url":"https://objects.example.com/image.raw?sig=secret","source_sha256":"` + strings.Repeat("AB", 32) + `"}`); rec.Code != http.StatusCreated {
		t.Fatalf("valid source URL status=%d body=%s", rec.Code, rec.Body.String())
	} else {
		if strings.Contains(rec.Body.String(), "sig=secret") || strings.Contains(rec.Body.String(), "source_url") {
			t.Fatalf("response leaked source URL: %s", rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"importing":true`) {
			t.Fatalf("expected importing:true indicator for URL-importing template, body=%s", rec.Body.String())
		}
	}

	if rec := do(base + `}`); rec.Code != http.StatusCreated {
		t.Fatalf("manual-upload template status=%d body=%s", rec.Code, rec.Body.String())
	} else if strings.Contains(rec.Body.String(), `"importing"`) {
		t.Fatalf("expected importing omitted for manual-upload template, body=%s", rec.Body.String())
	}

	unavailable := createTemplate(store, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/templates", bytes.NewBufferString(base+`,"source_url":"https://objects.example.com/image.raw"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	unavailable.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable store status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSetProjectTemplateImportSourceRequiresOwnership(t *testing.T) {
	projectID := "00000000-0000-4000-8000-000000000101"
	templateID := "00000000-0000-4000-8000-000000000904"
	store := &fakeTemplateStore{}
	pc := &projectTemplateSourceCatalog{owned: false}
	record := &fakeTemplateImportSourceStore{}
	handler := setProjectTemplateImportSource(store, pc, record)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/templates/"+templateID+"/import-url", strings.NewReader(`{"url":"https://objects.example.com/base.raw"}`))
	req.SetPathValue("projectID", projectID)
	req.SetPathValue("templateID", templateID)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler(rec, req, authn.Principal{})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("non-owned project template status=%d body=%s", rec.Code, rec.Body.String())
	}
	pc.owned = true
	req = httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID+"/templates/"+templateID+"/import-url", strings.NewReader(`{"url":"https://objects.example.com/base.raw"}`))
	req.SetPathValue("projectID", projectID)
	req.SetPathValue("templateID", templateID)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler(rec, req, authn.Principal{})
	if rec.Code != http.StatusAccepted || record.gotProjectID != projectID {
		t.Fatalf("owned project template status=%d body=%s record=%+v", rec.Code, rec.Body.String(), record)
	}
	_ = json.Valid(rec.Body.Bytes())
}

type projectTemplateSourceCatalog struct {
	owned bool
	fakeImportCatalog
}

func (p *projectTemplateSourceCatalog) TemplateOwnedByProject(context.Context, string, string) (bool, error) {
	return p.owned, nil
}

func TestImportRawDoesNotDeleteReadyTemplateOnConflict(t *testing.T) {
	templateID := "00000000-0000-4000-8000-000000000999"
	existing := bytes.Repeat([]byte("A"), 512)
	incoming := bytes.Repeat([]byte("B"), 512)
	store, err := templates.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, _, _, err := store.ImportRaw(context.Background(), templateID, bytes.NewReader(existing), int64(len(existing))); err != nil {
		t.Fatalf("seed raw artifact: %v", err)
	}
	recStore := newFakeImportCatalog(catalog.TemplateImport{})
	handler := importRawTemplate(store, recStore, 1024)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/templates/"+templateID+"/import", bytes.NewReader(incoming))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.SetPathValue("templateID", templateID)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflicting import status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	f, _, err := store.OpenRaw(templateID)
	if err != nil {
		t.Fatalf("existing ready template artifact was deleted: %v", err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(got, existing) {
		t.Fatalf("existing ready template artifact was overwritten")
	}
}

type fakeMetaImportCatalog struct {
	fakeImportCatalog
	meta map[string]catalog.TemplateValidationMeta
}

func (f *fakeMetaImportCatalog) TemplateValidationMeta(_ context.Context, templateID string) (catalog.TemplateValidationMeta, error) {
	m, ok := f.meta[templateID]
	if !ok {
		return catalog.TemplateValidationMeta{}, catalog.ErrNotFound
	}
	return m, nil
}

func TestImportRawTemplateValidatesContentFormat(t *testing.T) {
	rawID := "00000000-0000-4000-8000-000000000801"
	fcID := "00000000-0000-4000-8000-000000000802"
	store, err := templates.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	recStore := &fakeMetaImportCatalog{
		fakeImportCatalog: *newFakeImportCatalog(),
		meta: map[string]catalog.TemplateValidationMeta{
			rawID: {Format: "raw", Architecture: "amd64"},
			fcID:  {Format: "firecracker_ext4", Architecture: "amd64", K3sVersion: "v1.37.4+k3s1"},
		},
	}
	handler := importRawTemplate(store, recStore, 1<<20)

	// QCOW2 uploaded as raw template must be rejected with HTTP 400.
	qcow2 := append([]byte{'Q', 'F', 'I', 0xfb}, make([]byte, 4092)...)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/templates/"+rawID+"/import", bytes.NewReader(qcow2))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.SetPathValue("templateID", rawID)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "QCOW2") {
		t.Fatalf("qcow2 raw upload = %d body=%s, want 400 mentioning QCOW2", rec.Code, rec.Body.String())
	}

	// Valid MBR raw image succeeds.
	mbr := make([]byte, 4096)
	mbr[446+4] = 0x83
	mbr[510] = 0x55
	mbr[511] = 0xAA
	req = httptest.NewRequest(http.MethodPost, "/api/v1/templates/"+rawID+"/import", bytes.NewReader(mbr))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.SetPathValue("templateID", rawID)
	rec = httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid MBR raw upload = %d body=%s, want 200", rec.Code, rec.Body.String())
	}

	// MBR uploaded as firecracker_ext4 must be rejected with HTTP 400.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/templates/"+fcID+"/import", bytes.NewReader(mbr))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.SetPathValue("templateID", fcID)
	rec = httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "partitioned") {
		t.Fatalf("MBR firecracker_ext4 upload = %d body=%s, want 400 mentioning partitioned", rec.Code, rec.Body.String())
	}
	if _, _, err := store.OpenRaw(fcID); err == nil {
		t.Fatal("invalid firecracker_ext4 template should not be stored")
	}
}

func TestTemplateImporterRecordsFormatValidationError(t *testing.T) {
	templateID := "00000000-0000-4000-8000-000000000803"
	store, err := templates.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	bad := append([]byte{'Q', 'F', 'I', 0xfb}, make([]byte, 4092)...)
	cat := newFakeImportCatalog(catalog.TemplateImport{
		TemplateID:   templateID,
		Format:       "firecracker_ext4",
		Architecture: "amd64",
		K3sVersion:   "v1.37.4+k3s1",
		SourceURL:    "https://images.example.com/bad.ext4",
	})
	importer := &TemplateImporter{
		Store:    store,
		Catalog:  cat,
		MaxBytes: 1 << 20,
		Downloader: &templates.Downloader{Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return okDownloadResponse(string(bad)), nil
		})}},
	}
	if err := importer.ProcessPending(context.Background()); err != nil {
		t.Fatalf("ProcessPending: %v", err)
	}
	gotErr := cat.errorsByID[templateID]
	if !strings.Contains(gotErr, "QCOW2") {
		t.Fatalf("import_error = %q, want QCOW2 validation error", gotErr)
	}
	if _, _, err := store.OpenRaw(templateID); err == nil {
		t.Fatal("invalid URL-imported template should not be published")
	}
}
