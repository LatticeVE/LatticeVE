package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/templates"
)

type fakeCustomVMAndExportProjects struct {
	vmStore
	lastSpec               catalog.VMCreateSpec
	lastExportSpec         catalog.CreateTemplateFromVMSpec
	lastSnapshotExportSpec catalog.CreateTemplateFromSnapshotSpec
	lastCloneSpec          catalog.VMCloneSpec
	exportErr              error
}

func (f *fakeCustomVMAndExportProjects) CreateVM(_ context.Context, _ catalog.Principal, projectID string, spec catalog.VMCreateSpec) (catalog.VM, string, error) {
	f.lastSpec = spec
	disk := spec.RootDiskBytes
	if disk == 0 {
		disk = 20 << 30
	}
	return catalog.VM{
		ID:            "11111111-1111-4111-8111-111111111111",
		ProjectID:     projectID,
		Name:          spec.Name,
		TemplateID:    spec.TemplateID,
		ISOID:         spec.ISOID,
		OfferingID:    spec.OfferingID,
		Runtime:       "libvirt",
		State:         "queued",
		CPUs:          2,
		MemoryBytes:   2 << 30,
		RootDiskBytes: disk,
	}, "22222222-2222-4222-8222-222222222222", nil
}

func (f *fakeCustomVMAndExportProjects) CreateTemplateFromVM(_ context.Context, _ catalog.Principal, spec catalog.CreateTemplateFromVMSpec) (catalog.Template, error) {
	f.lastExportSpec = spec
	if f.exportErr != nil {
		return catalog.Template{}, f.exportErr
	}
	return catalog.Template{
		ID:         "33333333-3333-4333-8333-333333333333",
		ProjectID:  spec.ProjectID,
		Name:       spec.Name,
		OSType:     spec.OSType,
		Format:     "raw",
		State:      "preparing",
		SourceVMID: spec.VMID,
	}, nil
}

func (f *fakeCustomVMAndExportProjects) CreateTemplateFromSnapshot(_ context.Context, _ catalog.Principal, spec catalog.CreateTemplateFromSnapshotSpec) (catalog.Template, error) {
	f.lastSnapshotExportSpec = spec
	if f.exportErr != nil {
		return catalog.Template{}, f.exportErr
	}
	return catalog.Template{
		ID:         "44444444-4444-4444-8444-444444444444",
		ProjectID:  spec.ProjectID,
		Name:       spec.Name,
		OSType:     spec.OSType,
		Format:     "raw",
		State:      "preparing",
		SourceVMID: "11111111-1111-4111-8111-111111111111",
	}, nil
}

func (f *fakeCustomVMAndExportProjects) CloneVM(_ context.Context, _ catalog.Principal, spec catalog.VMCloneSpec) (catalog.VM, error) {
	f.lastCloneSpec = spec
	return catalog.VM{
		ID:        "55555555-5555-4555-8555-555555555555",
		ProjectID: spec.ProjectID,
		Name:      spec.Name,
		Runtime:   "libvirt",
		State:     "provisioning",
	}, nil
}

func TestCreateVMWithCustomRootDiskAndISOAndCreateTemplateFromVM(t *testing.T) {
	projID := "00000000-0000-4000-8000-000000000010"
	offID := "00000000-0000-4000-8000-000000000020"
	isoID := "00000000-0000-4000-8000-000000000030"
	tplID := "00000000-0000-4000-8000-000000000040"
	vmID := "11111111-1111-4111-8111-111111111111"

	store, err := templates.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	projects := &fakeCustomVMAndExportProjects{}
	handler := HandlerWithOptions(HandlerOptions{
		Authenticator:     allowAllProjectsAuth{},
		Authorizer:        allowAllProjectsAuth{},
		AccountAuthorizer: allowAllProjectsAuth{},
		Projects:          projects,
		TemplateStore:     store,
	})

	do := func(method, path string, body any, idemKey string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer tok")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	// 1. Reject providing both template_id and iso_id.
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/vms", map[string]any{
		"name": "bad-both", "template_id": tplID, "iso_id": isoID, "offering_id": offID,
	}, "k1"); w.Code != http.StatusBadRequest {
		t.Fatalf("both template_id and iso_id: got %d want 400: %s", w.Code, w.Body.String())
	}

	// 2. Reject non-512-aligned root_disk_bytes.
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/vms", map[string]any{
		"name": "bad-disk", "template_id": tplID, "offering_id": offID, "root_disk_bytes": 12345,
	}, "k2"); w.Code != http.StatusBadRequest {
		t.Fatalf("unaligned root_disk_bytes: got %d want 400: %s", w.Code, w.Body.String())
	}

	// 3. Create VM from ISO with custom 50 GiB root disk + 20 GiB data disk.
	customDisk := int64(50) << 30
	dataDisk := int64(20) << 30
	w := do(http.MethodPost, "/api/v1/projects/"+projID+"/vms", map[string]any{
		"name": "win11-installer", "iso_id": isoID, "offering_id": offID, "root_disk_bytes": customDisk,
		"data_disks": []map[string]any{{"name": "app-data", "size_bytes": dataDisk, "format": "qcow2"}},
	}, "k3")
	if w.Code != http.StatusAccepted {
		t.Fatalf("create ISO VM: got %d want 202: %s", w.Code, w.Body.String())
	}
	if projects.lastSpec.ISOID != isoID || projects.lastSpec.TemplateID != "" || projects.lastSpec.RootDiskBytes != customDisk {
		t.Fatalf("unexpected VMCreateSpec: %+v", projects.lastSpec)
	}
	if len(projects.lastSpec.DataDisks) != 1 || projects.lastSpec.DataDisks[0].SizeBytes != dataDisk || projects.lastSpec.DataDisks[0].Format != "qcow2" || projects.lastSpec.DataDisks[0].Name != "app-data" {
		t.Fatalf("unexpected DataDisks: %+v", projects.lastSpec.DataDisks)
	}
	if !strings.Contains(w.Body.String(), `"iso_id":"`+isoID+`"`) || !strings.Contains(w.Body.String(), `"root_disk_bytes":53687091200`) {
		t.Fatalf("unexpected VM response: %s", w.Body.String())
	}

	// 3b. Reject invalid data_disk (< 1 GiB or invalid format).
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/vms", map[string]any{
		"name": "bad-data-disk", "template_id": tplID, "offering_id": offID,
		"data_disks": []map[string]any{{"size_bytes": 512}},
	}, "k3b"); w.Code != http.StatusBadRequest {
		t.Fatalf("undersized data_disk: got %d want 400: %s", w.Code, w.Body.String())
	}

	// 4. Create template from stopped VM.
	w = do(http.MethodPost, "/api/v1/projects/"+projID+"/vms/"+vmID+"/create-template", map[string]any{
		"name": "win11-golden", "os_type": "windows", "minimum_cpus": 2, "minimum_memory_bytes": int64(4) << 30,
	}, "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("create-template: got %d want 202: %s", w.Code, w.Body.String())
	}
	if projects.lastExportSpec.Name != "win11-golden" || projects.lastExportSpec.OSType != "windows" || projects.lastExportSpec.VMID != vmID {
		t.Fatalf("unexpected export spec: %+v", projects.lastExportSpec)
	}
	if !strings.Contains(w.Body.String(), `"importing":true`) || !strings.Contains(w.Body.String(), `"source_vm_id":"`+vmID+`"`) {
		t.Fatalf("expected importing=true and source_vm_id in response: %s", w.Body.String())
	}

	// 5. Direct VM clone.
	w = do(http.MethodPost, "/api/v1/projects/"+projID+"/vms/"+vmID+"/clone", map[string]any{
		"name": "win11-clone", "include_volumes": true, "quiesce": true,
	}, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("clone VM: got %d want 201: %s", w.Code, w.Body.String())
	}
	if projects.lastCloneSpec.SourceVMID != vmID || projects.lastCloneSpec.Name != "win11-clone" || !projects.lastCloneSpec.IncludeVolumes || !projects.lastCloneSpec.Quiesce {
		t.Fatalf("unexpected clone spec: %+v", projects.lastCloneSpec)
	}

	// 6. Create template from ready VM snapshot.
	snapID := "66666666-6666-4666-8666-666666666666"
	w = do(http.MethodPost, "/api/v1/projects/"+projID+"/vm-snapshots/"+snapID+"/create-template", map[string]any{
		"name": "snap-golden", "os_type": "windows", "minimum_cpus": 2, "minimum_memory_bytes": int64(2) << 30,
	}, "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("snapshot create-template: got %d want 202: %s", w.Code, w.Body.String())
	}
	if projects.lastSnapshotExportSpec.SnapshotID != snapID || projects.lastSnapshotExportSpec.Name != "snap-golden" {
		t.Fatalf("unexpected snapshot export spec: %+v", projects.lastSnapshotExportSpec)
	}
}
