package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type fakeComputeGroupsStore struct {
	instGroups map[string]catalog.InstanceGroup
	affGroups  map[string]catalog.AffinityGroup
	asGroups   map[string]catalog.AutoScaleGroup
	isos       map[string]catalog.ISO
}

func (f *fakeComputeGroupsStore) ListInstanceGroups(_ context.Context, _ string) ([]catalog.InstanceGroup, error) {
	out := make([]catalog.InstanceGroup, 0, len(f.instGroups))
	for _, g := range f.instGroups {
		out = append(out, g)
	}
	return out, nil
}

func (f *fakeComputeGroupsStore) CreateInstanceGroup(_ context.Context, spec catalog.InstanceGroupSpec) (catalog.InstanceGroup, error) {
	g := catalog.InstanceGroup{
		ID: "00000000-0000-4000-8000-000000000801", ProjectID: spec.ProjectID,
		Name: spec.Name, Description: spec.Description, VMIDs: []string{}, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	f.instGroups[g.ID] = g
	return g, nil
}

func (f *fakeComputeGroupsStore) AddInstanceGroupVM(_ context.Context, _, groupID, vmID string) error {
	g, ok := f.instGroups[groupID]
	if !ok {
		return catalog.ErrNotFound
	}
	g.VMIDs = append(g.VMIDs, vmID)
	f.instGroups[groupID] = g
	return nil
}

func (f *fakeComputeGroupsStore) RemoveInstanceGroupVM(_ context.Context, _, groupID, _ string) error {
	g, ok := f.instGroups[groupID]
	if !ok {
		return catalog.ErrNotFound
	}
	g.VMIDs = []string{}
	f.instGroups[groupID] = g
	return nil
}

func (f *fakeComputeGroupsStore) DeleteInstanceGroup(_ context.Context, _, groupID string) error {
	delete(f.instGroups, groupID)
	return nil
}

func (f *fakeComputeGroupsStore) ListAffinityGroups(_ context.Context, _ string) ([]catalog.AffinityGroup, error) {
	out := make([]catalog.AffinityGroup, 0, len(f.affGroups))
	for _, g := range f.affGroups {
		out = append(out, g)
	}
	return out, nil
}

func (f *fakeComputeGroupsStore) CreateAffinityGroup(_ context.Context, spec catalog.AffinityGroupSpec) (catalog.AffinityGroup, error) {
	g := catalog.AffinityGroup{
		ID: "00000000-0000-4000-8000-000000000802", ProjectID: spec.ProjectID,
		Name: spec.Name, Type: spec.Type, VMIDs: []string{}, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	f.affGroups[g.ID] = g
	return g, nil
}

func (f *fakeComputeGroupsStore) AddAffinityGroupVM(_ context.Context, _, groupID, vmID string) error {
	g, ok := f.affGroups[groupID]
	if !ok {
		return catalog.ErrNotFound
	}
	g.VMIDs = append(g.VMIDs, vmID)
	f.affGroups[groupID] = g
	return nil
}

func (f *fakeComputeGroupsStore) RemoveAffinityGroupVM(_ context.Context, _, groupID, _ string) error {
	g, ok := f.affGroups[groupID]
	if !ok {
		return catalog.ErrNotFound
	}
	g.VMIDs = []string{}
	f.affGroups[groupID] = g
	return nil
}

func (f *fakeComputeGroupsStore) DeleteAffinityGroup(_ context.Context, _, groupID string) error {
	delete(f.affGroups, groupID)
	return nil
}

func (f *fakeComputeGroupsStore) ListAutoScaleGroups(_ context.Context, _ string) ([]catalog.AutoScaleGroup, error) {
	out := make([]catalog.AutoScaleGroup, 0, len(f.asGroups))
	for _, g := range f.asGroups {
		out = append(out, g)
	}
	return out, nil
}

func (f *fakeComputeGroupsStore) CreateAutoScaleGroup(_ context.Context, spec catalog.AutoScaleGroupSpec) (catalog.AutoScaleGroup, error) {
	g := catalog.AutoScaleGroup{
		ID: "00000000-0000-4000-8000-000000000803", ProjectID: spec.ProjectID, Name: spec.Name,
		TemplateID: spec.TemplateID, OfferingID: spec.OfferingID, MinMembers: 1, MaxMembers: 5, DesiredMembers: 2, State: "enabled",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	f.asGroups[g.ID] = g
	return g, nil
}

func (f *fakeComputeGroupsStore) ScaleAutoScaleGroup(_ context.Context, _, groupID string, spec catalog.AutoScaleUpdateSpec) (catalog.AutoScaleGroup, error) {
	g, ok := f.asGroups[groupID]
	if !ok {
		return catalog.AutoScaleGroup{}, catalog.ErrNotFound
	}
	if spec.DesiredMembers != nil {
		g.DesiredMembers = *spec.DesiredMembers
	}
	f.asGroups[groupID] = g
	return g, nil
}

func (f *fakeComputeGroupsStore) DeleteAutoScaleGroup(_ context.Context, _, groupID string) error {
	delete(f.asGroups, groupID)
	return nil
}

func (f *fakeComputeGroupsStore) ListISOs(_ context.Context, _ string) ([]catalog.ISO, error) {
	out := make([]catalog.ISO, 0, len(f.isos))
	for _, iso := range f.isos {
		out = append(out, iso)
	}
	return out, nil
}

func (f *fakeComputeGroupsStore) CreateISO(_ context.Context, spec catalog.ISOSpec) (catalog.ISO, error) {
	iso := catalog.ISO{
		ID: "00000000-0000-4000-8000-000000000804", ProjectID: spec.ProjectID, Name: spec.Name,
		URL: spec.URL, OSType: "linux", Bootable: true, State: "ready", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	f.isos[iso.ID] = iso
	return iso, nil
}

func (f *fakeComputeGroupsStore) AttachISO(_ context.Context, _, isoID, vmID string) (catalog.ISO, error) {
	iso, ok := f.isos[isoID]
	if !ok {
		return catalog.ISO{}, catalog.ErrNotFound
	}
	iso.AttachedVMID = vmID
	f.isos[isoID] = iso
	return iso, nil
}

func (f *fakeComputeGroupsStore) DetachISO(_ context.Context, _, isoID string) (catalog.ISO, error) {
	iso, ok := f.isos[isoID]
	if !ok {
		return catalog.ISO{}, catalog.ErrNotFound
	}
	iso.AttachedVMID = ""
	f.isos[isoID] = iso
	return iso, nil
}

func (f *fakeComputeGroupsStore) DeleteISO(_ context.Context, _, isoID string) error {
	delete(f.isos, isoID)
	return nil
}

func TestComputeGroupsRoutes(t *testing.T) {
	store := &fakeComputeGroupsStore{
		instGroups: make(map[string]catalog.InstanceGroup),
		affGroups:  make(map[string]catalog.AffinityGroup),
		asGroups:   make(map[string]catalog.AutoScaleGroup),
		isos:       make(map[string]catalog.ISO),
	}
	auth := allowAllProjectsAuth{}
	h := HandlerWithOptions(HandlerOptions{
		Authenticator:     auth,
		Authorizer:        auth,
		AccountAuthorizer: auth,
		ComputeGroups:     store,
	})
	projID := "00000000-0000-4000-8000-000000000101"
	vmID := "00000000-0000-4000-8000-000000000103"
	tplID := "00000000-0000-4000-8000-000000000104"
	offID := "00000000-0000-4000-8000-000000000105"

	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer tok")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/instance-groups", map[string]any{"name": "web-tier"}); w.Code != http.StatusCreated {
		t.Fatalf("create instance group = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/instance-groups/00000000-0000-4000-8000-000000000801/vms", map[string]any{"vm_id": vmID}); w.Code != http.StatusNoContent {
		t.Fatalf("add vm to instance group = %d", w.Code)
	}
	if w := do(http.MethodDelete, "/api/v1/projects/"+projID+"/instance-groups/00000000-0000-4000-8000-000000000801/vms/"+vmID, nil); w.Code != http.StatusNoContent {
		t.Fatalf("remove vm from instance group = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/affinity-groups", map[string]any{"name": "spread", "type": "host_anti_affinity"}); w.Code != http.StatusCreated {
		t.Fatalf("create affinity group = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/affinity-groups/00000000-0000-4000-8000-000000000802/vms", map[string]any{"vm_id": vmID}); w.Code != http.StatusNoContent {
		t.Fatalf("add vm to affinity group = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/autoscale-groups", map[string]any{"name": "asg-1", "template_id": tplID, "offering_id": offID}); w.Code != http.StatusCreated {
		t.Fatalf("create autoscale group = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/autoscale-groups/00000000-0000-4000-8000-000000000803/scale", map[string]any{"desired_members": 4}); w.Code != http.StatusOK {
		t.Fatalf("scale autoscale group = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/isos", map[string]any{"name": "alma10", "url": "https://example.com/alma10.iso"}); w.Code != http.StatusCreated {
		t.Fatalf("create iso = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/isos/00000000-0000-4000-8000-000000000804/attach", map[string]any{"vm_id": vmID}); w.Code != http.StatusOK {
		t.Fatalf("attach iso = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/projects/"+projID+"/isos/00000000-0000-4000-8000-000000000804/detach", nil); w.Code != http.StatusOK {
		t.Fatalf("detach iso = %d %s", w.Code, w.Body.String())
	}
}
