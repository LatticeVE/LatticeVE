package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type problemResponse struct {
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

func decodeProblem(t *testing.T, rec *httptest.ResponseRecorder) problemResponse {
	t.Helper()
	var p problemResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode problem JSON (%q): %v", rec.Body.String(), err)
	}
	return p
}

func TestProblemDetail(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		err      error
		sentinel error
		fallback string
		want     string
	}{
		{
			name:     "extracts wrapped reason",
			err:      fmt.Errorf("%w: template_id can only be changed when upgrading to a new k3s_version", catalog.ErrInvalidSpecification),
			sentinel: catalog.ErrInvalidSpecification,
			fallback: "invalid k3s cluster specification",
			want:     "template_id can only be changed when upgrading to a new k3s_version",
		},
		{
			name:     "extracts nested wrapped reason",
			err:      fmt.Errorf("scale cluster: %w: worker_count (1) must be between min_workers (2) and max_workers (5)", catalog.ErrInvalidSpecification),
			sentinel: catalog.ErrInvalidSpecification,
			fallback: "invalid k3s cluster specification",
			want:     "worker_count (1) must be between min_workers (2) and max_workers (5)",
		},
		{
			name:     "bare sentinel uses fallback",
			err:      catalog.ErrInvalidSpecification,
			sentinel: catalog.ErrInvalidSpecification,
			fallback: "invalid k3s cluster specification",
			want:     "invalid k3s cluster specification",
		},
		{
			name:     "empty suffix uses fallback",
			err:      fmt.Errorf("%w:   ", catalog.ErrConflict),
			sentinel: catalog.ErrConflict,
			fallback: "resource conflict",
			want:     "resource conflict",
		},
		{
			name:     "unrelated internal error never leaks",
			err:      errors.New(`ERROR: relation "latticeve.k3s_clusters" violates constraint (SQLSTATE 23505)`),
			sentinel: catalog.ErrConflict,
			fallback: "resource conflict",
			want:     "resource conflict",
		},
		{
			name:     "nil error uses fallback",
			err:      nil,
			sentinel: catalog.ErrInvalidSpecification,
			fallback: "fallback message",
			want:     "fallback message",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := problemDetail(tc.err, tc.sentinel, tc.fallback); got != tc.want {
				t.Fatalf("problemDetail() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestErrorMappersSurfaceWrappedDetailsWithoutLeakingInternalErrors(t *testing.T) {
	t.Parallel()

	internalDBErr := errors.New(`pq: duplicate key value violates unique constraint "k3s_clusters_pkey"`)

	t.Run("mapK3sError", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			err        error
			wantStatus int
			wantDetail string
		}{
			{
				err:        fmt.Errorf("%w: template_id can only be changed when upgrading to a new k3s_version (current version is v1.31.4+k3s1)", catalog.ErrInvalidSpecification),
				wantStatus: http.StatusBadRequest,
				wantDetail: "template_id can only be changed when upgrading to a new k3s_version (current version is v1.31.4+k3s1)",
			},
			{
				err:        fmt.Errorf("%w: no ready official K3s image found for version v1.32.1+k3s1 (amd64, firecracker_ext4)", catalog.ErrK3sImageUnavailable),
				wantStatus: http.StatusConflict,
				wantDetail: "no ready official K3s image found for version v1.32.1+k3s1 (amd64, firecracker_ext4)",
			},
			{
				err:        fmt.Errorf("%w: control-plane instance type provides 1 vCPU(s), but template requires at least 2", catalog.ErrOfferingUnavailable),
				wantStatus: http.StatusUnprocessableEntity,
				wantDetail: "control-plane instance type provides 1 vCPU(s), but template requires at least 2",
			},
			{
				err:        fmt.Errorf("%w: project vcpus quota exceeded (used 8 + requested 4 exceeds limit 10)", catalog.ErrQuotaExceeded),
				wantStatus: http.StatusConflict,
				wantDetail: "project vcpus quota exceeded (used 8 + requested 4 exceeds limit 10)",
			},
			{
				err:        fmt.Errorf("%w: cluster is already upgrading", catalog.ErrInvalidState),
				wantStatus: http.StatusConflict,
				wantDetail: "cluster is already upgrading",
			},
			{
				err:        internalDBErr,
				wantStatus: http.StatusInternalServerError,
				wantDetail: "k3s cluster operation failed",
			},
		}
		for _, tc := range cases {
			rec := httptest.NewRecorder()
			if !mapK3sError(rec, tc.err) {
				t.Fatalf("mapK3sError(%v) returned false", tc.err)
			}
			p := decodeProblem(t, rec)
			if rec.Code != tc.wantStatus || p.Detail != tc.wantDetail {
				t.Fatalf("err=%v: got (%d, %q), want (%d, %q)", tc.err, rec.Code, p.Detail, tc.wantStatus, tc.wantDetail)
			}
			if strings.Contains(p.Detail, "pq:") || strings.Contains(p.Detail, "k3s_clusters_pkey") {
				t.Fatalf("internal SQL error leaked: %q", p.Detail)
			}
		}
	})

	t.Run("writeMaturityErr", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		writeMaturityErr(rec, fmt.Errorf("%w: live migration is not supported for Firecracker VMs; stop the VM for cold migration", catalog.ErrUnsupportedFeature), "VM migration failed")
		p := decodeProblem(t, rec)
		if rec.Code != http.StatusConflict || p.Detail != "live migration is not supported for Firecracker VMs; stop the VM for cold migration" {
			t.Fatalf("got (%d, %q)", rec.Code, p.Detail)
		}

		rec = httptest.NewRecorder()
		writeMaturityErr(rec, internalDBErr, "VM migration failed")
		p = decodeProblem(t, rec)
		if rec.Code != http.StatusInternalServerError || p.Detail != "VM migration failed" {
			t.Fatalf("internal error handling got (%d, %q)", rec.Code, p.Detail)
		}
	})

	t.Run("writeStorageErr", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		writeStorageErr(rec, fmt.Errorf("%w: new volume size (5.0 GiB) must be strictly larger than current size (10.0 GiB)", catalog.ErrInvalidSpecification), "volume resize failed")
		p := decodeProblem(t, rec)
		if rec.Code != http.StatusBadRequest || p.Detail != "new volume size (5.0 GiB) must be strictly larger than current size (10.0 GiB)" {
			t.Fatalf("got (%d, %q)", rec.Code, p.Detail)
		}

		rec = httptest.NewRecorder()
		writeStorageErr(rec, internalDBErr, "volume resize failed")
		p = decodeProblem(t, rec)
		if rec.Code != http.StatusInternalServerError || p.Detail != "volume resize failed" {
			t.Fatalf("internal error handling got (%d, %q)", rec.Code, p.Detail)
		}
	})

	t.Run("writeComputeGroupErr", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		writeComputeGroupErr(rec, fmt.Errorf("%w: desired_members (5) must be between min_members (1) and max_members (3)", catalog.ErrInvalidSpecification), "autoscale failed")
		p := decodeProblem(t, rec)
		if rec.Code != http.StatusBadRequest || p.Detail != "desired_members (5) must be between min_members (1) and max_members (3)" {
			t.Fatalf("got (%d, %q)", rec.Code, p.Detail)
		}

		rec = httptest.NewRecorder()
		writeComputeGroupErr(rec, fmt.Errorf("%w: instance type provides 1 vCPU(s), but template requires at least 2", catalog.ErrOfferingUnavailable), "autoscale failed")
		p = decodeProblem(t, rec)
		if rec.Code != http.StatusUnprocessableEntity || p.Detail != "instance type provides 1 vCPU(s), but template requires at least 2" {
			t.Fatalf("got (%d, %q)", rec.Code, p.Detail)
		}
	})

	t.Run("writeAdvancedNetErr", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		writeAdvancedNetErr(rec, fmt.Errorf("%w: target_ip 192.168.99.5 does not belong to an active subnet in this project/VPC", catalog.ErrInvalidSpecification), "port forwarding failed")
		p := decodeProblem(t, rec)
		if rec.Code != http.StatusBadRequest || p.Detail != "target_ip 192.168.99.5 does not belong to an active subnet in this project/VPC" {
			t.Fatalf("got (%d, %q)", rec.Code, p.Detail)
		}
	})

	t.Run("mapFloatingIPError", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		mapFloatingIPError(rec, fmt.Errorf("%w: floating IPs can only associate with ports on routed networks (port network topology is \"l2\")", catalog.ErrOfferingUnavailable))
		p := decodeProblem(t, rec)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(p.Detail, "routed networks") {
			t.Fatalf("got (%d, %q)", rec.Code, p.Detail)
		}
	})
}

func TestCreateK3sClusterAndCreateVMPerFieldValidationErrors(t *testing.T) {
	t.Parallel()

	actor := authn.Principal{Issuer: "urn:latticeve:local", Subject: "admin", Type: "user"}
	validID := "11111111-1111-4111-8111-111111111111"

	t.Run("createK3sCluster reports offending field", func(t *testing.T) {
		t.Parallel()
		type stubK3sClusters struct{ catalog.K3sClusters }
		handler := createK3sCluster(stubK3sClusters{})
		body := fmt.Sprintf(`{"name":"demo","network_id":"%s","control_plane_offering_id":"%s","worker_offering_id":"%s","k3s_version":"v1.32.1+k3s1","control_plane_count":2}`, validID, validID, validID)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+validID+"/k3s-clusters", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("projectID", validID)
		rec := httptest.NewRecorder()

		handler(rec, req, actor)
		p := decodeProblem(t, rec)
		if rec.Code != http.StatusBadRequest || p.Detail != "control_plane_count must be 1, 3, or 5" {
			t.Fatalf("got (%d, %q), want 400 control_plane_count error", rec.Code, p.Detail)
		}
	})

	t.Run("createVM reports missing or conflicting boot source", func(t *testing.T) {
		t.Parallel()
		handler := createVM(&projectStore{})
		for _, tc := range []struct {
			body       string
			wantDetail string
		}{
			{
				body:       fmt.Sprintf(`{"name":"vm-1","offering_id":"%s"}`, validID),
				wantDetail: "either template_id or iso_id is required",
			},
			{
				body:       fmt.Sprintf(`{"name":"vm-1","template_id":"%s","iso_id":"%s","offering_id":"%s"}`, validID, validID, validID),
				wantDetail: "specify either template_id or iso_id, not both",
			},
		} {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+validID+"/vms", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "idem-1")
			req.SetPathValue("projectID", validID)
			rec := httptest.NewRecorder()

			handler(rec, req, actor)
			p := decodeProblem(t, rec)
			if rec.Code != http.StatusBadRequest || p.Detail != tc.wantDetail {
				t.Fatalf("body=%s: got (%d, %q), want (400, %q)", tc.body, rec.Code, p.Detail, tc.wantDetail)
			}
		}
	})
}
