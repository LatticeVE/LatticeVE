package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/catalog"
)

type permissionOnlyAuthorizer struct {
	allowed authz.Permission
}

func (a permissionOnlyAuthorizer) AccountAccess(_ context.Context, _, _, _ string, permission authz.Permission) (bool, error) {
	return permission == a.allowed, nil
}

func (a permissionOnlyAuthorizer) ProjectAccess(_ context.Context, _, _, _ string, permission authz.Permission) (bool, error) {
	return permission == a.allowed, nil
}

func TestKubeconfigRequiresProjectAdminPermission(t *testing.T) {
	const projectID = "00000000-0000-4000-8000-000000000003"
	const clusterID = "00000000-0000-4000-8000-000000000050"
	k3sStore := &fakeK3sClusters{
		cluster: catalog.K3sCluster{KubeconfigReady: true},
		nodes:   []catalog.K3sNode{{ID: "apiVersion: v1\n"}},
	}

	for _, tc := range []struct {
		name       string
		authorizer permissionOnlyAuthorizer
		want       int
	}{
		{name: "viewer denied", authorizer: permissionOnlyAuthorizer{allowed: authz.View}, want: http.StatusForbidden},
		{name: "operator denied", authorizer: permissionOnlyAuthorizer{allowed: authz.Operate}, want: http.StatusForbidden},
		{name: "admin allowed", authorizer: permissionOnlyAuthorizer{allowed: authz.Admin}, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := HandlerWithOptions(HandlerOptions{
				Projects:          &projectStore{},
				Authenticator:     fakeTokenAuthenticator{principal: authn.Principal{Issuer: "https://idp.example", Subject: "op", Type: "user"}},
				AccountAuthorizer: tc.authorizer,
				K3sClusters:       k3sStore,
			})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/k3s-clusters/"+clusterID+"/kubeconfig", nil)
			req.Header.Set("Authorization", "Bearer good")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusOK && !strings.Contains(rec.Body.String(), "apiVersion: v1") {
				t.Fatalf("unexpected kubeconfig body: %s", rec.Body.String())
			}
		})
	}
}
