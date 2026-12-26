package authz

import "testing"

func TestAllowedRoles(t *testing.T) {
	tests := []struct {
		permission Permission
		want       bool
	}{
		{View, true}, {Operate, true}, {Admin, true}, {"unknown", false},
	}
	for _, test := range tests {
		system, account, project, err := allowedRoles(test.permission)
		if (err == nil) != test.want {
			t.Fatalf("allowedRoles(%q) error = %v", test.permission, err)
		}
		if test.want && (len(system) == 0 || len(account) == 0 || len(project) == 0) {
			t.Fatalf("allowedRoles(%q) returned incomplete roles", test.permission)
		}
	}
}

func TestAllowedAccountRoles(t *testing.T) {
	hasRole := func(roles []string, target string) bool {
		for _, r := range roles {
			if r == target {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		permission       Permission
		want             bool
		wantSystemReader bool
	}{
		{View, true, true},
		{Operate, true, false},
		{Admin, true, false},
		{"unknown", false, false},
	} {
		system, account, err := allowedAccountRoles(tc.permission)
		if (err == nil) != tc.want {
			t.Fatalf("allowedAccountRoles(%q) error = %v", tc.permission, err)
		}
		if !tc.want {
			continue
		}
		if hasRole(system, "system_reader") != tc.wantSystemReader {
			t.Fatalf("allowedAccountRoles(%q) system=%v, want system_reader=%t", tc.permission, system, tc.wantSystemReader)
		}
		if hasRole(account, "system_admin") || hasRole(account, "system_reader") {
			t.Fatalf("allowedAccountRoles(%q) leaked system role into account roles: %v", tc.permission, account)
		}
	}
}
