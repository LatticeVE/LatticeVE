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
