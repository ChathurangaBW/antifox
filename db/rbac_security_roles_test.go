package db

import "testing"

func TestSevenSecurityRolesPermissions(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("database not configured: %v", err)
	}
	pg, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	for i := 0; i < 2; i++ {
		if err := pg.BootstrapRBAC(""); err != nil {
			t.Fatalf("bootstrap iteration %d: %v", i, err)
		}
	}
	want := map[string]map[string]bool{
		RBACRoleAdmin:            {"security:read": true, "security:write": true, "security:approve": true, "security:export": true, "security:admin": true, "rbac:write": true, "task:write": true, "intercept:policy": true, "intercept:write": true},
		RBACRoleSecurityAdmin:    {"security:read": true, "security:write": true, "security:approve": true, "security:export": true, "task:write": true, "intercept:write": true, "intercept:policy": true},
		RBACRoleSecurityOperator: {"security:read": true, "security:write": true, "task:write": true, "intercept:write": true, "intercept:policy": true},
		RBACRoleApprover:         {"security:read": true, "security:approve": true},
		RBACRoleOperator:         {"security:read": true, "task:write": true, "intercept:write": true, "intercept:policy": true},
		RBACRoleAuditor:          {"security:read": true, "security:export": true},
		RBACRoleViewer:           {"security:read": true},
	}
	roles, err := pg.ListRBACRoles()
	if err != nil {
		t.Fatal(err)
	}
	for role, allowed := range want {
		var system bool
		for _, r := range roles {
			if r.ID == role {
				system = r.IsSystem
				break
			}
		}
		if !system {
			t.Errorf("%s is not a system role", role)
		}
		keys, err := pg.ListRBACRolePermissionKeys(role)
		if err != nil {
			t.Fatal(err)
		}
		actual := make(map[string]bool, len(keys))
		for _, key := range keys {
			actual[key] = true
		}
		for key := range allowed {
			if !actual[key] {
				t.Errorf("%s lacks %s", role, key)
			}
		}
		for _, key := range []string{"security:write", "security:approve", "security:export", "security:admin", "rbac:write", "task:write", "intercept:write", "intercept:policy"} {
			if actual[key] && !allowed[key] {
				t.Errorf("%s unexpectedly has %s", role, key)
			}
		}
	}
}
