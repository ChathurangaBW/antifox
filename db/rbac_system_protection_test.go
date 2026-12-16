package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAllSystemRolesRemainImmutableAndCustomRolesEditable(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("database not configured: %v", err)
	}
	pg, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.BootstrapRBAC(""); err != nil {
		t.Fatal(err)
	}
	ids := []string{
		RBACRoleAdmin, RBACRoleSecurityAdmin, RBACRoleSecurityOperator,
		RBACRoleApprover, RBACRoleOperator, RBACRoleAuditor, RBACRoleViewer,
	}
	beforeKeys := make(map[string]string, len(ids))
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			before, err := pg.GetRBACRoleByID(id)
			if err != nil {
				t.Fatal(err)
			}
			permissions, err := pg.ListRBACRolePermissionKeys(id)
			if err != nil {
				t.Fatal(err)
			}
			beforeKeys[id] = strings.Join(permissions, ",")
			if !before.IsSystem {
				t.Fatal("expected a protected system role")
			}
			if _, err := pg.UpsertRBACRole(id, "Changed", "", RBACScopeOwn, []string{"security:admin"}); err == nil {
				t.Fatal("system role update unexpectedly accepted")
			}
			if err := pg.DeleteRBACRole(id); err == nil {
				t.Fatal("system role delete unexpectedly accepted")
			}
			after, err := pg.GetRBACRoleByID(id)
			if err != nil {
				t.Fatal(err)
			}
			keys, err := pg.ListRBACRolePermissionKeys(id)
			if err != nil {
				t.Fatal(err)
			}
			if before.Name != after.Name || before.Scope != after.Scope ||
				strings.Join(permissions, ",") != strings.Join(keys, ",") {
				t.Fatal("system role metadata or permissions changed")
			}
		})
	}
	name := fmt.Sprintf("fixture-role-%d", time.Now().UnixNano())
	custom, err := pg.UpsertRBACRole("", name, "fixture", RBACScopeOwn, []string{"dashboard:read"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRBACRole(custom.ID) })
	edited, err := pg.UpsertRBACRole(custom.ID, name+"-edited", "updated", RBACScopeAssigned,
		[]string{"dashboard:read", "task:read"})
	if err != nil || edited.Name != name+"-edited" || edited.Scope != RBACScopeAssigned {
		t.Fatalf("custom role edit failed: %+v, %v", edited, err)
	}
	restarted, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err := restarted.BootstrapRBAC(""); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		after, err := restarted.GetRBACRoleByID(id)
		if err != nil || !after.IsSystem || after.Name == "Changed" {
			t.Fatalf("system role %q changed across restart: %+v, %v", id, after, err)
		}
		keys, err := restarted.ListRBACRolePermissionKeys(id)
		if err != nil || strings.Join(keys, ",") != beforeKeys[id] {
			t.Fatalf("system role %q permissions changed across restart: %v, %v", id, keys, err)
		}
	}
	keys, err := restarted.ListRBACRolePermissionKeys(custom.ID)
	if err != nil || strings.Join(keys, ",") != "dashboard:read,task:read" {
		t.Fatalf("custom role changed at bootstrap: %v, %v", keys, err)
	}
	if err := pg.DeleteRBACRole(custom.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.GetRBACRoleByID(custom.ID); err == nil {
		t.Fatal("custom role was not deleted")
	}
}
