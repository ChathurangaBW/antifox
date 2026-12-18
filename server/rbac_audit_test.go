package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"antifox/db"
)

type rbacAuditFixture struct {
	m       *Manager
	admin   *db.RBACUser
	viewer  *db.RBACUser
	adminT  string
	viewT   string
	jwtKey  []byte
	suffix  string
	handler http.Handler
	send    func(method, path, token, body string) *httptest.ResponseRecorder
}

func newRBACAuditFixture(t *testing.T) *rbacAuditFixture {
	t.Helper()
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	s := New(context.Background(), m, t.TempDir(), dataDir)
	suffix := fmt.Sprint(time.Now().UnixNano())
	admin, err := m.pg.CreateRBACUser("rbac-audit-admin-"+suffix, "", "fixture-hash", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := m.pg.CreateRBACUser("rbac-audit-viewer-"+suffix, "", "fixture-hash", true, []string{db.RBACRoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := signJWT(s.jwtKey, admin.ID, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	viewerToken, err := signJWT(s.jwtKey, viewer.ID, viewer.Username)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DROP TABLE IF EXISTS pg_temp.audit_logs`)
		_, _ = m.pg.Exec(`DELETE FROM audit_logs WHERE actor=$1`, admin.Username)
		_, _ = m.pg.Exec(`DELETE FROM rbac_users WHERE username LIKE 'rbac-audit-%'`)
		_, _ = m.pg.Exec(`DELETE FROM rbac_roles WHERE name LIKE 'rbac-audit-%'`)
		_ = m.Close()
	})
	handler := s.Handler()
	return &rbacAuditFixture{
		m: m, admin: admin, viewer: viewer, adminT: adminToken, viewT: viewerToken, jwtKey: s.jwtKey, suffix: suffix,
		handler: handler,
		send: func(method, path, token, body string) *httptest.ResponseRecorder {
			t.Helper()
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		},
	}
}

func TestRBACMutationsAreAudited(t *testing.T) {
	f := newRBACAuditFixture(t)
	roleName := "rbac-audit-role-" + f.suffix
	roleBody := fmt.Sprintf(`{"name":%q,"description":"fixture","scope":"assigned","permissions":["intercept:read"]}`, roleName)
	rec := f.send(http.MethodPost, "/api/rbac/roles", f.adminT, roleBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("create role: %d %s", rec.Code, rec.Body)
	}
	var role struct {
		Role struct {
			ID string `json:"id"`
		} `json:"role"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &role); err != nil || role.Role.ID == "" {
		t.Fatalf("role: %s %v", rec.Body, err)
	}
	roleID := role.Role.ID
	if rec := f.send(http.MethodPut, "/api/rbac/roles/"+roleID, f.adminT,
		fmt.Sprintf(`{"name":%q,"description":"updated","scope":"assigned","permissions":["intercept:read","intercept:policy"]}`, roleName)); rec.Code != http.StatusOK {
		t.Fatalf("update role: %d %s", rec.Code, rec.Body)
	}
	username := "rbac-audit-target-" + f.suffix
	rec = f.send(http.MethodPost, "/api/rbac/users", f.adminT,
		fmt.Sprintf(`{"username":%q,"display_name":"Target","password":"fixture-password","enabled":true,"role_ids":[%q]}`, username, roleID))
	if rec.Code != http.StatusOK {
		t.Fatalf("create user: %d %s", rec.Code, rec.Body)
	}
	var user struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &user); err != nil || user.User.ID == "" {
		t.Fatalf("user: %s %v", rec.Body, err)
	}
	if rec := f.send(http.MethodPut, "/api/rbac/users/"+user.User.ID, f.adminT,
		`{"display_name":"Target Updated","enabled":false,"role_ids":[],"password":"fixture-password-2"}`); rec.Code != http.StatusOK {
		t.Fatalf("update user: %d %s", rec.Code, rec.Body)
	}
	// A caller without rbac:write must not mutate or create an audit row.
	if rec := f.send(http.MethodPost, "/api/rbac/roles", f.viewT, roleBody); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create role: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodDelete, "/api/rbac/users/"+user.User.ID, f.adminT, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete user: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodDelete, "/api/rbac/roles/"+roleID, f.adminT, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete role: %d %s", rec.Code, rec.Body)
	}

	rows, err := f.m.pg.Query(`SELECT action, detail FROM audit_logs WHERE actor=$1 AND category='rbac' ORDER BY id`, f.admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var actions []string
	var details []map[string]any
	for rows.Next() {
		var action string
		var raw []byte
		if err := rows.Scan(&action, &raw); err != nil {
			t.Fatal(err)
		}
		var detail map[string]any
		if err := json.Unmarshal(raw, &detail); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, action)
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"create_role", "update_role", "create_user", "update_user",
		"reset_user_password", "delete_user", "delete_role",
	}
	if !reflect.DeepEqual(actions, want) {
		t.Fatalf("audit actions: %v, want %v", actions, want)
	}
	if details[0]["role_name"] != roleName || details[1]["role_id"] != roleID {
		t.Errorf("role details: %+v %+v", details[0], details[1])
	}
	if details[2]["username"] != username || details[3]["user_id"] != user.User.ID ||
		details[3]["password_changed"] != true || details[4]["user_id"] != user.User.ID ||
		details[5]["user_id"] != user.User.ID || details[6]["role_id"] != roleID {
		t.Errorf("user details: %+v", details)
	}
}

func TestRBACAuditFailureRollsBackMutation(t *testing.T) {
	f := newRBACAuditFixture(t)
	restore := blockAuditCategory(t, f.m, "rbac")
	defer restore()
	roleName := "rbac-audit-unaudited-" + f.suffix
	if rec := f.send(http.MethodPost, "/api/rbac/roles", f.adminT,
		fmt.Sprintf(`{"name":%q,"scope":"assigned","permissions":[]}`, roleName)); rec.Code != http.StatusBadRequest {
		t.Fatalf("unaudited role create accepted: %d %s", rec.Code, rec.Body)
	}
	username := "rbac-audit-unaudited-user-" + f.suffix
	if rec := f.send(http.MethodPost, "/api/rbac/users", f.adminT,
		fmt.Sprintf(`{"username":%q,"password":"fixture-password","enabled":true}`, username)); rec.Code != http.StatusBadRequest {
		t.Fatalf("unaudited user create accepted: %d %s", rec.Code, rec.Body)
	}
	var roles, users int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM rbac_roles WHERE name=$1`, roleName).Scan(&roles); err != nil || roles != 0 {
		t.Fatalf("failed-audit role persisted: %d %v", roles, err)
	}
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM rbac_users WHERE username=$1`, username).Scan(&users); err != nil || users != 0 {
		t.Fatalf("failed-audit user persisted: %d %v", users, err)
	}
}
