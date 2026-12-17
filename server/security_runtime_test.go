package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"antifox/db"
)

// privateSecurityFixture opens an isolated schema so the emergency-stop test
// cannot revoke sessions used by other server tests in the shared database.
func privateSecurityFixture(t *testing.T) (*db.DB, *db.RBACUser) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("database not configured: %v", err)
	}
	owner, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	schema := "runtime_fixture_" + strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	if _, err := owner.Exec(`CREATE SCHEMA ` + schema); err != nil {
		owner.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = owner.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		owner.Close()
	})
	scoped := dsn
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		parsed, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		query := parsed.Query()
		query.Set("search_path", schema+",public")
		parsed.RawQuery = query.Encode()
		scoped = parsed.String()
	} else {
		scoped += " search_path=" + schema + ",public"
	}
	pg, err := db.Open(scoped)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	if err := pg.BootstrapRBAC(""); err != nil {
		t.Fatal(err)
	}
	user, err := pg.CreateRBACUser("runtime-fixture", "Runtime Fixture", "fixture-hash", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	return pg, user
}

func TestSecurityEmergencyStopHandler(t *testing.T) {
	pg, user := privateSecurityFixture(t)
	s := &Server{m: &Manager{pg: pg}}
	access := &db.RBACAccess{
		User:        *user,
		Roles:       []db.RBACRole{{ID: db.RBACRoleAdmin}},
		Permissions: map[string]bool{"security:admin": true},
	}
	call := func(body string, withAccess bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/runtime/emergency-stop", strings.NewReader(body))
		if withAccess {
			req = req.WithContext(context.WithValue(req.Context(), accessCtxKey, access))
		}
		rec := httptest.NewRecorder()
		s.securityEmergencyStop(rec, req)
		return rec
	}

	if code := call(`{"reason":"drill"}`, false).Code; code != http.StatusForbidden {
		t.Fatalf("missing access: %d", code)
	}
	if code := call(`not-json`, true).Code; code != http.StatusBadRequest {
		t.Fatalf("malformed body: %d", code)
	}
	if code := call(`{"reason":"   "}`, true).Code; code != http.StatusBadRequest {
		t.Fatalf("blank reason: %d", code)
	}

	rec := call(`{"reason":"QA emergency drill"}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK              bool `json:"ok"`
		Revoked         int  `json:"revoked"`
		DisabledSources int  `json:"disabled_sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Revoked < 1 {
		t.Fatalf("response: %+v", resp)
	}
	var version int
	if err := pg.QueryRow(`SELECT token_version FROM rbac_users WHERE id=$1`, user.ID).Scan(&version); err != nil || version != 1 {
		t.Fatalf("token version after stop: %d %v", version, err)
	}
	var audits int
	if err := pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='emergency_stop'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit rows: %d %v", audits, err)
	}
}
