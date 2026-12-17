package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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
	running, err := pg.CreateTask("running-fixture", "synthetic", "review stop", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	finished, err := pg.CreateTask("finished-fixture", "synthetic", "review stop", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetStatus(finished.ID, "done"); err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: strconv.FormatInt(running.ID, 10), Status: "running"}
	manager := &Manager{pg: pg, tasks: map[string]*Task{task.ID: task}}
	s := &Server{m: manager, engine: &Engine{m: manager}}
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
	stopped, err := pg.EmergencyStopped(context.Background())
	if err != nil || !stopped {
		t.Fatalf("durable stop state: stopped=%v err=%v", stopped, err)
	}
	active, err := pg.GetTask(running.ID)
	if err != nil || active == nil || !active.Paused || !task.Paused || !s.engine.IsPaused(task.ID) {
		t.Fatalf("running task not paused in DB and engine: %+v memory=%v engine=%v err=%v",
			active, task.Paused, s.engine.IsPaused(task.ID), err)
	}
	terminal, err := pg.GetTask(finished.ID)
	if err != nil || terminal == nil || terminal.Paused {
		t.Fatalf("terminal task unexpectedly paused: %+v err=%v", terminal, err)
	}
	guard := manager.taskFromPG(active, pg.Exploration(active.ExplorationID), nil).Guard
	if blocked, _, _ := guard.Hooks().PreToolUse(context.Background(), "Read", nil); !blocked {
		t.Fatal("task guard allowed a read during emergency stop")
	}
	late, err := pg.CreateTask("late-fixture", "synthetic", "review stop", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	lateHandle := manager.taskFromPG(late, pg.Exploration(late.ExplorationID), nil)
	s.engine.Run(context.Background(), lateHandle)
	late, err = pg.GetTask(late.ID)
	if err != nil || late == nil || !late.Paused || !lateHandle.Paused || !s.engine.IsPaused(lateHandle.ID) {
		t.Fatalf("task created during stop was not durably paused: %+v err=%v", late, err)
	}
	var version int
	if err := pg.QueryRow(`SELECT token_version FROM rbac_users WHERE id=$1`, user.ID).Scan(&version); err != nil || version != 1 {
		t.Fatalf("token version after stop: %d %v", version, err)
	}
	var audits int
	if err := pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='emergency_stop'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit rows: %d %v", audits, err)
	}
	statusReq := httptest.NewRequest(http.MethodGet, "/api/v1/security/runtime/emergency-stop", nil)
	statusRec := httptest.NewRecorder()
	s.securityEmergencyStatus(statusRec, statusReq)
	if statusRec.Code != http.StatusOK || !strings.Contains(statusRec.Body.String(), `"stopped":true`) {
		t.Fatalf("stop status: %d %s", statusRec.Code, statusRec.Body.String())
	}
	recovery := httptest.NewRequest(http.MethodPost, "/api/v1/security/runtime/emergency-resume",
		strings.NewReader(`{"reason":"post-incident review"}`))
	recovery = recovery.WithContext(context.WithValue(recovery.Context(), accessCtxKey, access))
	rec = httptest.NewRecorder()
	s.securityEmergencyResume(rec, recovery)
	if rec.Code != http.StatusOK {
		t.Fatalf("audited recovery: %d %s", rec.Code, rec.Body)
	}
	stopped, err = pg.EmergencyStopped(context.Background())
	if err != nil || stopped {
		t.Fatalf("emergency freeze not cleared: stopped=%v err=%v", stopped, err)
	}
	active, err = pg.GetTask(running.ID)
	if err != nil || active == nil || !active.Paused {
		t.Fatalf("recovery auto-resumed task: %+v err=%v", active, err)
	}
	late, err = pg.GetTask(late.ID)
	if err != nil || late == nil || !late.Paused {
		t.Fatalf("recovery auto-resumed late task: %+v err=%v", late, err)
	}
	if blocked, _, _ := guard.Hooks().PreToolUse(context.Background(), "Read", nil); blocked {
		t.Fatal("task guard stayed frozen after audited recovery")
	}
	if err := pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='emergency_resume'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("recovery audit rows: %d %v", audits, err)
	}
}
