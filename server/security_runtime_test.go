package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestEmergencyStopRevokesSessionsAndDisablesFeeds(t *testing.T) {
	f := newRBACAuditFixture(t)
	// This fixture shares the disposable suite database with other tests.
	// Restore the stop switch and each preexisting task's pause flag on exit.
	rows, err := f.m.pg.Query(`SELECT id, paused FROM tasks`)
	if err != nil {
		t.Fatal(err)
	}
	previous := map[int64]bool{}
	for rows.Next() {
		var id int64
		var paused bool
		if err := rows.Scan(&id, &paused); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		previous[id] = paused
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	t.Cleanup(func() {
		for id, paused := range previous {
			_, _ = f.m.pg.Exec(`UPDATE tasks SET paused=$1 WHERE id=$2`, paused, id)
		}
		_, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key='runtime_emergency_stopped'`)
	})
	source, err := f.m.pg.CreateSecuritySource("emergency-fixture-"+f.suffix, "http",
		"https://example.invalid/feed", "", "", f.admin.ID, f.admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, source.ID) })
	if _, err := f.m.pg.SetSecuritySourceEnabled(source.ID, true, f.admin.ID, f.admin.Username); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/security/runtime/emergency-stop"
	if rec := f.send(http.MethodPost, path, f.viewT, `{"reason":"fixture"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer emergency stop: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, "/api/v1/security/runtime/emergency-resume",
		f.viewT, `{"reason":"fixture"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer emergency recovery: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, path, f.adminT, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing reason: %d", rec.Code)
	}
	rec := f.send(http.MethodPost, path, f.adminT, `{"reason":"synthetic drill"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("emergency stop: %d %s", rec.Code, rec.Body)
	}
	var result struct {
		Revoked  int `json:"revoked"`
		Disabled int `json:"disabled_sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || result.Revoked < 2 || result.Disabled < 1 {
		t.Fatalf("emergency result: %+v %v", result, err)
	}
	// Every previously issued token is rejected, including the caller's.
	if rec := f.send(http.MethodGet, "/api/rbac/me", f.adminT, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token accepted: %d", rec.Code)
	}
	if rec := f.send(http.MethodPost, "/api/v1/security/runtime/emergency-resume",
		f.adminT, `{"reason":"fixture"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token recovered stop: %d", rec.Code)
	}
	var enabled bool
	if err := f.m.pg.QueryRow(`SELECT enabled FROM sec_sources WHERE id=$1`, source.ID).Scan(&enabled); err != nil || enabled {
		t.Fatalf("source still enabled: %t %v", enabled, err)
	}
	var reason string
	if err := f.m.pg.QueryRow(`SELECT detail->>'reason' FROM audit_logs WHERE action='emergency_stop' ORDER BY id DESC LIMIT 1`).Scan(&reason); err != nil || reason != "synthetic drill" {
		t.Fatalf("emergency audit: %q %v", reason, err)
	}
}

func TestEmergencyRecoveryRouteRequiresAdmin(t *testing.T) {
	for _, methodAndPath := range [][2]string{
		{http.MethodGet, "/api/v1/security/runtime/emergency-stop"},
		{http.MethodPost, "/api/v1/security/runtime/emergency-stop"},
		{http.MethodPost, "/api/v1/security/runtime/emergency-resume"},
	} {
		if got := permissionForRequest(methodAndPath[0], methodAndPath[1]); got != "security:admin" {
			t.Fatalf("%s %s requires %q, want security:admin", methodAndPath[0], methodAndPath[1], got)
		}
	}
}
