package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestEmergencyStopRevokesSessionsAndDisablesFeeds(t *testing.T) {
	f := newRBACAuditFixture(t)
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
	var enabled bool
	if err := f.m.pg.QueryRow(`SELECT enabled FROM sec_sources WHERE id=$1`, source.ID).Scan(&enabled); err != nil || enabled {
		t.Fatalf("source still enabled: %t %v", enabled, err)
	}
	var reason string
	if err := f.m.pg.QueryRow(`SELECT detail->>'reason' FROM audit_logs WHERE action='emergency_stop' ORDER BY id DESC LIMIT 1`).Scan(&reason); err != nil || reason != "synthetic drill" {
		t.Fatalf("emergency audit: %q %v", reason, err)
	}
}
