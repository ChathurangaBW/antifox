package server

import (
	"net/http"
	"testing"
)

func TestOutboundAllowlistSettings(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key IN ('outbound_allowlist_enabled','outbound_allowlist')`)
		_ = f.m.ReloadEgressPolicy()
	})
	if rec := f.send(http.MethodGet, "/api/settings", f.adminT, ""); rec.Code != http.StatusOK {
		t.Fatalf("initial settings: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPut, "/api/settings", f.viewT,
		`{"outbound_allowlist_enabled":true,"outbound_allowlist":["api.example.com"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer settings update: %d", rec.Code)
	}
	rec := f.send(http.MethodPut, "/api/settings", f.adminT,
		`{"outbound_allowlist_enabled":true,"outbound_allowlist":["api.example.com","*.wild.example"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings update: %d %s", rec.Code, rec.Body)
	}
	rules := f.m.EgressRules()
	if !rules.Enabled || !rules.Allowed("api.example.com") || !rules.Allowed("a.wild.example") ||
		rules.Allowed("other.example") {
		t.Fatalf("egress rules: %+v", rules)
	}
	if rec := f.send(http.MethodPut, "/api/settings", f.adminT,
		`{"outbound_allowlist":["https://bad.example"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid allowlist: %d", rec.Code)
	}
	if rec := f.send(http.MethodGet, "/api/settings", f.viewT, ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer settings read: %d", rec.Code)
	}
}
