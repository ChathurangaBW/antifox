package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestOutboundAllowlistSettings(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key IN ('outbound_allowlist_enabled','outbound_allowlist','read_only_first_contact','runtime_risk_threshold','require_artifact_approval')`)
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
	if rec := f.send(http.MethodPut, "/api/settings", f.adminT, `{"read_only_first_contact":true}`); rec.Code != http.StatusOK {
		t.Fatalf("first-contact update: %d %s", rec.Code, rec.Body)
	}
	if !f.m.ReadOnlyFirstContact() {
		t.Fatal("first-contact policy not applied")
	}
	if rec := f.send(http.MethodGet, "/api/settings", f.adminT, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"read_only_first_contact":true`) {
		t.Fatalf("first-contact settings: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPut, "/api/settings", f.adminT, `{"runtime_risk_threshold":101}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid risk threshold: %d", rec.Code)
	}
	if rec := f.send(http.MethodPut, "/api/settings", f.adminT, `{"runtime_risk_threshold":60}`); rec.Code != http.StatusOK {
		t.Fatalf("risk threshold update: %d %s", rec.Code, rec.Body)
	}
	if f.m.RuntimeRiskThreshold() != 60 {
		t.Fatalf("risk threshold not applied: %d", f.m.RuntimeRiskThreshold())
	}
	if rec := f.send(http.MethodPut, "/api/settings", f.adminT, `{"require_artifact_approval":false}`); rec.Code != http.StatusOK {
		t.Fatalf("artifact approval update: %d %s", rec.Code, rec.Body)
	}
	if f.m.RequireArtifactApproval() {
		t.Fatal("artifact approval policy not applied")
	}
	if rec := f.send(http.MethodGet, "/api/settings", f.viewT, ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer settings read: %d", rec.Code)
	}
}
