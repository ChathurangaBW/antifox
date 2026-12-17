package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOutboundAllowlistSettings(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key IN ('outbound_allowlist_enabled','outbound_allowlist','read_only_first_contact','runtime_risk_threshold','require_artifact_approval','task_namespace_sandbox')`)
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
	if rec := f.send(http.MethodPut, "/api/settings", f.adminT, `{"task_namespace_sandbox":true}`); rec.Code != http.StatusOK {
		t.Fatalf("task sandbox update: %d %s", rec.Code, rec.Body)
	}
	isolation, err := f.m.TaskIsolation("7")
	if runtime.GOOS != "linux" {
		if err == nil {
			t.Fatal("non-Linux sandbox was created")
		}
	} else if err != nil {
		t.Skipf("bubblewrap unavailable: %v", err)
	} else {
		want := filepath.Join(f.m.dir, "sandboxes", "7")
		if isolation.Workspace() != want {
			t.Fatalf("sandbox workspace: %q want %q", isolation.Workspace(), want)
		}
		if info, err := os.Stat(want); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("sandbox mode: %v %v", info, err)
		}
	}
	if rec := f.send(http.MethodPut, "/api/settings", f.adminT, `{"task_namespace_sandbox":false}`); rec.Code != http.StatusOK {
		t.Fatalf("task sandbox disable: %d", rec.Code)
	}
	if isolation, err := f.m.TaskIsolation("7"); err != nil || isolation != nil {
		t.Fatalf("disabled sandbox: %v %v", isolation, err)
	}
	if rec := f.send(http.MethodGet, "/api/settings", f.viewT, ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer settings read: %d", rec.Code)
	}
}

func TestSecuritySettingsAuditAndRollback(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM settings WHERE key IN
			('outbound_allowlist_enabled','outbound_allowlist','read_only_first_contact',
			 'runtime_risk_threshold','require_artifact_approval','task_namespace_sandbox')`)
		_ = f.m.ReloadEgressPolicy()
	})
	readDetail := func(action string) map[string]any {
		t.Helper()
		var raw []byte
		if err := f.m.pg.QueryRow(`SELECT detail FROM audit_logs
			WHERE actor=$1 AND category='security' AND action=$2
			ORDER BY id DESC LIMIT 1`, f.admin.Username, action).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var detail map[string]any
		if err := json.Unmarshal(raw, &detail); err != nil {
			t.Fatal(err)
		}
		return detail
	}
	auditRows := func() int {
		t.Helper()
		var n int
		if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs
			WHERE actor=$1 AND category='security' AND action='security_setting_updated'`,
			f.admin.Username).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	body := `{"outbound_allowlist_enabled":true,"outbound_allowlist":["api.example.com"],` +
		`"read_only_first_contact":true,"runtime_risk_threshold":45,` +
		`"require_artifact_approval":true,"task_namespace_sandbox":true}`
	rec := f.send(http.MethodPut, "/api/settings", f.adminT, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("audited settings update: %d %s", rec.Code, rec.Body)
	}
	if n := auditRows(); n != 6 {
		t.Fatalf("audit rows after combined update: %d", n)
	}
	wantNew := map[string]string{
		"outbound_allowlist_enabled": "true",
		"outbound_allowlist":         `["api.example.com"]`,
		"read_only_first_contact":    "true",
		"require_artifact_approval":  "true",
		"runtime_risk_threshold":     "45",
		"task_namespace_sandbox":     "true",
	}
	for key, newValue := range wantNew {
		var raw []byte
		if err := f.m.pg.QueryRow(`SELECT detail FROM audit_logs
			WHERE actor=$1 AND category='security' AND action='security_setting_updated'
			AND detail->>'key'=$2 ORDER BY id DESC LIMIT 1`, f.admin.Username, key).Scan(&raw); err != nil {
			t.Fatalf("missing audit for %s: %v", key, err)
		}
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		if d["new"] != newValue || d["actor_id"] != f.admin.ID {
			t.Fatalf("audit detail for %s: %+v", key, d)
		}
		if _, hasOld := d["old"]; hasOld {
			t.Fatalf("unexpected old value for initial %s: %+v", key, d)
		}
	}

	rec = f.send(http.MethodPut, "/api/settings", f.adminT,
		`{"runtime_risk_threshold":55,"read_only_first_contact":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("second audited update: %d %s", rec.Code, rec.Body)
	}
	if n := auditRows(); n != 8 {
		t.Fatalf("audit rows after partial update: %d", n)
	}
	thresholdAudit := readDetail("security_setting_updated")
	if thresholdAudit["key"] != "runtime_risk_threshold" || thresholdAudit["old"] != "45" ||
		thresholdAudit["new"] != "55" {
		t.Fatalf("threshold audit detail: %+v", thresholdAudit)
	}

	before := map[string]string{}
	for _, key := range []string{"outbound_allowlist_enabled", "outbound_allowlist",
		"read_only_first_contact", "runtime_risk_threshold", "require_artifact_approval",
		"task_namespace_sandbox"} {
		value, ok, err := f.m.pg.GetSetting(key)
		if err != nil || !ok {
			t.Fatalf("setting %s before blocked audit: %q %t %v", key, value, ok, err)
		}
		before[key] = value
	}

	restore := blockAuditCategory(t, f.m, "security")
	rec = f.send(http.MethodPut, "/api/settings", f.adminT,
		`{"outbound_allowlist_enabled":false,"outbound_allowlist":["blocked.example"],`+
			`"read_only_first_contact":true,"runtime_risk_threshold":10,`+
			`"require_artifact_approval":false,"task_namespace_sandbox":false}`)
	restore()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("settings update with blocked audit accepted: %d %s", rec.Code, rec.Body)
	}
	for key, want := range before {
		got, ok, err := f.m.pg.GetSetting(key)
		if err != nil || !ok || got != want {
			t.Fatalf("setting %s after failed audit = %q (ok=%t err=%v), want %q", key, got, ok, err, want)
		}
	}
	rules := f.m.EgressRules()
	if !rules.Enabled || len(rules.Patterns) != 1 || rules.Patterns[0] != "api.example.com" {
		t.Fatalf("egress state changed after failed audit: %+v", rules)
	}
	if f.m.ReadOnlyFirstContact() || !f.m.RequireArtifactApproval() ||
		!f.m.TaskSandboxEnabled() || f.m.RuntimeRiskThreshold() != 55 {
		t.Fatalf("security runtime state changed after failed audit")
	}
	if n := auditRows(); n != 8 {
		t.Fatalf("audit rows changed after rolled-back update: %d", n)
	}
}
