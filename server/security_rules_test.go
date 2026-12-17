package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"antifox/db"
)

func TestRuleQuarantineEndpoint(t *testing.T) {
	f := newRBACAuditFixture(t)
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_rule_quarantine WHERE submitted_by IN ($1,$2)`, f.admin.ID, f.viewer.ID)
	})
	const parsePath = "/api/v1/security/rules/parse"
	const quarantinePath = "/api/v1/security/rules/quarantine"
	payload := func(content string) string {
		t.Helper()
		raw, err := json.Marshal(map[string]string{"content": content})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	sigma := `title: Browser Fixture Rule
id: browser-fixture
level: medium
detection:
  selection:
    CommandLine: fixture
  condition: selection
`
	if rec := f.send(http.MethodPost, parsePath, f.viewT, payload(sigma)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer parse: %d", rec.Code)
	}
	rec := f.send(http.MethodPost, parsePath, f.adminT, payload(sigma))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"engine":"sigma"`) ||
		!strings.Contains(rec.Body.String(), "Browser Fixture Rule") {
		t.Fatalf("parse sigma: %d %s", rec.Code, rec.Body)
	}
	rec = f.send(http.MethodPost, quarantinePath, f.adminT, payload(sigma))
	if rec.Code != http.StatusCreated {
		t.Fatalf("quarantine: %d %s", rec.Code, rec.Body)
	}
	var quarantined db.SecurityRuleQuarantine
	if err := json.Unmarshal(rec.Body.Bytes(), &quarantined); err != nil ||
		quarantined.Engine != "sigma" || quarantined.RuleCount != 1 || quarantined.Digest == "" {
		t.Fatalf("quarantine result: %s %v", rec.Body, err)
	}
	if rec := f.send(http.MethodPost, quarantinePath, f.adminT, payload(sigma)); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate quarantine: %d", rec.Code)
	}
	for name, body := range map[string]string{
		"yara":     "rule Browser_Fixture { condition: true }",
		"suricata": `alert tcp any any -> any 80 (msg:"Browser fixture"; sid:2000001;)`,
	} {
		rec := f.send(http.MethodPost, parsePath, f.adminT, payload(body))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"engine":"`+name+`"`) {
			t.Fatalf("parse %s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := f.send(http.MethodPost, parsePath, f.adminT, payload("plain text")); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed rule: %d", rec.Code)
	}
	listed := f.send(http.MethodGet, quarantinePath, f.viewT, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "browser-fixture") {
		t.Fatalf("list quarantine: %d %s", listed.Code, listed.Body.String())
	}
	// An audit failure rolls the quarantine row back.
	restore := blockAuditCategory(t, f.m, "security")
	unaudited := "rule Browser_Fixture_Unaudited { condition: true }"
	if rec := f.send(http.MethodPost, quarantinePath, f.adminT, payload(unaudited)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unaudited quarantine accepted: %d %s", rec.Code, rec.Body)
	}
	var count int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM security_rule_quarantine
		WHERE submitted_by=$1 AND engine='yara'`, f.admin.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed-audit quarantine persisted: %d %v", count, err)
	}
	restore()
	var audited int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE actor=$1
		AND action='rule_quarantine_recorded'`, f.admin.Username).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("quarantine audit: %d %v", audited, err)
	}
}
