package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"antifox/db"
	"antifox/intercept"
)

func TestInterceptRuleExpiry(t *testing.T) {
	f := newInterceptAuditFixture(t)
	body := `{"name":"intercept-audit-expiry","match_target":"tool_name","match_type":"string","pattern":"intercept-expiry-fixture","action":"deny","enabled":true}`
	rec := f.send(http.MethodPost, "/api/intercept/rules", f.adminT, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var rule db.InterceptRule
	if err := json.Unmarshal(rec.Body.Bytes(), &rule); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/intercept/rules/%d/expiry", rule.ID)
	future := time.Now().Add(time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	if rec := f.send(http.MethodPut, path, f.viewT, fmt.Sprintf(`{"expires_at":%q}`, future)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer expiry: %d", rec.Code)
	}
	if rec := f.send(http.MethodPut, path, f.adminT, fmt.Sprintf(`{"expires_at":%q}`, future)); rec.Code != http.StatusOK {
		t.Fatalf("set expiry: %d %s", rec.Code, rec.Body)
	}
	list := f.send(http.MethodGet, "/api/intercept/rules", f.adminT, "")
	var listed struct {
		Rules []db.InterceptRule `json:"rules"`
	}
	wantExpiry, err := time.Parse(time.RFC3339, future)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); list.Code != http.StatusOK || err != nil {
		t.Fatalf("list rules: %d %v", list.Code, err)
	}
	listedExpiry := false
	for _, row := range listed.Rules {
		if row.ID == rule.ID {
			listedExpiry = row.ExpiresAt != nil && row.ExpiresAt.Equal(wantExpiry)
		}
	}
	if !listedExpiry {
		t.Fatalf("expiry not listed for rule %d", rule.ID)
	}
	if rec := f.send(http.MethodPut, path, f.adminT,
		fmt.Sprintf(`{"expires_at":%q}`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339))); rec.Code != http.StatusBadRequest {
		t.Fatalf("past expiry accepted: %d", rec.Code)
	}
	if rec := f.send(http.MethodPut, path, f.adminT, `{"expires_at":null}`); rec.Code != http.StatusOK {
		t.Fatalf("clear expiry: %d %s", rec.Code, rec.Body)
	}
	var audited int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE actor=$1 AND action='intercept_rule_expiry'`,
		f.admin.Username).Scan(&audited); err != nil || audited != 2 {
		t.Fatalf("expiry audits: %d %v", audited, err)
	}

	// Enforcement: an expired rule stops matching; an unexpired one still does.
	expired, err := f.m.pg.CreateInterceptRule("intercept-audit-expired", "tool_name", "string",
		"intercept-expired-fixture", "deny", "", 0, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(`UPDATE intercept_rules SET expires_at=now()-interval '1 minute' WHERE id=$1`, expired.ID); err != nil {
		t.Fatal(err)
	}
	live, err := f.m.pg.CreateInterceptRule("intercept-audit-live", "tool_name", "string",
		"intercept-live-fixture", "deny", "", 0, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(`UPDATE intercept_rules SET expires_at=now()+interval '1 hour' WHERE id=$1`, live.ID); err != nil {
		t.Fatal(err)
	}
	ic := intercept.New(f.m.pg)
	if decision, ok := ic.Match("intercept-expired-fixture", nil); ok {
		t.Fatalf("expired rule still matched: %+v", decision)
	}
	if decision, ok := ic.Match("intercept-live-fixture", nil); !ok || decision.RuleID != live.ID {
		t.Fatalf("live rule did not match: %+v %t", decision, ok)
	}
}
