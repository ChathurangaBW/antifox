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
	"antifox/intercept"
)

type interceptAuditFixture struct {
	m      *Manager
	s      *Server
	admin  *db.RBACUser
	viewer *db.RBACUser
	adminT string
	viewT  string
	send   func(method, path, token, body string) *httptest.ResponseRecorder
}

func newInterceptAuditFixture(t *testing.T) *interceptAuditFixture {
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
	admin, err := m.pg.CreateRBACUser("intercept-audit-admin-"+suffix, "", "fixture-hash", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := m.pg.CreateRBACUser("intercept-audit-viewer-"+suffix, "", "fixture-hash", true, []string{db.RBACRoleViewer})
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
	originalTools, hadTools, err := m.pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE rule_id IN
			(SELECT id FROM intercept_rules WHERE name LIKE 'intercept-audit-%')`)
		_, _ = m.pg.Exec(`DELETE FROM intercept_rules WHERE name LIKE 'intercept-audit-%'`)
		_, _ = m.pg.Exec(`DELETE FROM audit_logs WHERE actor=$1`, admin.Username)
		if hadTools {
			_ = m.pg.SetSetting("intercept_enabled_tools", originalTools)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`)
		}
		_ = m.pg.DeleteRBACUser(admin.ID)
		_ = m.pg.DeleteRBACUser(viewer.ID)
		_ = m.Close()
	})
	handler := s.Handler()
	return &interceptAuditFixture{
		m: m, s: s, admin: admin, viewer: viewer,
		adminT: adminToken, viewT: viewerToken,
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

func interceptAuditActions(t *testing.T, m *Manager, actor string) ([]string, []map[string]any) {
	t.Helper()
	rows, err := m.pg.Query(`SELECT action, detail FROM audit_logs
		WHERE actor=$1 AND category='security' AND action LIKE 'intercept_%' ORDER BY id`, actor)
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
	return actions, details
}

func TestInterceptMutationsAreAudited(t *testing.T) {
	f := newInterceptAuditFixture(t)
	ruleBody := `{"name":"intercept-audit-rule","match_target":"tool_name","match_type":"string","pattern":"intercept-audit-inert","action":"deny","enabled":false}`
	created := f.send(http.MethodPost, "/api/intercept/rules", f.adminT, ruleBody)
	if created.Code != http.StatusOK {
		t.Fatalf("create: %d %s", created.Code, created.Body)
	}
	var rule db.InterceptRule
	if err := json.Unmarshal(created.Body.Bytes(), &rule); err != nil || rule.ID <= 0 {
		t.Fatalf("created rule: %s %v", created.Body, err)
	}
	rulePath := fmt.Sprintf("/api/intercept/rules/%d", rule.ID)
	if rec := f.send(http.MethodPut, rulePath, f.adminT, strings.ReplaceAll(ruleBody, "intercept-audit-rule", "intercept-audit-updated")); rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPost, rulePath+"/toggle", f.adminT, `{"enabled":true}`); rec.Code != http.StatusOK {
		t.Fatalf("toggle: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPut, "/api/intercept/tool-config", f.adminT, `{"enabled_tools":["intercept-audit-tool"]}`); rec.Code != http.StatusOK {
		t.Fatalf("tool config: %d %s", rec.Code, rec.Body)
	}
	pendingID, err := f.m.pg.CreateInterceptPending(rule.ID, 0, "", "fixture", "intercept-audit-inert", nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), f.adminT, `{"decision":"denied"}`); rec.Code != http.StatusOK {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	// A forbidden caller must not reach the mutation or create an audit row.
	if rec := f.send(http.MethodPost, "/api/intercept/rules", f.viewT, ruleBody); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create: %d", rec.Code)
	}
	if rec := f.send(http.MethodDelete, rulePath, f.adminT, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}

	actions, details := interceptAuditActions(t, f.m, f.admin.Username)
	want := []string{
		"intercept_rule_created", "intercept_rule_updated", "intercept_rule_toggled",
		"intercept_tool_config", "intercept_decision", "intercept_rule_deleted",
	}
	if !reflect.DeepEqual(actions, want) {
		t.Fatalf("audit actions: %v, want %v", actions, want)
	}
	if details[0]["rule_id"] != float64(rule.ID) || details[0]["action"] != "deny" {
		t.Errorf("create detail: %+v", details[0])
	}
	if details[1]["rule_id"] != float64(rule.ID) || details[1]["name"] != "intercept-audit-updated" {
		t.Errorf("update detail: %+v", details[1])
	}
	if details[2]["enabled"] != true {
		t.Errorf("toggle detail: %+v", details[2])
	}
	if tools, ok := details[3]["enabled_tools"].([]any); !ok || len(tools) != 1 || tools[0] != "intercept-audit-tool" {
		t.Errorf("tool config detail: %+v", details[3])
	}
	if details[4]["pending_id"] != float64(pendingID) || details[4]["decision"] != "denied" || details[4]["tool_name"] != "intercept-audit-inert" {
		t.Errorf("decision detail: %+v", details[4])
	}
	if details[5]["rule_id"] != float64(rule.ID) {
		t.Errorf("delete detail: %+v", details[5])
	}
}

func TestInterceptAuditFailureRollsBackMutation(t *testing.T) {
	f := newInterceptAuditFixture(t)
	rule, err := f.m.pg.CreateInterceptRule("intercept-audit-existing", "tool_name", "string",
		"intercept-audit-inert", "deny", "", 0, false, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	pendingID, err := f.m.pg.CreateInterceptPending(rule.ID, 0, "", "fixture", "intercept-audit-inert", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The audit table rejects security rows, so each mutation must roll back.
	restore := blockAuditCategory(t, f.m, "security")
	ruleBody := `{"name":"intercept-audit-unaudited","match_target":"tool_name","match_type":"string","pattern":"intercept-audit-inert","action":"deny","enabled":false}`
	if rec := f.send(http.MethodPost, "/api/intercept/rules", f.adminT, ruleBody); rec.Code != http.StatusInternalServerError {
		t.Fatalf("unaudited create accepted: %d %s", rec.Code, rec.Body)
	}
	var count int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name='intercept-audit-unaudited'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed-audit rule persisted: %d %v", count, err)
	}
	if rec := f.send(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), f.adminT, `{"decision":"denied"}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("unaudited decision accepted: %d %s", rec.Code, rec.Body)
	}
	pending, err := f.m.pg.GetInterceptPending(pendingID)
	if err != nil || pending == nil || pending.Status != "pending" {
		t.Fatalf("failed-audit decision persisted: %+v %v", pending, err)
	}
	restore()
	// The same endpoints succeed once auditing is available again.
	if rec := f.send(http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), f.adminT, `{"decision":"denied"}`); rec.Code != http.StatusOK {
		t.Fatalf("decision after audit recovery: %d %s", rec.Code, rec.Body)
	}
	if pending, err := f.m.pg.GetInterceptPending(pendingID); err != nil || pending == nil || pending.Status != "denied" {
		t.Fatalf("decision after recovery not persisted: %+v %v", pending, err)
	}
}

func TestInterceptPendingWithoutRuleID(t *testing.T) {
	f := newInterceptAuditFixture(t)
	id, err := f.m.pg.CreateInterceptPending(0, 0, "", "fixture", "taint-fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id)
	var ruleID *int64
	if err := f.m.pg.QueryRow(`SELECT rule_id FROM intercept_pending WHERE id=$1`, id).Scan(&ruleID); err != nil || ruleID != nil {
		t.Fatalf("rule_id: %v %v", ruleID, err)
	}
}

func TestInterceptTimeoutIsAudited(t *testing.T) {
	f := newInterceptAuditFixture(t)
	toolName := fmt.Sprintf("intercept-audit-timeout-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1`, toolName)
		_, _ = f.m.pg.Exec(`DELETE FROM audit_logs WHERE actor='system' AND detail->>'tool_name'=$1`, toolName)
	})
	ic := intercept.New(f.m.pg)
	rule, err := f.m.pg.CreateInterceptRule("intercept-audit-timeout-rule", "tool_name", "string",
		"intercept-audit-inert", "ask", "", 0, false, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if allowed := ic.HandleAsk(context.Background(), 0, intercept.Decision{
		Action: "ask", RuleID: rule.ID, TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "deny",
	}, toolName, []byte(`{}`)); allowed {
		t.Fatal("timeout deny was treated as allowed")
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("timeout returned early after %s", elapsed)
	}
	var status string
	if err := f.m.pg.QueryRow(`SELECT status FROM intercept_pending WHERE tool_name=$1`, toolName).Scan(&status); err != nil || status != "timeout" {
		t.Fatalf("pending timeout status: %q %v", status, err)
	}
	var action, decision string
	if err := f.m.pg.QueryRow(`SELECT action, detail->>'decision' FROM audit_logs
		WHERE actor='system' AND detail->>'tool_name'=$1`, toolName).Scan(&action, &decision); err != nil ||
		action != "intercept_decision" || decision != "timeout" {
		t.Fatalf("timeout audit: %q %q %v", action, decision, err)
	}
}
