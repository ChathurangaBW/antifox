package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"antifox/db"
)

func TestInterceptPolicyAndDecisionAuthorization(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir())
	originalTools, hadTools, err := m.pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadTools {
			_ = m.pg.SetSetting("intercept_enabled_tools", originalTools)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`)
		}
		m.interceptor.Invalidate()
	})
	if err := m.pg.SetBool("rbac.enforce", false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetBool("rbac.enforce", true) })

	suffix := fmt.Sprint(time.Now().UnixNano())
	decisionRole, err := m.pg.UpsertRBACRole("", "decision-only-"+suffix, "", db.RBACScopeAssigned, []string{"intercept:write"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteRBACRole(decisionRole.ID) })
	blankRole, err := m.pg.UpsertRBACRole("", "unreviewed-"+suffix, "", db.RBACScopeAssigned, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteRBACRole(blankRole.ID) })

	tokens := make(map[string]string)
	for name, role := range map[string]string{
		"admin": db.RBACRoleAdmin, "operator": db.RBACRoleOperator,
		"decision-only": decisionRole.ID, "unreviewed": blankRole.ID,
		"viewer": db.RBACRoleViewer,
	} {
		user, err := m.pg.CreateRBACUser(name+"-"+suffix, "", "fixture-hash", true, []string{role})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteRBACUser(user.ID) })
		tokens[name], err = signJWTTTL(s.jwtKey, user.ID, user.Username, user.TokenVersion, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := func(role, method, path, payload string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(payload))
		req.Header.Set("Authorization", "Bearer "+tokens[role])
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	ruleBody := `{"name":"fixture","match_target":"tool_name","match_type":"string","pattern":"fixture-inert","action":"deny","enabled":false}`
	for _, role := range []string{"admin", "operator"} {
		rec := request(role, http.MethodPost, "/api/intercept/rules", ruleBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s could not create a disabled deny-only rule: %d %s", role, rec.Code, rec.Body)
		}
		var created struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID <= 0 {
			t.Fatalf("rule result: %s, %v", rec.Body, err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteInterceptRule(created.ID) })
		rec = request(role, http.MethodPut, "/api/intercept/tool-config", `{"enabled_tools":[]}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s could not edit tool config: %d %s", role, rec.Code, rec.Body)
		}
		pendingID, err := m.pg.CreateInterceptPending(created.ID, 0, "", "fixture", "fixture-inert", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID)
		})
		rec = request(role, http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), `{"decision":"denied"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s could not decide a pending request: %d %s", role, rec.Code, rec.Body)
		}
	}
	for _, role := range []string{"decision-only", "unreviewed", "viewer"} {
		for _, endpoint := range []struct{ method, path, payload string }{
			{http.MethodPost, "/api/intercept/rules", ruleBody},
			{http.MethodPut, "/api/intercept/tool-config", `{"enabled_tools":[]}`},
		} {
			rec := request(role, endpoint.method, endpoint.path, endpoint.payload)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s unexpectedly edited policy: %s %s => %d", role, endpoint.method, endpoint.path, rec.Code)
			}
		}
	}
	rule, err := m.pg.CreateInterceptRule("fixture-decision-"+suffix, "tool_name", "string",
		"fixture-inert", "deny", "", 0, false, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteInterceptRule(rule.ID) })
	pendingID, err := m.pg.CreateInterceptPending(rule.ID, 0, "", "fixture", "fixture-inert", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID) })
	path := fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID)
	for _, role := range []string{"unreviewed", "viewer"} {
		if rec := request(role, http.MethodPost, path, `{"decision":"denied"}`); rec.Code != http.StatusForbidden {
			t.Errorf("%s unexpectedly decided a pending request: %d", role, rec.Code)
		}
	}
	if rec := request("decision-only", http.MethodPost, path, `{"decision":"denied"}`); rec.Code != http.StatusOK {
		t.Errorf("decision-only role could not decide a pending request: %d %s", rec.Code, rec.Body)
	}
	if status, err := m.pg.GetInterceptPending(pendingID); err != nil || status.Status != "denied" {
		t.Fatalf("decision did not persist: %+v %v", status, err)
	}
}
