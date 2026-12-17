package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"antifox/db"
	"golang.org/x/crypto/bcrypt"
)

// Run unchanged against dc8acd3 and the current tree, each with a separate
// disposable database. Search probes use a local provider fixture.
func TestHTTPBaselineSettingsAndSearch(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := New(context.Background(), m, t.TempDir(), t.TempDir())
	user, err := m.pg.CreateRBACUser("http-baseline-admin", "", "fixture-hash", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteRBACUser(user.ID)
	token, err := signJWTTTL(s.jwtKey, user.ID, user.Username, user.TokenVersion, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	extraTokens := map[string]string{}
	for _, role := range []struct{ label, role string }{{"viewer", db.RBACRoleViewer}, {"operator", db.RBACRoleOperator}} {
		account, err := m.pg.CreateRBACUser("http-baseline-"+role.label, "", "fixture-hash", true, []string{role.role})
		if err != nil {
			t.Fatal(err)
		}
		defer m.pg.DeleteRBACUser(account.ID)
		extraTokens[role.label], err = signJWTTTL(s.jwtKey, account.ID, account.Username, account.TokenVersion, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
	}
	handler := s.Handler()
	var observed []snapshotContract
	snapshotRole := ""
	call := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if authenticated {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		t.Logf("%s %s authenticated=%t status=%d", method, path, authenticated, rec.Code)
		key := normalizeContractPath(path)
		if snapshotRole != "" {
			key += "|" + snapshotRole
		}
		observed = append(observed, snapshotContract{
			Method: method, Path: key, Status: rec.Code,
			Schema: jsonShape(rec.Body.Bytes()),
		})
		return rec
	}
	for _, path := range []string{"/api/settings", "/api/intercept/rules", "/api/intercept/pending", "/api/intercept/tool-config"} {
		if rec := call(http.MethodGet, path, "", false); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated access to %s: %d", path, rec.Code)
		}
		if rec := call(http.MethodGet, path, "", true); rec.Code != http.StatusOK {
			t.Fatalf("admin read %s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if rec := call(http.MethodPut, "/api/settings", `{"web_search_enabled":false}`, true); rec.Code != http.StatusOK {
		t.Fatalf("disable search: %d %s", rec.Code, rec.Body)
	}
	rec := call(http.MethodGet, "/api/settings", "", true)
	var settings map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &settings); err != nil || settings["web_search_enabled"] != false {
		t.Fatalf("disabled state not retained: %v", err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/search" || r.URL.Query().Get("q") != "test" {
			t.Errorf("unexpected provider request: %s", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"title":"fixture","url":"https://example.invalid/fixture","content":"local fixture"}]}`))
	}))
	defer provider.Close()
	body, err := json.Marshal(map[string]any{
		"web_search_backend": "searxng", "searxng_url": provider.URL, "web_search_proxy": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = call(http.MethodPost, "/api/settings/web-search/test", string(body), true)
	var probe struct {
		OK      bool   `json:"ok"`
		Count   int    `json:"count"`
		Backend string `json:"backend"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &probe); err != nil || rec.Code != http.StatusOK || !probe.OK || probe.Count != 1 || probe.Backend != "searxng" {
		t.Fatalf("local search probe: %d %s (%v)", rec.Code, rec.Body, err)
	}
	// Inspect JSON types as well as status codes. These checks deliberately
	// allow additive response fields.
	object := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var result map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil ||
			rec.Code < 200 || rec.Code >= 300 || result == nil {
			t.Fatalf("expected successful JSON object: %d %s (%v)", rec.Code, rec.Body, err)
		}
		return result
	}
	for path, key := range map[string]string{
		"/api/intercept/rules": "rules", "/api/intercept/pending": "pending",
	} {
		if _, ok := object(call("GET", path, "", true))[key].([]any); !ok {
			t.Fatalf("%s must contain array %s", path, key)
		}
	}
	ruleBody := `{"name":"http-parity-inert","match_target":"tool_name","match_type":"string","pattern":"http-parity-inert","action":"deny","enabled":false}`
	created := object(call("POST", "/api/intercept/rules", ruleBody, true))
	id, ok := created["id"].(float64)
	if !ok || id <= 0 || created["enabled"] != false || created["action"] != "deny" {
		t.Fatalf("invalid created rule schema: %+v", created)
	}
	ruleID := int64(id)
	defer m.pg.DeleteInterceptRule(ruleID)
	path := fmt.Sprintf("/api/intercept/rules/%d", ruleID)
	updated := object(call("PUT", path, strings.ReplaceAll(ruleBody, "http-parity-inert", "http-parity-updated"), true))
	if updated["id"] != id || updated["name"] != "http-parity-updated" || updated["enabled"] != false {
		t.Fatalf("update schema/state: %+v", updated)
	}
	rules := object(call("GET", "/api/intercept/rules", "", true))["rules"].([]any)
	found := false
	for _, entry := range rules {
		row, ok := entry.(map[string]any)
		if ok && row["id"] == id {
			found = row["name"] == "http-parity-updated" && row["enabled"] == false
		}
	}
	if !found {
		t.Fatal("updated rule not persisted in list")
	}
	pendingID, err := m.pg.CreateInterceptPending(ruleID, 0, "", "fixture", "http-parity-inert", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pendingID)
	pendingPath := fmt.Sprintf("/api/intercept/pending/%d", pendingID)
	pending := object(call("GET", pendingPath, "", true))
	if pending["id"] != float64(pendingID) || pending["status"] != "pending" {
		t.Fatalf("pending schema: %+v", pending)
	}
	if rec := call("POST", pendingPath+"/decide", `{"decision":"invalid"}`, true); rec.Code != 400 {
		t.Fatalf("invalid decision accepted: %d", rec.Code)
	}
	if object(call("POST", pendingPath+"/decide", `{"decision":"denied"}`, true))["ok"] != true {
		t.Fatal("decision response missing ok")
	}
	if object(call("GET", pendingPath, "", true))["status"] != "denied" {
		t.Fatal("denial not persisted")
	}
	originalTools := object(call("GET", "/api/intercept/tool-config", "", true))
	restoreTools, err := json.Marshal(originalTools)
	if err != nil {
		t.Fatal(err)
	}
	restoreToolConfig := func() { call("PUT", "/api/intercept/tool-config", string(restoreTools), true) }
	if object(call("PUT", "/api/intercept/tool-config", `{"enabled_tools":["http-parity-inert"]}`, true))["ok"] != true {
		t.Fatal("tool-config response missing ok")
	}
	tools, ok := object(call("GET", "/api/intercept/tool-config", "", true))["enabled_tools"].([]any)
	if !ok || len(tools) != 1 || tools[0] != "http-parity-inert" {
		t.Fatalf("tool config not persisted: %+v", tools)
	}
	if m.pg.GetBool("web_search_enabled", true) {
		t.Fatal("search opt-out not persisted to database")
	}
	// Baseline used intercept:write for policy edits; current uses the
	// narrower intercept:policy. The explicit baseline flag records that
	// intentional difference rather than weakening current expectations.
	if err := m.pg.SetBool("rbac.enforce", true); err != nil {
		t.Fatal(err)
	}
	for _, permissions := range [][]string{nil, {"intercept:read"}, {"intercept:write"}} {
		role, err := m.pg.UpsertRBACRole("", fmt.Sprintf("http-parity-role-%d", len(permissions))+strings.Join(permissions, "-"), "", db.RBACScopeAssigned, permissions)
		if err != nil {
			t.Fatal(err)
		}
		defer m.pg.DeleteRBACRole(role.ID)
		user, err := m.pg.CreateRBACUser("http-parity-"+role.ID, "", "fixture-hash", true, []string{role.ID})
		if err != nil {
			t.Fatal(err)
		}
		defer m.pg.DeleteRBACUser(user.ID)
		roleToken, err := signJWTTTL(s.jwtKey, user.ID, user.Username, user.TokenVersion, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		scopedPending, err := m.pg.CreateInterceptPending(ruleID, 0, "", "fixture", "http-parity-inert", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, scopedPending)
		adminToken := token
		token = roleToken
		readStatus, writeStatus, decisionStatus := 403, 403, 403
		if len(permissions) > 0 && permissions[0] == "intercept:read" {
			readStatus = 200
		}
		if len(permissions) > 0 && permissions[0] == "intercept:write" {
			decisionStatus = 200
			if os.Getenv("ANTIFOX_HTTP_BASELINE") == "dc8acd3" {
				writeStatus = 200
			}
		}
		if rec := call("GET", "/api/intercept/rules", "", true); rec.Code != readStatus {
			t.Fatalf("permissions=%v read: got %d want %d", permissions, rec.Code, readStatus)
		}
		rec := call("PUT", "/api/intercept/tool-config", `{"enabled_tools":["http-parity-inert"]}`, true)
		if rec.Code != writeStatus {
			t.Fatalf("permissions=%v policy write: got %d want %d", permissions, rec.Code, writeStatus)
		}
		if rec := call("PUT", "/api/settings", `{"web_search_enabled":false}`, true); rec.Code != 403 {
			t.Fatalf("intercept-only permissions changed settings: %d", rec.Code)
		}
		if rec := call("POST", fmt.Sprintf("/api/intercept/pending/%d/decide", scopedPending), `{"decision":"denied"}`, true); rec.Code != decisionStatus {
			t.Fatalf("permissions=%v decision: got %d want %d", permissions, rec.Code, decisionStatus)
		}
		expectedState := "pending"
		if decisionStatus == 200 {
			expectedState = "denied"
		}
		if state, err := m.pg.GetInterceptPending(scopedPending); err != nil || state == nil || state.Status != expectedState {
			t.Fatalf("permissions=%v pending state: %+v %v", permissions, state, err)
		}
		token = adminToken
		t.Logf("scoped permissions=%v read=%d policy-write=%d decision=%d settings-write=403", permissions, readStatus, writeStatus, decisionStatus)
	}
	// Broader read contracts that must match the baseline runtime.
	me := object(call("GET", "/api/rbac/me", "", true))
	if user, ok := me["user"].(map[string]any); !ok || user["username"] != "http-baseline-admin" {
		t.Fatalf("rbac me user: %+v", me)
	}
	for _, key := range []string{"roles", "permissions", "scope"} {
		if _, ok := me[key]; !ok {
			t.Fatalf("rbac me missing %s: %+v", key, me)
		}
	}
	if rows, ok := object(call("GET", "/api/rbac/users", "", true))["users"].([]any); !ok || len(rows) == 0 {
		t.Fatal("rbac users is not a non-empty array")
	}
	if rows, ok := object(call("GET", "/api/rbac/roles", "", true))["roles"].([]any); !ok || len(rows) == 0 {
		t.Fatal("rbac roles is not a non-empty array")
	}
	if rows, ok := object(call("GET", "/api/agents", "", true))["agents"].([]any); !ok || len(rows) == 0 {
		t.Fatal("agents is not a non-empty array")
	}
	if rows, ok := object(call("GET", "/api/tools", "", true))["tools"].([]any); !ok || len(rows) == 0 {
		t.Fatal("tools is not a non-empty array")
	}
	if _, ok := object(call("GET", "/api/llm", "", true))["configured"].(bool); !ok {
		t.Fatal("llm configured is not a boolean")
	}
	if _, ok := object(call("GET", "/api/llm/profiles", "", true))["profiles"].([]any); !ok {
		t.Fatal("llm profiles is not an array")
	}
	if _, ok := object(call("GET", "/api/intercept/history", "", true))["items"].([]any); !ok {
		t.Fatal("intercept history is not an array")
	}
	if rec := call("GET", "/api/intercept/pending/999999", "", true); rec.Code != 404 {
		t.Fatalf("missing pending: %d", rec.Code)
	}
	if rec := call("POST", "/api/intercept/rules", `{"bad":true}`, true); rec.Code != 400 {
		t.Fatalf("invalid rule: %d", rec.Code)
	}
	if rec := call("GET", "/api/not-a-route", "", true); rec.Code != 404 {
		t.Fatalf("unknown route: %d", rec.Code)
	}
	if object(call("POST", path+"/toggle", `{"enabled":false}`, true))["ok"] != true {
		t.Fatal("toggle response missing ok")
	}
	if object(call("DELETE", path, "", true))["deleted"] != id {
		t.Fatal("delete response missing rule id")
	}
	for _, entry := range object(call("GET", "/api/intercept/rules", "", true))["rules"].([]any) {
		if entry.(map[string]any)["id"] == id {
			t.Fatal("deleted rule remains in list")
		}
	}
	for _, path := range []string{
		"/api/auth/status", "/api/rbac/metadata", "/api/stats", "/api/tasks", "/api/companies",
		"/api/report-settings", "/api/conversations", "/api/tools/usage", "/api/mcp", "/api/skills",
		"/api/llm/pool", "/api/llm/roles",
	} {
		rec := call("GET", path, "", true)
		if rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) {
			t.Fatalf("core read %s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if rec := call("POST", "/api/auth/login", `{"username":"nobody","password":"wrong"}`, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login: %d", rec.Code)
	}
	if rec := call("PUT", "/api/settings", `{"workers":0}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid workers: %d", rec.Code)
	}
	if rec := call("PUT", "/api/settings", `{bad json`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings body: %d", rec.Code)
	}
	// --- mutation contracts with isolated fixtures ---
	mutation := fmt.Sprint(time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE 'http-mutation-profile-%'`)
		_, _ = m.pg.Exec(`DELETE FROM rbac_users WHERE username LIKE 'http-mutation-%' OR username LIKE 'http-auth-%'`)
		_, _ = m.pg.Exec(`DELETE FROM rbac_roles WHERE name LIKE 'http-mutation-role-%'`)
	})
	createdMutationUser := object(call("POST", "/api/rbac/users",
		fmt.Sprintf(`{"username":"http-mutation-%s","password":"Fixture-Password-2026!","enabled":true,"role_ids":[]}`, mutation), true))
	mutationUserID := createdMutationUser["user"].(map[string]any)["id"].(string)
	object(call("PUT", "/api/rbac/users/"+mutationUserID,
		`{"display_name":"Mutation Fixture","enabled":false,"role_ids":[]}`, true))
	roleName := "http-mutation-role-" + mutation
	createdMutationRole := object(call("POST", "/api/rbac/roles",
		fmt.Sprintf(`{"name":%q,"description":"fixture","scope":"assigned","permissions":["intercept:read"]}`, roleName), true))
	mutationRoleID := createdMutationRole["role"].(map[string]any)["id"].(string)
	object(call("PUT", "/api/rbac/roles/"+mutationRoleID,
		fmt.Sprintf(`{"name":%q,"description":"updated","scope":"assigned","permissions":["intercept:read","intercept:write"]}`, roleName), true))
	profileName := "http-mutation-profile-" + mutation
	createdProfile := object(call("POST", "/api/llm/profiles",
		fmt.Sprintf(`{"name":%q,"format":"openai","model":"fixture-model","base_url":"http://127.0.0.1:1/v1","api_key":"fixture-key"}`, profileName), true))
	mutationProfileID := fmt.Sprint(createdProfile["id"].(float64))
	// Real login and password change with a known bcrypt hash.
	authHash, err := bcrypt.GenerateFromPassword([]byte("Fixture-Password-2026!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authUsername := "http-auth-" + mutation
	authUser, err := m.pg.CreateRBACUser(authUsername, "", string(authHash), true, []string{db.RBACRoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	adminToken := token
	token = ""
	login := object(call("POST", "/api/auth/login",
		fmt.Sprintf(`{"username":%q,"password":"Fixture-Password-2026!"}`, authUsername), false))
	issued, _ := login["token"].(string)
	if issued == "" {
		t.Fatal("login did not issue a token")
	}
	token = issued
	if changed := call("POST", "/api/auth/change-password",
		`{"old_password":"Fixture-Password-2026!","new_password":"Fixture-Password-2026-Changed!"}`, true); changed.Code != http.StatusOK {
		t.Fatalf("change password: %d %s", changed.Code, changed.Body)
	}
	token = adminToken

	// Company, asset and conversation lifecycle fixtures.
	company := object(call("POST", "/api/companies",
		fmt.Sprintf(`{"name":"http-mutation-company-%s","scope":["mutation.example"]}`, mutation), true))
	companyID := fmt.Sprint(company["id"].(float64))
	object(call("GET", "/api/companies/"+companyID, "", true))
	object(call("POST", "/api/companies/"+companyID+"/scope", `{"scope":["second.example"]}`, true))
	assetInsert := object(call("POST", "/api/assets",
		fmt.Sprintf(`{"assets":[{"type":"root_domain","domain":"mutation-%s.example"}]}`, mutation), true))
	insertedResults, ok := assetInsert["results"].([]any)
	if !ok || len(insertedResults) == 0 {
		t.Fatalf("asset insert result: %+v", assetInsert)
	}
	assetID := int64(insertedResults[0].(map[string]any)["id"].(float64))
	object(call("DELETE", "/api/assets", fmt.Sprintf(`{"ids":[%d]}`, assetID), true))
	agents := object(call("GET", "/api/agents", "", true))["agents"].([]any)
	agentKey, _ := agents[0].(map[string]any)["key"].(string)
	if agentKey == "" {
		t.Fatal("seeded agent has no key")
	}
	conversation := object(call("POST", "/api/conversations",
		fmt.Sprintf(`{"agent_key":%q,"title":"mutation fixture"}`, agentKey), true))
	conversationID := int64(conversation["id"].(float64))
	object(call("PATCH", fmt.Sprintf("/api/conversations/%d", conversationID), `{"title":"mutation renamed"}`, true))
	object(call("PATCH", fmt.Sprintf("/api/conversations/%d/profile", conversationID), `{"llm_profile_id":null}`, true))
	object(call("PATCH", fmt.Sprintf("/api/conversations/%d/task", conversationID), `{"task_id":null}`, true))
	object(call("GET", fmt.Sprintf("/api/conversations/%d/messages", conversationID), "", true))
	object(call("POST", fmt.Sprintf("/api/conversations/%d/stop", conversationID), "", true))
	object(call("POST", "/api/llm/profiles/"+mutationProfileID+"/pool", `{"priority":5,"exclude":true}`, true))
	object(call("POST", "/api/llm/profiles/"+mutationProfileID+"/pool", `{"priority":0,"exclude":false}`, true))
	skillName := ""
	if skillList, ok := object(call("GET", "/api/skills", "", true))["skills"].([]any); ok && len(skillList) > 0 {
		skillName, _ = skillList[0].(map[string]any)["name"].(string)
	}

	// Role sweep across baseline routes that exist in both trees. Statuses and
	// shapes are recorded in the signed snapshot for the version-diff gate.
	sweep := []string{
		"/api/agents", "/api/assets", "/api/assets/counts", "/api/audit", "/api/audit/logs",
		"/api/auth/status", "/api/companies", "/api/conversations", "/api/exploration/activity",
		"/api/exploration/findings", "/api/exploration/frontier", "/api/exploration/graph",
		"/api/exploration/intents", "/api/exploration/tokens", "/api/health",
		"/api/intercept/history", "/api/intercept/pending", "/api/intercept/rules",
		"/api/intercept/tool-config", "/api/knowledge", "/api/knowledge/categories",
		"/api/knowledge/config", "/api/knowledge/logs", "/api/llm", "/api/llm/pool",
		"/api/llm/profiles", "/api/llm/roles", "/api/logs", "/api/logs/history", "/api/mcp",
		"/api/mcp/stats", "/api/rbac/me", "/api/rbac/metadata", "/api/rbac/roles", "/api/rbac/users",
		"/api/report", "/api/report-settings", "/api/report-templates", "/api/report/status",
		"/api/reports", "/api/settings", "/api/skills", "/api/skills/stats", "/api/stats",
		"/api/tasks", "/api/tokens/conversations", "/api/tokens/daily", "/api/tools",
		"/api/tools/kali", "/api/tools/usage",
		"/api/tasks/999999", "/api/companies/999999", "/api/findings/999999",
		"/api/knowledge/999999", "/api/mcp/999999/tools", "/api/conversations/999999/messages",
		"/api/intercept/task/999999", "/api/visibility/finding/999999",
	}
	sweep = append(sweep,
		"/api/agents/"+agentKey, "/api/agents/"+agentKey+"/prompts", "/api/agents/"+agentKey+"/triggers",
		"/api/agents/"+agentKey+"/variables", "/api/agents/"+agentKey+"/visibility",
		fmt.Sprintf("/api/conversations/%d/messages/1", conversationID),
		"/api/reports/999999/download", "/api/report-assets/missing-fixture",
		"/api/exploration/activity/999999",
	)
	if skillName != "" {
		sweep = append(sweep, "/api/skills/"+skillName+"/files", "/api/skills/"+skillName+"/files/missing-fixture")
	}
	for _, actor := range []struct{ label, token string }{
		{"anonymous", ""}, {"admin", token}, {"viewer", extraTokens["viewer"]}, {"operator", extraTokens["operator"]},
	} {
		snapshotRole = actor.label
		for _, path := range sweep {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			if actor.token != "" {
				req.Header.Set("Authorization", "Bearer "+actor.token)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			key := normalizeContractPath(path) + "|" + actor.label
			observed = append(observed, snapshotContract{
				Method: http.MethodGet, Path: key, Status: rec.Code, Schema: jsonShape(rec.Body.Bytes()),
			})
		}
	}
	snapshotRole = ""
	object(call("DELETE", fmt.Sprintf("/api/conversations/%d", conversationID), "", true))
	object(call("DELETE", "/api/companies/"+companyID, "", true))
	object(call("DELETE", "/api/rbac/users/"+mutationUserID, "", true))
	object(call("DELETE", "/api/rbac/roles/"+mutationRoleID, "", true))
	object(call("DELETE", "/api/llm/profiles/"+mutationProfileID, "", true))
	object(call("DELETE", "/api/rbac/users/"+authUser.ID, "", true))
	restoreToolConfig()
	writeContractSnapshot(t, observed)
}

// snapshotContract mirrors the signed version-diff snapshot schema. It is
// declared locally so the identical test file also compiles on dc8acd3.
type snapshotContract struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Schema string `json:"schema"`
}

// normalizeContractPath drops query strings and replaces numeric ids so both
// builds describe the same route.
func normalizeContractPath(path string) string {
	path = strings.SplitN(path, "?", 2)[0]
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		numeric := true
		for _, r := range part {
			if r < '0' || r > '9' {
				numeric = false
				break
			}
		}
		hexID := len(part) == 32
		if hexID {
			for _, r := range part {
				if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
					hexID = false
					break
				}
			}
		}
		if numeric || hexID {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// jsonShape is a deterministic one-level-deep type signature. Key sets are
// sorted so additive fields are visible as schema changes.
func jsonShape(raw []byte) string {
	var value any
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return "invalid"
	}
	return shapeOf(value)
}

func shapeOf(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		if len(v) == 0 {
			return "array"
		}
		return "array[" + shapeOf(v[0]) + "]"
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, key+":"+shapeOf(v[key]))
		}
		return "object{" + strings.Join(parts, ",") + "}"
	default:
		return "unknown"
	}
}

func writeContractSnapshot(t *testing.T, observed []snapshotContract) {
	t.Helper()
	target := os.Getenv("ANTIFOX_HTTP_SNAPSHOT")
	if target == "" {
		return
	}
	index := map[string]int{}
	unique := make([]snapshotContract, 0, len(observed))
	for _, contract := range observed {
		key := contract.Method + " " + contract.Path
		if position, ok := index[key]; ok {
			unique[position] = contract
			continue
		}
		index[key] = len(unique)
		unique = append(unique, contract)
	}
	version := os.Getenv("ANTIFOX_HTTP_SNAPSHOT_VERSION")
	if version == "" {
		version = "unknown"
	}
	raw, err := json.MarshalIndent(map[string]any{"version": version, "contracts": unique}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
