package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"antifox/db"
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
	handler := s.Handler()
	call := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if authenticated {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		t.Logf("%s %s authenticated=%t status=%d", method, path, authenticated, rec.Code)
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
}
