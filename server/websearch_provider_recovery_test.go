package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"antifox/agent"
	"antifox/db"
)

func TestUnreadableUnusedProviderDoesNotDisableSearchAndCanBeRepaired(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN
			('web_search_enabled','web_search_backend','brave_search_api_key',
			 'tavily_search_api_key','searxng_url','web_search_proxy')`)
		_ = m.Close()
	})
	url := "http://127.0.0.1:8080"
	if err := m.SetWebSearch(true, "searxng", nil, nil, nil, &url); err != nil {
		t.Fatal(err)
	}
	// An authenticated ciphertext from another key represents a restored
	// database whose key was not restored, without leaking fixture secrets.
	other, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := other.secretBox.Seal("synthetic-wrong-key")
	if err != nil {
		t.Fatal(err)
	}
	_ = other.Close()
	if err := m.pg.SetSetting(settingBraveKey, ciphertext); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if opts := restarted.WebSearchOpts(); !opts.Enabled || opts.Backend != "searxng" {
		t.Fatal("unused unreadable key disabled the selected independent provider")
	}
	if err := restarted.SetWebSearch(true, "brave-free", nil, nil, nil, nil); err == nil {
		t.Fatal("unreadable selected provider was enabled without a replacement key")
	}
	if stored, _, err := m.pg.GetSetting(settingWebSearchBackend); err != nil || stored != "searxng" {
		t.Fatal("failed provider switch changed the stored backend", err)
	}
	replacement := "synthetic-replacement"
	if err := restarted.SetWebSearch(true, "brave-free", &replacement, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if opts := restarted.WebSearchOpts(); !opts.Enabled || opts.BraveKey != replacement {
		t.Fatal("provider did not recover after replacing the credential")
	}
	stored, _, err := m.pg.GetSetting(settingBraveKey)
	if err != nil || !strings.HasPrefix(stored, "enc:v1:") || stored == replacement {
		t.Fatal("replacement was not sealed in the database", err)
	}
	again, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if opts := again.WebSearchOpts(); !opts.Enabled || opts.BraveKey != replacement {
		t.Fatal("repair did not survive restart")
	}
}

func TestSearchSettingsWriteFailureLeavesPreviousConfiguration(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM public.settings WHERE key IN
			('web_search_enabled','web_search_backend','brave_search_api_key',
			 'tavily_search_api_key','searxng_url','web_search_proxy')`)
		_ = m.Close()
	})
	brave := "synthetic-existing-brave-key"
	if err := m.SetWebSearch(true, "brave-free", &brave, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	before, _, err := m.pg.GetSetting(settingBraveKey)
	if err != nil || !strings.HasPrefix(before, "enc:v1:") {
		t.Fatalf("existing key is not sealed: %v", err)
	}
	if opts := m.WebSearchOpts(); !opts.Enabled || opts.Backend != "brave-free" || opts.BraveKey != brave {
		t.Fatal("initial provider is not usable")
	}
	// A private temp table shadows settings only on this test connection.
	// The check constraint simulates a later key failing after earlier writes
	// without modifying production-like schema or other test connections.
	m.pg.SetMaxOpenConns(1)
	if _, err := m.pg.Exec(`CREATE TEMP TABLE settings (LIKE public.settings INCLUDING DEFAULTS);
		INSERT INTO settings SELECT * FROM public.settings;
		ALTER TABLE settings ADD CONSTRAINT fixture_reject
			CHECK (key <> 'tavily_search_api_key')`); err != nil {
		t.Fatal(err)
	}
	tavily := "synthetic-tavily"
	body := `{"web_search_enabled":true,"web_search_backend":"tavily","tavily_search_api_key":"` + tavily + `","web_search_proxy":"http://127.0.0.1:9090"}`
	w := httptest.NewRecorder()
	(&Server{m: m}).putSettings(w, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("handler did not report the failed transaction: %d", w.Code)
	}
	if opts := m.WebSearchOpts(); !opts.Enabled || opts.Backend != "brave-free" ||
		opts.BraveKey != brave || opts.TavilyKey != "" || opts.Proxy != "" {
		t.Fatal("in-memory search provider/key changed after failed request")
	}
	for key, want := range map[string]string{
		settingWebSearchOn: "true", settingWebSearchBackend: "brave-free",
		settingBraveKey: before,
	} {
		got, _, err := m.pg.GetSetting(key)
		if err != nil || got != want {
			t.Fatalf("%s changed after rollback: %q, %v", key, got, err)
		}
	}
	for _, key := range []string{settingTavilyKey, settingWebSearchProxy} {
		if _, ok, err := m.pg.GetSetting(key); err != nil || ok {
			t.Fatalf("%s was stored after failed request: present=%v err=%v", key, ok, err)
		}
	}
	// A new manager uses a separate connection (without this test-only temp
	// table), proving the real persisted provider and matching key still work.
	restarted, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if opts := restarted.WebSearchOpts(); !opts.Enabled || opts.Backend != "brave-free" || opts.BraveKey != brave {
		t.Fatal("previous provider/key did not survive restart")
	}
}

func TestSettingsExposeSelectedProviderRecoveryWithoutDisclosingKey(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN
			('web_search_enabled','web_search_backend','brave_search_api_key')`)
		_ = m.Close()
	})
	previous := "synthetic-original"
	if err := m.SetWebSearch(true, "brave-free", &previous, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	other, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyValue, err := other.secretBox.Seal("synthetic-hidden-credential")
	_ = other.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(settingBraveKey, wrongKeyValue); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	s := &Server{m: restarted}
	payload := s.settingsPayload()
	if payload["web_search_enabled"] != false || payload["brave_key_unreadable"] != true ||
		payload["brave_key_set"] != false || payload["web_search_backend"] != "brave-free" {
		t.Fatalf("selected provider recovery state missing: %v", payload)
	}
	for _, value := range payload {
		if text, ok := value.(string); ok && (strings.Contains(text, wrongKeyValue) ||
			strings.Contains(text, "synthetic-hidden-credential")) {
			t.Fatal("settings response disclosed credential material")
		}
	}
	// The existing settings handler can repair the unreadable key while search
	// remains off; only an explicit subsequent toggle enables the provider.
	request := httptest.NewRequest(http.MethodPut, "/api/settings",
		strings.NewReader(`{"brave_search_api_key":"synthetic-replacement"}`))
	w := httptest.NewRecorder()
	s.putSettings(w, request)
	if w.Code != http.StatusOK {
		t.Fatalf("credential replacement failed: %d %s", w.Code, w.Body.String())
	}
	if s.settingsPayload()["brave_key_unreadable"] != false || restarted.WebSearchOpts().Enabled {
		t.Fatal("repair should clear unreadable status without enabling search")
	}
	w = httptest.NewRecorder()
	s.putSettings(w, httptest.NewRequest(http.MethodPut, "/api/settings",
		strings.NewReader(`{"web_search_enabled":true}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("explicit re-enable failed: %d %s", w.Code, w.Body.String())
	}
	if opts := restarted.WebSearchOpts(); !opts.Enabled || opts.BraveKey != "synthetic-replacement" {
		t.Fatal("provider did not recover with the replacement key")
	}
}

func TestSearchUpdateRejectsAgentRebuildFailureBeforePersisting(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN
			('web_search_enabled','web_search_backend','brave_search_api_key',
			 'tavily_search_api_key','web_search_proxy')`)
		_ = m.Close()
	})
	brave := "synthetic-existing-brave-key"
	if err := m.SetWebSearch(true, "brave-free", &brave, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	stored, _, err := m.pg.GetSetting(settingBraveKey)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, llmOn: true, llmCfg: agent.Config{Format: "invalid-provider"}}
	w := httptest.NewRecorder()
	s.putSettings(w, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(
		`{"web_search_enabled":true,"web_search_backend":"tavily","tavily_search_api_key":"synthetic-new","web_search_proxy":"http://127.0.0.1:9090"}`)))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("invalid active provider was accepted: %d %s", w.Code, w.Body.String())
	}
	if opts := m.WebSearchOpts(); !opts.Enabled || opts.Backend != "brave-free" ||
		opts.BraveKey != brave || opts.TavilyKey != "" || opts.Proxy != "" {
		t.Fatal("failed agent preflight changed the active search configuration")
	}
	for key, want := range map[string]string{
		settingWebSearchBackend: "brave-free", settingBraveKey: stored,
	} {
		if got, ok, err := m.pg.GetSetting(key); err != nil || !ok || got != want {
			t.Fatalf("%s changed after rejected rebuild: %q %v", key, got, err)
		}
	}
	for _, key := range []string{settingTavilyKey, settingWebSearchProxy} {
		if _, ok, err := m.pg.GetSetting(key); err != nil || ok {
			t.Fatalf("%s persisted after rejected rebuild: %v %v", key, ok, err)
		}
	}
	restarted, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if opts := restarted.WebSearchOpts(); !opts.Enabled || opts.Backend != "brave-free" || opts.BraveKey != brave {
		t.Fatal("original provider and key were unusable after restart")
	}
}
