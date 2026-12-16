package server

import (
	"strings"
	"testing"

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
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM public.settings WHERE key IN
			('web_search_enabled','web_search_backend','searxng_url')`)
		_ = m.Close()
	})
	url := "http://127.0.0.1:8080"
	if err := m.SetWebSearch(false, "searxng", nil, nil, nil, &url); err != nil {
		t.Fatal(err)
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
	if err := m.SetWebSearch(true, "tavily", nil, &tavily, nil, nil); err == nil {
		t.Fatal("database rejected field but settings operation succeeded")
	}
	on, backend, _, gotTavily, _, _ := m.WebSearch()
	if on || backend != "searxng" || gotTavily != "" {
		t.Fatal("in-memory configuration changed after failed transaction")
	}
	for key, want := range map[string]string{
		settingWebSearchOn: "false", settingWebSearchBackend: "searxng",
	} {
		got, _, err := m.pg.GetSetting(key)
		if err != nil || got != want {
			t.Fatalf("%s changed after rollback: %q, %v", key, got, err)
		}
	}
}
