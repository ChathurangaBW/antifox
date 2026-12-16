package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"antifox/db"
)

func TestWebSearchCredentialsSealedAtRest(t *testing.T) {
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
			('web_search_enabled','web_search_backend','brave_search_api_key','tavily_search_api_key')`)
		_ = m.Close()
	})
	brave, tavily := "synthetic-brave-key", "synthetic-tavily-key"
	if err := m.SetWebSearch(true, "brave-free", &brave, &tavily, nil, nil); err != nil {
		t.Fatal(err)
	}
	for key, plaintext := range map[string]string{
		"brave_search_api_key": brave, "tavily_search_api_key": tavily,
	} {
		stored, ok, err := m.pg.GetSetting(key)
		if err != nil || !ok || stored == plaintext || !strings.HasPrefix(stored, "enc:v1:") {
			t.Fatalf("%s not sealed at rest: found=%v err=%v", key, ok, err)
		}
	}
	keyInfo, err := os.Stat(filepath.Join(dir, "secrets", "secret.key"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("secret key must have mode 0600: %v", err)
	}
	restarted, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	on, backend, gotBrave, gotTavily, _, _ := restarted.WebSearch()
	_ = restarted.Close()
	if !on || backend != "brave-free" || gotBrave != brave || gotTavily != tavily {
		t.Fatal("sealed search credentials were not available after restart")
	}

	// A restored database without its original key must not run searches using
	// ciphertext or silently pick another backend.
	wrongKey, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	if enabled, _, _, _, _, _ := wrongKey.WebSearch(); enabled {
		t.Error("wrong key did not disable web search")
	}
	_ = wrongKey.Close()

	if err := m.pg.SetSetting("brave_search_api_key", "legacy-plaintext"); err != nil {
		t.Fatal(err)
	}
	legacy, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, gotBrave, _, _, _ = legacy.WebSearch()
	if gotBrave != "legacy-plaintext" {
		t.Error("legacy plaintext was not readable during migration")
	}
	if err := legacy.SetWebSearch(true, "brave-free", &gotBrave, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	_ = legacy.Close()
	if stored, _, err := m.pg.GetSetting("brave_search_api_key"); err != nil || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatal("legacy value was not sealed on write", err)
	}
}
