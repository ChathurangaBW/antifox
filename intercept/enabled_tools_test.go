package intercept

import (
	"os"
	"reflect"
	"testing"

	"antifox/db"
)

// TestSetEnabledToolsPersistsAndInvalidatesCache checks the real settings store
// and the in-memory rule cache stay in agreement after a tool list change.
func TestSetEnabledToolsPersistsAndInvalidatesCache(t *testing.T) {
	dsn := os.Getenv("ANTIFOX_PG_DSN")
	if dsn == "" {
		t.Skip("database not configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })
	previous, hadPrevious, err := d.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadPrevious {
			_ = d.SetSetting("intercept_enabled_tools", previous)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`)
		}
	})

	i := New(d)
	want := []string{"fixture_echo", "fixture_write"}
	if err := i.SetEnabledTools(want); err != nil {
		t.Fatal(err)
	}
	got, err := i.GetEnabledTools()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("persisted tools: %v %v", got, err)
	}
	if !i.IsToolEnabled("fixture_echo") || i.IsToolEnabled("not_listed") {
		t.Fatal("cache was not invalidated after the update")
	}
	if err := i.SetEnabledTools([]string{"fixture_echo"}); err != nil {
		t.Fatal(err)
	}
	if i.IsToolEnabled("fixture_write") {
		t.Fatal("removed tool still enabled from a stale cache")
	}
}
