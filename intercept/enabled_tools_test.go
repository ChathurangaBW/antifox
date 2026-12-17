package intercept

import (
	"context"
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

func TestContextCarriesConversationAndTaskMetadata(t *testing.T) {
	ctx := context.Background()
	if got := ConvIDFromContext(ctx); got != 0 {
		t.Fatalf("absent conversation id: %d", got)
	}
	if id, agent := taskInfoFromCtx(ctx); id != "" || agent != "" {
		t.Fatalf("absent task info: %q %q", id, agent)
	}
	ctx = WithConvID(ctx, 42)
	if got := ConvIDFromContext(ctx); got != 42 {
		t.Fatalf("conversation id: %d", got)
	}
	var emitted db.Activity
	ctx = WithTaskContext(ctx, "task-7", "worker", func(a db.Activity) { emitted = a })
	if id, agent := taskInfoFromCtx(ctx); id != "task-7" || agent != "worker" {
		t.Fatalf("task info: %q %q", id, agent)
	}
	if emit, ok := ctx.Value(taskEmitCtxKey).(func(db.Activity)); !ok || emit == nil {
		t.Fatal("emit function missing")
	}
	ctx.Value(taskEmitCtxKey).(func(db.Activity))(db.Activity{Summary: "emitted"})
	if emitted.Summary != "emitted" {
		t.Fatalf("emitted activity: %+v", emitted)
	}
	// A nil emitter must not install a callable value.
	noEmit := WithTaskContext(context.Background(), "t", "a", nil)
	if v := noEmit.Value(taskEmitCtxKey); v != nil {
		t.Fatalf("nil emitter installed: %v", v)
	}
}
