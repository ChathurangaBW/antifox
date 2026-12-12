package server

import (
	"strings"
	"testing"

	"antifox/db"
)

func TestActivityPrivacy(t *testing.T) {
	b := NewBroadcaster()
	ch, unsubscribe := b.Subscribe("fixture")
	defer unsubscribe()
	row := db.Activity{ID: 7, Summary: "token=syntheticValue", Detail: `{"password":"syntheticValue"}`}
	b.Publish("fixture", row)
	select {
	case live := <-ch:
		if live.ID != 7 || live.Detail != "" || live.Summary != `token="[REDACTED]"` {
			t.Fatal("unsafe live event")
		}
		replay := activityDTO(row)
		if replay.Summary != live.Summary || strings.Contains(replay.Detail, "syntheticValue") {
			t.Fatal("unsafe replay")
		}
	default:
		t.Fatal("no live event")
	}
}
