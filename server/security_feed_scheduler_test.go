package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"antifox/db"
)

func TestScheduledFeedPullsAndCursor(t *testing.T) {
	f := newRBACAuditFixture(t)
	const token = "scheduled-feed-token"
	var body atomic.Value
	body.Store("198.51.100.60\nscheduled-fixture.example\n")
	var requests atomic.Int32
	var failing atomic.Bool
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		requests.Add(1)
		if failing.Load() {
			http.Error(w, "fixture failure", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer feed.Close()
	name := "feed-sched-" + f.suffix
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_indicators WHERE source_id IN
			(SELECT id FROM sec_sources WHERE name=$1)`, name)
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_decisions WHERE source_id IN
			(SELECT id FROM sec_sources WHERE name=$1)`, name)
		_, _ = f.m.pg.Exec(`DELETE FROM sec_sources WHERE name=$1`, name)
		_, _ = f.m.pg.Exec(`DELETE FROM audit_logs WHERE actor='system' AND category='security'`)
	})
	rec := f.send(http.MethodPost, "/api/v1/security/intel/sources", f.adminT,
		fmt.Sprintf(`{"name":%q,"source_type":"http","source_uri":%q,"auth_token":%q}`, name, feed.URL, token))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var source db.SecuritySource
	if err := json.Unmarshal(rec.Body.Bytes(), &source); err != nil {
		t.Fatal(err)
	}
	enabledPath := fmt.Sprintf("/api/v1/security/intel/sources/%d/enabled", source.ID)
	if rec := f.send(http.MethodPut, enabledPath, f.viewT, `{"enabled":true}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer enable: %d", rec.Code)
	}
	if rec := f.send(http.MethodPut, enabledPath, f.adminT, `{"enabled":true}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body)
	}
	run := func() (pulled, failed int) {
		t.Helper()
		rec := f.send(http.MethodPost, "/api/v1/security/intel/scheduler/run", f.adminT, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("scheduler run: %d %s", rec.Code, rec.Body)
		}
		var counts struct{ Pulled, Failed int }
		if err := json.Unmarshal(rec.Body.Bytes(), &counts); err != nil {
			t.Fatal(err)
		}
		return counts.Pulled, counts.Failed
	}
	forceDue := func() {
		if _, err := f.m.pg.Exec(`UPDATE sec_sources SET last_pull_at=now()-interval '10 minutes' WHERE id=$1`, source.ID); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (status, cursor string, failures int) {
		t.Helper()
		if err := f.m.pg.QueryRow(`SELECT last_status,cursor,consecutive_failures FROM sec_sources WHERE id=$1`,
			source.ID).Scan(&status, &cursor, &failures); err != nil {
			t.Fatal(err)
		}
		return
	}
	count := func(table string) int {
		t.Helper()
		var n int
		if err := f.m.pg.QueryRow(`SELECT count(*) FROM `+table+` WHERE source_id=$1`, source.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if pulled, failed := run(); pulled != 1 || failed != 0 {
		t.Fatalf("first pass: pulled=%d failed=%d", pulled, failed)
	}
	if requests.Load() != 1 || count("security_intel_indicators") != 2 || count("security_intel_decisions") != 1 {
		t.Fatalf("first pull: requests=%d indicators=%d decisions=%d",
			requests.Load(), count("security_intel_indicators"), count("security_intel_decisions"))
	}
	status, cursor, _ := state()
	if status != "success" || cursor == "" {
		t.Fatalf("first state: %q %q", status, cursor)
	}
	// A fresh pull is not due.
	if pulled, _ := run(); pulled != 0 || requests.Load() != 1 {
		t.Fatalf("pass before interval: pulled=%d requests=%d", pulled, requests.Load())
	}
	// Same body: cursor records unchanged without another decision.
	forceDue()
	if pulled, failed := run(); pulled != 1 || failed != 0 {
		t.Fatalf("unchanged pass: pulled=%d failed=%d", pulled, failed)
	}
	if status, _, _ := state(); status != "unchanged" || count("security_intel_decisions") != 1 {
		t.Fatalf("unchanged state: %q decisions=%d", status, count("security_intel_decisions"))
	}
	// Changed body: new decision and one additional indicator.
	body.Store("198.51.100.61\n")
	forceDue()
	if pulled, failed := run(); pulled != 1 || failed != 0 {
		t.Fatalf("changed pass: pulled=%d failed=%d", pulled, failed)
	}
	if count("security_intel_indicators") != 3 || count("security_intel_decisions") != 2 {
		t.Fatalf("changed pull: indicators=%d decisions=%d",
			count("security_intel_indicators"), count("security_intel_decisions"))
	}
	// Failure is recorded without leaking the credential and without blocking
	// a later successful retry.
	failing.Store(true)
	forceDue()
	if pulled, failed := run(); pulled != 0 || failed != 1 {
		t.Fatalf("failing pass: pulled=%d failed=%d", pulled, failed)
	}
	status, _, failures := state()
	if status != "failed" || failures != 1 {
		t.Fatalf("failure state: %q failures=%d", status, failures)
	}
	if rec := f.send(http.MethodGet, "/api/v1/security/intel/sources", f.adminT, ""); rec.Code != http.StatusOK ||
		strings.Contains(rec.Body.String(), token) || !strings.Contains(rec.Body.String(), `"last_status":"failed"`) {
		t.Fatalf("source list: %d %s", rec.Code, rec.Body)
	}
	failing.Store(false)
	// Disabled sources are never due.
	if rec := f.send(http.MethodPut, enabledPath, f.adminT, `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	forceDue()
	before := requests.Load()
	if pulled, _ := run(); pulled != 0 || requests.Load() != before {
		t.Fatalf("disabled source pulled=%d requests=%d->%d", pulled, before, requests.Load())
	}
}
