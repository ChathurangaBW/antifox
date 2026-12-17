package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"antifox/db"
)

func TestMISPSyncCursorAndPull(t *testing.T) {
	f := newRBACAuditFixture(t)
	const token = "fixture-misp-sync-token"
	var (
		mu           sync.Mutex
		timestamps   []int64
		hasNew       atomic.Bool
		failing      atomic.Bool
		initialAttrs = `[{"type":"ip-dst","value":"192.0.2.80","timestamp":"1700000000"},{"type":"domain","value":"misp-sync.example","timestamp":"1700000001"}]`
		newAttrs     = `[{"type":"domain","value":"misp-sync-new.example","timestamp":"1700000002"}]`
		emptyAttrs   = `[]`
	)
	mispServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/attributes/restSearch" {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if failing.Load() {
			http.Error(w, "fixture failure", http.StatusInternalServerError)
			return
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		attrs := initialAttrs
		if raw, ok := request["timestamp"]; ok {
			mu.Lock()
			timestamps = append(timestamps, int64(raw.(float64)))
			mu.Unlock()
			attrs = emptyAttrs
			if hasNew.Load() {
				attrs = newAttrs
			}
		}
		_, _ = w.Write([]byte(`{"response":{"Attribute":` + attrs + `}}`))
	}))
	defer mispServer.Close()
	name := "misp-sync-" + f.suffix
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_indicators WHERE source_id IN
			(SELECT id FROM sec_sources WHERE name=$1)`, name)
		_, _ = f.m.pg.Exec(`DELETE FROM security_intel_decisions WHERE source_id IN
			(SELECT id FROM sec_sources WHERE name=$1)`, name)
		_, _ = f.m.pg.Exec(`DELETE FROM sec_sources WHERE name=$1`, name)
		_, _ = f.m.pg.Exec(`DELETE FROM audit_logs WHERE actor='system' AND category='security'`)
	})
	rec := f.send(http.MethodPost, "/api/v1/security/intel/sources", f.adminT,
		fmt.Sprintf(`{"name":%q,"source_type":"misp","source_uri":%q,"auth_token":%q}`, name, mispServer.URL, token))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var source db.SecuritySource
	if err := json.Unmarshal(rec.Body.Bytes(), &source); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(http.MethodPut, fmt.Sprintf("/api/v1/security/intel/sources/%d/enabled", source.ID), f.adminT, `{"enabled":true}`); rec.Code != http.StatusOK {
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
	if count("security_intel_indicators") != 2 {
		t.Fatalf("initial indicators: %d", count("security_intel_indicators"))
	}
	var cursor string
	if err := f.m.pg.QueryRow(`SELECT cursor FROM sec_sources WHERE id=$1`, source.ID).Scan(&cursor); err != nil || cursor == "" {
		t.Fatalf("cursor: %q %v", cursor, err)
	}
	forceDue()
	if pulled, failed := run(); pulled != 1 || failed != 0 {
		t.Fatalf("unchanged pass: pulled=%d failed=%d", pulled, failed)
	}
	if count("security_intel_decisions") != 1 {
		t.Fatalf("unchanged pass created a decision: %d", count("security_intel_decisions"))
	}
	mu.Lock()
	if len(timestamps) != 1 {
		mu.Unlock()
		t.Fatalf("timestamp filter count: %d", len(timestamps))
	}
	cursorUnix, err := time.Parse(time.RFC3339, cursor)
	if err != nil || timestamps[0] != cursorUnix.Unix() {
		mu.Unlock()
		t.Fatalf("timestamp filter %d, cursor %d (%v)", timestamps[0], cursorUnix.Unix(), err)
	}
	mu.Unlock()
	hasNew.Store(true)
	forceDue()
	if pulled, failed := run(); pulled != 1 || failed != 0 {
		t.Fatalf("new-data pass: pulled=%d failed=%d", pulled, failed)
	}
	if count("security_intel_indicators") != 3 || count("security_intel_decisions") != 2 {
		t.Fatalf("new data: indicators=%d decisions=%d", count("security_intel_indicators"), count("security_intel_decisions"))
	}
	failing.Store(true)
	forceDue()
	if pulled, failed := run(); pulled != 0 || failed != 1 {
		t.Fatalf("failure pass: pulled=%d failed=%d", pulled, failed)
	}
	var status, lastErr string
	if err := f.m.pg.QueryRow(`SELECT last_status,last_error FROM sec_sources WHERE id=$1`, source.ID).Scan(&status, &lastErr); err != nil ||
		status != "failed" || lastErr == "" || strings.Contains(lastErr, token) {
		t.Fatalf("failure state: %q %q %v", status, lastErr, err)
	}
	failing.Store(false)
	// A manual pull always fetches fully (no cursor filter).
	mu.Lock()
	timestamps = nil
	mu.Unlock()
	if rec := f.send(http.MethodPost, fmt.Sprintf("/api/v1/security/intel/sources/%d/pull", source.ID), f.adminT, ""); rec.Code != http.StatusCreated {
		t.Fatalf("manual pull: %d %s", rec.Code, rec.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(timestamps) != 0 {
		t.Fatalf("manual pull sent cursor timestamps: %v", timestamps)
	}
}
