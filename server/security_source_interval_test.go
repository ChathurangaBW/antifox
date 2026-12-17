package server

import (
	"fmt"
	"net/http"
	"testing"

	"antifox/db"
)

func TestPerSourceFeedCadencePersistsAndEnforcesRBAC(t *testing.T) {
	f := newRBACAuditFixture(t)
	newSource := func(label string) *db.SecuritySource {
		t.Helper()
		source, err := f.m.pg.CreateSecuritySource(label+"-"+f.suffix, "http",
			"https://example.invalid/fixture", "", "", f.admin.ID, f.admin.Username)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, source.ID) })
		return source
	}
	fast, slow := newSource("cadence-fast"), newSource("cadence-slow")
	if fast.PollIntervalSeconds != 300 || slow.PollIntervalSeconds != 300 || fast.Enabled || slow.Enabled {
		t.Fatalf("old default/disabled state changed: fast=%+v slow=%+v", fast, slow)
	}
	path := fmt.Sprintf("/api/v1/security/intel/sources/%d/interval", slow.ID)
	for _, tc := range []struct {
		token string
		body  string
		want  int
	}{
		{"", `{"poll_interval_seconds":1800}`, http.StatusUnauthorized},
		{f.viewT, `{"poll_interval_seconds":1800}`, http.StatusForbidden},
		{f.adminT, `{}`, http.StatusBadRequest},
		{f.adminT, `{"poll_interval_seconds":299}`, http.StatusBadRequest},
		{f.adminT, `{"poll_interval_seconds":86401}`, http.StatusBadRequest},
		{f.adminT, `{"poll_interval_seconds":300.1}`, http.StatusBadRequest},
	} {
		if rec := f.send(http.MethodPut, path, tc.token, tc.body); rec.Code != tc.want {
			t.Fatalf("interval %s: HTTP %d, want %d: %s", tc.body, rec.Code, tc.want, rec.Body)
		}
	}
	if rec := f.send(http.MethodPut, path, f.adminT, `{"poll_interval_seconds":1800}`); rec.Code != http.StatusOK {
		t.Fatalf("set interval: %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(http.MethodPut, "/api/v1/security/intel/sources/999999999/interval",
		f.adminT, `{"poll_interval_seconds":300}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown source: %d", rec.Code)
	}
	if _, err := f.m.pg.SetSecuritySourceEnabled(fast.ID, true, f.admin.ID, f.admin.Username); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.SetSecuritySourceEnabled(slow.ID, true, f.admin.ID, f.admin.Username); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(`UPDATE sec_sources SET last_pull_at=now()-interval '10 minutes'
		WHERE id IN ($1,$2)`, fast.ID, slow.ID); err != nil {
		t.Fatal(err)
	}
	due := func() map[int64]bool {
		t.Helper()
		sources, err := f.m.pg.ListDueSecuritySources(50)
		if err != nil {
			t.Fatal(err)
		}
		ids := make(map[int64]bool)
		for _, source := range sources {
			ids[source.ID] = true
		}
		return ids
	}
	if ids := due(); !ids[fast.ID] || ids[slow.ID] {
		t.Fatalf("one global interval still controls due sources: %v", ids)
	}
	if _, err := f.m.pg.Exec(`UPDATE sec_sources SET last_pull_at=now()-interval '31 minutes'
		WHERE id=$1`, slow.ID); err != nil {
		t.Fatal(err)
	}
	if ids := due(); !ids[fast.ID] || !ids[slow.ID] {
		t.Fatalf("longer source interval never became due: %v", ids)
	}
	// Five failures back off short cadences to one hour, but must never make
	// an interval longer than one hour due ahead of its operator setting.
	if _, err := f.m.pg.SetSecuritySourceInterval(slow.ID, 7200, f.admin.ID, f.admin.Username); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(`UPDATE sec_sources SET consecutive_failures=5,
		last_pull_at=now()-interval '70 minutes' WHERE id IN ($1,$2)`, fast.ID, slow.ID); err != nil {
		t.Fatal(err)
	}
	if ids := due(); !ids[fast.ID] || ids[slow.ID] {
		t.Fatalf("failure backoff shortened configured cadence: %v", ids)
	}
	if _, err := f.m.pg.SetSecuritySourceEnabled(fast.ID, false, f.admin.ID, f.admin.Username); err != nil {
		t.Fatal(err)
	}
	if ids := due(); ids[fast.ID] {
		t.Fatalf("disabled source was scheduled: %v", ids)
	}
	list, err := f.m.pg.ListSecuritySources()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range list {
		if source.ID == slow.ID && source.PollIntervalSeconds != 7200 {
			t.Fatalf("source cadence lost on read: %+v", source)
		}
	}
	// Opening the same disposable database reruns the additive schema; the
	// migration must preserve an operator's customized interval.
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	list, err = reopened.ListSecuritySources()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, source := range list {
		if source.ID == slow.ID {
			found = true
			if source.PollIntervalSeconds != 7200 {
				t.Fatalf("schema re-open reset operator's cadence: %+v", source)
			}
		}
	}
	if !found {
		t.Fatal("source missing after schema re-open")
	}
	var audit int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='source_interval_set'
		AND detail->>'source_id'=$1`, fmt.Sprint(slow.ID)).Scan(&audit); err != nil || audit != 2 {
		t.Fatalf("interval mutations not audited: %d %v", audit, err)
	}
}
