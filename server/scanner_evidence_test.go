package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"antifox/db"
)

// scannerTestDSN resolves the database for this test. Either the explicit
// ANTIFOX_SCANNER_TEST_DSN opt-in or ANTIFOX_PG_DSN (CI uses antifox_test) is
// accepted only when the database name itself ends in _test. The explicit
// variable confers no exemption: a live database named without the suffix is
// refused, and a DSN merely containing "test" in host/user/password never
// qualifies.
func scannerTestDSN() string {
	// Naming alone is not consent: the operator must also set
	// ANTIFOX_SCANNER_TEST_ALLOW=1 (CI does). Both conditions are required.
	if os.Getenv("ANTIFOX_SCANNER_TEST_ALLOW") != "1" {
		return ""
	}
	dsn := os.Getenv("ANTIFOX_SCANNER_TEST_DSN")
	if dsn == "" {
		dsn = os.Getenv("ANTIFOX_PG_DSN")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return ""
	}
	if name := strings.TrimPrefix(u.Path, "/"); strings.HasSuffix(name, "_test") {
		return dsn
	}
	return ""
}

func TestScannerEvidenceHTTP(t *testing.T) {
	dsn := scannerTestDSN()
	if dsn == "" {
		t.Skip("set ANTIFOX_SCANNER_TEST_DSN, or ANTIFOX_PG_DSN naming a *_test database")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.BootstrapRBAC(""); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("fixture-only-signing-key-not-for-live-use")}
	handler := s.Handler()
	// Unique usernames per run: CI runs the suite twice (normal + race) against
	// the same disposable database, so fixed names would collide on the 2nd pass.
	suffixBytes := make([]byte, 6)
	if _, err := rand.Read(suffixBytes); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(suffixBytes)
	newToken := func(base, role string) (string, string) {
		t.Helper()
		name := fmt.Sprintf("%s-%s", base, suffix)
		user, err := pg.CreateRBACUser(name, name, "unused fixture password hash", true, []string{role})
		if err != nil {
			t.Fatal(err)
		}
		token, err := signJWTTTL(s.jwtKey, user.ID, name, user.TokenVersion, 0)
		if err != nil {
			t.Fatal(err)
		}
		return user.ID, token
	}
	_, admin := newToken("scanner-fixture-admin", db.RBACRoleAdmin)
	reviewerID, reviewer := newToken("scanner-fixture-operator", db.RBACRoleOperator)
	viewerID, viewer := newToken("scanner-fixture-viewer", db.RBACRoleViewer)
	newTask := func(name string) string {
		t.Helper()
		row, err := pg.CreateTask(name, name, "Review inert scanner evidence", "", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		return "/api/tasks/" + i64s(row.ID)
	}
	own, peer := newTask("scanner fixture A"), newTask("scanner fixture B")
	request := func(method, path, token, body string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned %d, expected %d: %s", method, path, w.Code, status, w.Body.String())
		}
		return w.Body.String()
	}
	const evidence = "/scanner-evidence"
	const nuclei = `{"template-id":"fixture","matched-at":"https://example.invalid","request":"inert request text","fixture":"<script>inert</script>"}`
	const httpx = `{"url":"https://example.invalid","port":"443","status_code":200}`
	request("GET", own+evidence, "", "", http.StatusUnauthorized)
	request("GET", own+evidence, reviewer, "", http.StatusNotFound)
	request("PUT", own+"/scanner-reviewers/"+reviewerID, reviewer, `{"granted":true}`, http.StatusForbidden)
	request("PUT", own+"/scanner-reviewers/"+reviewerID, admin, `{"granted":true}`, http.StatusNoContent)
	request("PUT", own+"/scanner-reviewers/"+viewerID, admin, `{"granted":true}`, http.StatusNoContent)
	request("GET", own+evidence, viewer, "", http.StatusOK)
	request("POST", own+evidence+"?tool=httpx&run=1", viewer, httpx, http.StatusForbidden)
	request("GET", peer+evidence, reviewer, "", http.StatusNotFound)
	request("POST", peer+evidence+"?tool=httpx&run=1", reviewer, httpx, http.StatusNotFound)
	t.Log("anonymous denied; self-grant denied; read-only grant cannot import; peer task read/import denied")

	for _, tc := range []struct {
		query, body string
		inserted    string
	}{
		{"tool=nuclei&run=1&version=fixture&revision=fixture-rev", nuclei, `"inserted":1`},
		{"tool=nuclei&run=1", nuclei, `"inserted":0`},
		{"tool=nuclei&run=2", nuclei, `"inserted":1`},
		{"tool=httpx&run=2", httpx, `"inserted":1`},
	} {
		if result := request("POST", own+evidence+"?"+tc.query, reviewer, tc.body, http.StatusOK); !strings.Contains(result, tc.inserted) {
			t.Fatalf("unexpected import result: %s", result)
		}
	}
	// Canonical dedup: same record, keys reordered and respaced, same run.
	reformatted := `{ "matched-at" : "https://example.invalid" , "fixture" : "<script>inert</script>" , "template-id" : "fixture" , "request" : "inert request text" }`
	if result := request("POST", own+evidence+"?tool=nuclei&run=1", reviewer, reformatted, http.StatusOK); !strings.Contains(result, `"inserted":0`) {
		t.Fatalf("reformatted duplicate was not deduped: %s", result)
	}
	// Page-size parameter: limit=2 returns at most 2 rows plus a cursor.
	var limited struct {
		Items []scannerObservation
		Next  string
	}
	if err := json.Unmarshal([]byte(request("GET", own+evidence+"?limit=2", reviewer, "", http.StatusOK)), &limited); err != nil {
		t.Fatal(err)
	}
	if len(limited.Items) != 2 || limited.Next == "" || limited.Next != limited.Items[1].ID {
		t.Fatalf("limit=2 page wrong: %d items next=%q", len(limited.Items), limited.Next)
	}
	request("GET", own+evidence+"?limit=0", reviewer, "", http.StatusBadRequest)
	request("GET", own+evidence+"?limit=999", reviewer, "", http.StatusBadRequest)
	request("POST", own+evidence+"?tool=httpx&run=3", reviewer, httpx+"\nnot json", http.StatusBadRequest)
	request("POST", own+evidence+"?tool=httpx&run=4", reviewer, strings.Repeat(" ", scannerEvidenceLimit+1), http.StatusRequestEntityTooLarge)
	var page struct{ Items []scannerObservation }
	if err := json.Unmarshal([]byte(request("GET", own+evidence, reviewer, "", http.StatusOK)), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 3 || page.Items[0].Tool != "httpx" || page.Items[1].GroupID != page.Items[2].GroupID ||
		page.Items[2].Revision != "fixture-rev" || page.Items[2].Version != "fixture" {
		t.Fatalf("unexpected page: %+v", page)
	}
	record := evidence + "/" + page.Items[1].ID
	var original struct{ Raw string }
	if err := json.Unmarshal([]byte(request("GET", own+record, reviewer, "", http.StatusOK)), &original); err != nil || original.Raw != nuclei {
		t.Fatalf("original not preserved: %+v %v", original, err)
	}
	request("GET", peer+record, admin, "", http.StatusNotFound)
	for _, input := range []struct{ tool, body, target string }{
		{"nuclei-templates", `{"id":"fixture-template"}`, "fixture-template"},
		{"subfinder", `{"host":"asset.example.invalid"}`, "asset.example.invalid"},
		{"katana", `{"request":{"endpoint":"https://example.invalid/docs","method":"GET"}}`, "https://example.invalid/docs"},
		{"naabu", `{"ip":"2001:db8::1","port":443,"protocol":"tcp"}`, "[2001:db8::1]:443"},
		{"cvemap", "[\n  {\"cve_id\":\"CVE-2000-0001\"}\n]", "CVE-2000-0001"},
	} {
		result := request("POST", own+evidence+"?tool="+input.tool+"&run=4", reviewer, input.body, http.StatusOK)
		if !strings.Contains(result, `"inserted":1`) {
			t.Fatalf("%s was not saved: %s", input.tool, result)
		}
		result = request("GET", own+evidence, reviewer, "", http.StatusOK)
		if !strings.Contains(result, input.target) {
			t.Fatalf("%s missing normalized label %q", input.tool, input.target)
		}
	}
	request("POST", own+evidence+"?tool=naabu&run=4", reviewer, `{"ip":"192.0.2.1","port":70000}`, http.StatusBadRequest)
	request("POST", own+evidence+"?tool=nuclei-templates&run=4", reviewer, "id: fixture-template", http.StatusBadRequest)
	request("POST", own+evidence+"?tool=nuclei-templates&run=4", reviewer, `{"id":"fixture-template","path":"../escape"}`, http.StatusBadRequest)
	if result := request("POST", own+evidence+"?tool=nuclei-templates&run=4", reviewer, `{"id":"fixture-template","path":"templates/fixture.yaml"}`, http.StatusOK); !strings.Contains(result, `"inserted":1`) {
		t.Fatalf("valid template manifest path was not saved: %s", result)
	}
	t.Log("all seven saved evidence sources imported; invalid port and YAML rejected")

	// Upgrade regression: a row imported before canonical dedup (digest =
	// hash of the raw bytes, respaced JSON) must still dedupe — both an
	// identical retry and a reformatted retry, in the same run.
	legacyTaskID, err := strconv.ParseInt(strings.TrimPrefix(own, "/api/tasks/"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	const legacyRaw = `{ "url" : "https://example.invalid/legacy" , "port" : "443" }`
	if _, err := pg.Exec(`
		INSERT INTO task_scan_observations(task_id,run,tool,version,revision,target,template,group_id,digest,raw)
		VALUES ($1,'legacy','httpx','','','https://example.invalid/legacy','','legacy-fixture',$2,$3)`,
		legacyTaskID, scannerHash([]byte(legacyRaw)), legacyRaw); err != nil {
		t.Fatal(err)
	}
	for _, retry := range []string{
		legacyRaw, // identical bytes
		`{"port":"443","url":"https://example.invalid/legacy"}`, // reformatted, same run
	} {
		if result := request("POST", own+evidence+"?tool=httpx&run=legacy", reviewer, retry, http.StatusOK); !strings.Contains(result, `"inserted":0`) {
			t.Fatalf("pre-upgrade row was duplicated on retry: %s", result)
		}
	}
	t.Log("legacy (pre-canonical) rows dedupe on identical and reformatted retries")

	// Numeric precision regression: numbers dedupe by literal text, so
	// values that float64 or jsonb numeric equality would conflate
	// (9007199254740992.0/…93.0, 1e999/1e9999, 1.0/1.00) stay distinct,
	// while an exact retry of each still dedupes. Matches the CLI.
	for _, tc := range []struct {
		body     string
		inserted string
	}{
		{`{"cve_id":"CVE-PRECISION","n":9007199254740992.0}`, `"inserted":1`},
		{`{"cve_id":"CVE-PRECISION","n":9007199254740993.0}`, `"inserted":1`},
		{`{"cve_id":"CVE-PRECISION","n":9007199254740993.0}`, `"inserted":0`},
		{`{"cve_id":"CVE-PRECISION","n":1e999}`, `"inserted":1`},
		{`{"cve_id":"CVE-PRECISION","n":1e9999}`, `"inserted":1`},
		{`{"cve_id":"CVE-PRECISION","n":1e9999}`, `"inserted":0`},
		{`{"cve_id":"CVE-PRECISION","n":1.0}`, `"inserted":1`},
		{`{"cve_id":"CVE-PRECISION","n":1.00}`, `"inserted":1`},
		{`{"cve_id":"CVE-PRECISION","n":1.00}`, `"inserted":0`},
		{`{"cve_id":"CVE-PRECISION","n":1.0}`, `"inserted":0`},
	} {
		if result := request("POST", own+evidence+"?tool=cvemap&run=precision", reviewer, tc.body, http.StatusOK); !strings.Contains(result, tc.inserted) {
			t.Fatalf("precision record %s: unexpected import result: %s", tc.body, result)
		}
	}
	t.Log("numeric literals dedupe by exact text (992/993, 1e999/1e9999, 1.0/1.00)")

	// Naabu numeric parity: extra numeric fields dedupe by literal text,
	// and non-integer port literals are rejected like the CLI.
	for _, tc := range []struct {
		body     string
		inserted string
		status   int
	}{
		{`{"ip":"192.0.2.1","port":443,"n":9007199254740992.0}`, `"inserted":1`, http.StatusOK},
		{`{"ip":"192.0.2.1","port":443,"n":9007199254740993.0}`, `"inserted":1`, http.StatusOK},
		{`{"ip":"192.0.2.1","port":443,"n":9007199254740993.0}`, `"inserted":0`, http.StatusOK},
		{`{"ip":"192.0.2.1","port":443.0}`, "", http.StatusBadRequest},
		{`{"ip":"192.0.2.1","port":1e2}`, "", http.StatusBadRequest},
	} {
		result := request("POST", own+evidence+"?tool=naabu&run=precision", reviewer, tc.body, tc.status)
		if tc.inserted != "" && !strings.Contains(result, tc.inserted) {
			t.Fatalf("naabu record %s: unexpected import result: %s", tc.body, result)
		}
	}
	t.Log("naabu numeric precision + non-integer port rejection verified")

	// Parallel precision imports: concurrent identical batches must insert
	// each distinct literal exactly once (per-task lock serializes).
	{
		const workers = 4
		type outcome struct {
			status   int
			inserted int
		}
		outcomes := make(chan outcome, workers)
		var wg sync.WaitGroup
		batch := "{\"cve_id\":\"CVE-PARALLEL\",\"n\":9007199254740992.0}\n{\"cve_id\":\"CVE-PARALLEL\",\"n\":9007199254740993.0}\n"
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := httptest.NewRequest("POST", own+evidence+"?tool=cvemap&run=parallel", strings.NewReader(batch))
				r.Header.Set("Authorization", "Bearer "+reviewer)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				var parsed struct {
					Inserted int `json:"inserted"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &parsed)
				outcomes <- outcome{status: w.Code, inserted: parsed.Inserted}
			}()
		}
		wg.Wait()
		close(outcomes)
		totalInserted := 0
		for o := range outcomes {
			if o.status != http.StatusOK {
				t.Fatalf("parallel import returned HTTP %d", o.status)
			}
			totalInserted += o.inserted
		}
		if totalInserted != 2 {
			t.Fatalf("parallel imports inserted %d records total, want exactly 2 distinct literals", totalInserted)
		}
		t.Log("parallel precision imports inserted each distinct literal exactly once")
	}

	// Pagination regression: cursor paging must walk numeric IDs descending
	// with no repeats and no gaps (the text-ordered variant broke at id 100).
	var batch strings.Builder
	for i := 1; i <= 55; i++ {
		fmt.Fprintf(&batch, "{\"url\":\"https://example.invalid/page-%d\"}\n", i)
	}
	request("POST", own+evidence+"?tool=httpx&run=pages", reviewer, batch.String(), http.StatusOK)
	fetchPage := func(cursor string) ([]scannerObservation, string) {
		var p struct {
			Items []scannerObservation
			Next  string
		}
		if err := json.Unmarshal([]byte(request("GET", own+evidence+"?before="+cursor, reviewer, "", http.StatusOK)), &p); err != nil {
			t.Fatal(err)
		}
		return p.Items, p.Next
	}
	walkAll := func() []string {
		var ids []string
		for cursor := ""; ; {
			items, next := fetchPage(cursor)
			for _, item := range items {
				ids = append(ids, item.ID)
			}
			if next == "" {
				return ids
			}
			cursor = next
		}
	}
	assertDescending := func(ids []string) {
		for i := 1; i < len(ids); i++ {
			prev, _ := strconv.ParseInt(ids[i-1], 10, 64)
			cur, _ := strconv.ParseInt(ids[i], 10, 64)
			if cur >= prev {
				t.Fatalf("pagination not strictly descending numeric: %s then %s", ids[i-1], ids[i])
			}
		}
	}
	// Snapshot the exact expected sequence, then re-walk inserting a new
	// record between page 1 and page 2. The in-flight walk must finish with
	// precisely the snapshotted IDs; the new record appears only in a fresh walk.
	expected := walkAll()
	assertDescending(expected)
	if len(expected) < 55 {
		t.Fatalf("snapshot has %d rows, want at least the 55-row batch", len(expected))
	}
	first, next := fetchPage("")
	if len(first) != 50 || next == "" {
		t.Fatalf("first page = %d rows, next=%q; want 50 rows with cursor", len(first), next)
	}
	got := make([]string, 0, len(expected))
	for _, item := range first {
		got = append(got, item.ID)
	}
	request("POST", own+evidence+"?tool=httpx&run=pages2", reviewer, `{"url":"https://example.invalid/page-new"}`, http.StatusOK)
	for cursor := next; cursor != ""; {
		items, nxt := fetchPage(cursor)
		for _, item := range items {
			got = append(got, item.ID)
		}
		cursor = nxt
	}
	if len(got) != len(expected) {
		t.Fatalf("insert-during-paging walk = %d rows, want %d", len(got), len(expected))
	}
	for i := range expected {
		if got[i] != expected[i] {
			t.Fatalf("insert-during-paging walk diverged at %d: got %s, want %s", i, got[i], expected[i])
		}
	}
	fresh, _ := fetchPage("")
	if len(fresh) == 0 || fresh[0].Target != "https://example.invalid/page-new" {
		t.Fatalf("fresh walk does not start with the newly inserted record")
	}
	t.Logf("pagination exact-match: %d rows, insert-between-pages isolated to fresh walks", len(expected))
	request("PUT", own+"/scanner-reviewers/"+reviewerID, admin, `{"granted":false}`, http.StatusNoContent)
	request("GET", own+record, reviewer, "", http.StatusNotFound)
	t.Log("duplicate skipped; later run retained; malformed batch rolled back; original preserved; wrong-task record and revoked access denied")
}
