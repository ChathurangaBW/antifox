package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"antifox/db"
)

func TestScannerEvidenceHTTP(t *testing.T) {
	dsn := os.Getenv("ANTIFOX_SCANNER_TEST_DSN")
	if dsn == "" {
		// CI sets ANTIFOX_PG_DSN to a disposable antifox_test database; accept it
		// only when the database name clearly looks disposable, never a live DB.
		if pgdsn := os.Getenv("ANTIFOX_PG_DSN"); strings.Contains(pgdsn, "test") {
			dsn = pgdsn
		}
	}
	if dsn == "" {
		t.Skip("set ANTIFOX_SCANNER_TEST_DSN (or a disposable ANTIFOX_PG_DSN) for this test")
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
	t.Log("all seven saved evidence sources imported; invalid port and YAML rejected")
	request("PUT", own+"/scanner-reviewers/"+reviewerID, admin, `{"granted":false}`, http.StatusNoContent)
	request("GET", own+record, reviewer, "", http.StatusNotFound)
	t.Log("duplicate skipped; later run retained; malformed batch rolled back; original preserved; wrong-task record and revoked access denied")
}
