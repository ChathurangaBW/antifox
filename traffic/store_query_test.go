package traffic

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// fixtureStore opens a real traffic store and inserts exchanges with matching
// on-disk request/response files. No proxy is started.
func fixtureStore(t *testing.T) *Traffic {
	t.Helper()
	dir := t.TempDir()
	tr, err := Open(dir, ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	rows := []struct {
		id, host, method, path, url, contentType string
		ts, status, respLen                      int
		body                                     string
	}{
		{"a1", "alpha.test", "GET", "/one", "http://alpha.test/one", "text/html", 100, 200, 11, "alpha request"},
		{"a2", "alpha.test", "POST", "/two", "http://alpha.test/two", "application/json", 200, 404, 12, "alpha post"},
		{"b1", "beta.test", "GET", "/three", "http://beta.test/three", "text/plain", 300, 500, 13, "beta request"},
	}
	for _, r := range rows {
		if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, r.id, r.ts, r.host, r.method, r.path, r.url, r.status, r.contentType, 1, r.respLen, r.path); err != nil {
			t.Fatal(err)
		}
		tree := filepath.Join(dir, r.path)
		if err := os.MkdirAll(tree, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, "request.http"), []byte("GET "+r.path+" HTTP/1.1\n\n"+r.body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, "response.http"), []byte("HTTP/1.1 200 OK\n\nresponse-"+r.id), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

func ids(rows []ExchangeMeta) []string {
	out := make([]string, len(rows))
	for i, row := range rows {
		out[i] = row.ID
	}
	return out
}

func TestSearchPagesAndFiltersByHost(t *testing.T) {
	tr := fixtureStore(t)
	all, err := tr.Search("", 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(all); len(got) != 2 || got[0] != "b1" || got[1] != "a2" {
		t.Fatalf("newest-first page: %v", got)
	}
	next, err := tr.Search("", 1, 2)
	if err != nil || len(next) != 1 || next[0].ID != "a1" {
		t.Fatalf("second page: %v %v", ids(next), err)
	}
	alpha, err := tr.Search("alpha.test", 0, 0) // size 0 clamps to the default
	if err != nil || len(alpha) != 2 {
		t.Fatalf("host filter: %v %v", ids(alpha), err)
	}
	for _, row := range alpha {
		if row.Host != "alpha.test" || row.Path == "" || row.URLTemplate == "" {
			t.Fatalf("metadata not scanned: %+v", row)
		}
	}
	if none, err := tr.Search("missing.test", 0, 10); err != nil || len(none) != 0 {
		t.Fatalf("unknown host: %v %v", ids(none), err)
	}
}

func TestPageAppliesMetadataFilters(t *testing.T) {
	tr := fixtureStore(t)
	rows, total, err := tr.Page("", "", "", TrafficFilter{}, 0, 10)
	if err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("unfiltered: %d %d %v", len(rows), total, err)
	}
	rows, total, err = tr.Page("alpha", "post", "", TrafficFilter{}, 0, 10)
	if err != nil || total != 1 || rows[0].ID != "a2" {
		t.Fatalf("host+method: %v %d %v", ids(rows), total, err)
	}
	rows, total, err = tr.Page("", "", "beta", TrafficFilter{}, 0, 10)
	if err != nil || total != 1 || rows[0].ID != "b1" {
		t.Fatalf("text query: %v %d %v", ids(rows), total, err)
	}
	rows, total, err = tr.Page("", "", "", TrafficFilter{Path: "/two", StatusMin: 400, StatusMax: 499, RespMin: 12, RespMax: 12}, 0, 10)
	if err != nil || total != 1 || rows[0].ID != "a2" {
		t.Fatalf("advanced filters: %v %d %v", ids(rows), total, err)
	}
	rows, total, err = tr.Page("", "", "", TrafficFilter{TsMin: 150, TsMax: 250}, 0, 10)
	if err != nil || total != 1 || rows[0].ID != "a2" {
		t.Fatalf("time window: %v %d %v", ids(rows), total, err)
	}
	if rows, total, err = tr.Page("", "", "", TrafficFilter{}, -1, 0); err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("negative page/size clamp: %d %d %v", len(rows), total, err)
	}
}

func TestPageHostsScopesToTaskHosts(t *testing.T) {
	tr := fixtureStore(t)
	if rows, total, err := tr.PageHosts(nil, "", "", TrafficFilter{}, 0, 10); err != nil || rows != nil || total != 0 {
		t.Fatalf("empty host set must match nothing: %v %d %v", ids(rows), total, err)
	}
	rows, total, err := tr.PageHosts([]string{" ALPHA.Test "}, "", "", TrafficFilter{}, 0, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("host set: %v %d %v", ids(rows), total, err)
	}
	rows, total, err = tr.PageHosts([]string{"alpha.test"}, "get", "", TrafficFilter{}, 0, 10)
	if err != nil || total != 1 || rows[0].ID != "a1" {
		t.Fatalf("host set + method: %v %d %v", ids(rows), total, err)
	}
}

func TestStatusCountsGroupsByClass(t *testing.T) {
	tr := fixtureStore(t)
	counts, err := tr.StatusCounts(nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if counts[2] != 1 || counts[4] != 1 || counts[5] != 1 {
		t.Fatalf("all hosts: %v", counts)
	}
	counts, err = tr.StatusCounts([]string{"alpha.test"}, 0, 0)
	if err != nil || counts[2] != 1 || counts[4] != 1 || len(counts) != 2 {
		t.Fatalf("host-scoped: %v %v", counts, err)
	}
	counts, err = tr.StatusCounts(nil, 201, 400)
	if err != nil || counts[5] != 1 || len(counts) != 1 {
		t.Fatalf("time window: %v %v", counts, err)
	}
}

func TestMetaByIDsKeepsRequestedOrder(t *testing.T) {
	tr := fixtureStore(t)
	if rows, err := tr.MetaByIDs(nil); err != nil || rows != nil {
		t.Fatalf("empty ids: %v %v", rows, err)
	}
	rows, err := tr.MetaByIDs([]string{"b1", "missing", "a1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(rows); len(got) != 2 || got[0] != "b1" || got[1] != "a1" {
		t.Fatalf("requested order with unknown id skipped: %v", got)
	}
}

func TestGetReadsStoredExchangePair(t *testing.T) {
	tr := fixtureStore(t)
	req, resp, err := tr.Get("a1")
	if err != nil || req == "" || resp == "" {
		t.Fatalf("stored exchange: %q %q %v", req, resp, err)
	}
	if _, _, err := tr.Get("missing"); err == nil {
		t.Fatal("unknown exchange id must fail")
	}
}

func TestUpstreamConfigurationValidatesScheme(t *testing.T) {
	tr := fixtureStore(t)
	if got := tr.Upstream(); got != "" {
		t.Fatalf("default upstream: %q", got)
	}
	for _, valid := range []string{"http://127.0.0.1:3128", "https://proxy.test:8443", "socks5://127.0.0.1:1080"} {
		if err := tr.SetUpstream(valid); err != nil {
			t.Fatalf("valid upstream %q: %v", valid, err)
		}
		if got := tr.Upstream(); got != valid {
			t.Fatalf("upstream round trip: %q != %q", got, valid)
		}
	}
	if err := tr.SetUpstream("ftp://proxy.test"); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
	if got := tr.Upstream(); got == "" {
		t.Fatal("invalid input must keep the previous upstream")
	}
	if err := tr.SetUpstream("   "); err != nil || tr.Upstream() != "" {
		t.Fatalf("empty resets to direct: %q %v", tr.Upstream(), err)
	}
}

func TestStoreExposesRuntimeHandles(t *testing.T) {
	tr := fixtureStore(t)
	if tr.DB() == nil {
		t.Fatal("DB handle is nil")
	}
	if got, want := tr.CACertPath(), filepath.Join(tr.dir, "_ca", "mitmproxy-ca-cert.pem"); got != want {
		t.Fatalf("CA path: %q != %q", got, want)
	}
	if got := tr.ProxyAddr(); got != "http://127.0.0.1:0" {
		t.Fatalf("proxy address: %q", got)
	}
}

func TestRequestBodySearchUsesTrigramIndex(t *testing.T) {
	tr := fixtureStore(t)
	if !tr.ftsOK {
		t.Skip("sqlite build has no FTS5 trigram support")
	}
	if _, err := tr.db.Exec(`INSERT INTO bodies(id, req, resp) VALUES('a1', 'contains a needle here', ''), ('b1', 'ordinary beta request', '')`); err != nil {
		t.Fatal(err)
	}
	rows, total, err := tr.Page("", "", "", TrafficFilter{Body: "needle"}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].ID != "a1" {
		t.Fatalf("body search: %v %d %v", ids(rows), total, err)
	}
	// Shorter than the trigram minimum: the body condition is not applied.
	if _, total, err := tr.Page("", "", "", TrafficFilter{Body: "ne"}, 0, 10); err != nil || total != 3 {
		t.Fatalf("short keyword must not filter: %d %v", total, err)
	}
	snippets := tr.BodyMatchSnippets([]string{"a1"}, "needle")
	if snippet, ok := snippets["a1"]; !ok || snippet == "" {
		t.Fatalf("expected a highlighted snippet, got %v", snippets)
	}
	if len(tr.BodyMatchSnippets(nil, "needle")) != 0 {
		t.Fatal("empty id set must return no snippets")
	}
}

func TestRequestErrorOnlyFlagsProxyCausedFailures(t *testing.T) {
	tr := fixtureStore(t)
	s := &sink{t: tr}
	flow := func(raw string) *mproxy.Flow {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: u}}
	}
	s.RequestError(flow("https://fixture.test/x"), errors.New("connection refused"))
	if _, ok := tr.pass.Load("fixture.test"); ok {
		t.Fatal("a target-side failure must not enable passthrough")
	}
	s.RequestError(flow("https://fixture.test/x"), errors.New("malformed HTTP response"))
	if _, ok := tr.pass.Load("fixture.test"); !ok {
		t.Fatal("a proxy-caused failure must enable passthrough")
	}
	s.RequestError(nil, errors.New("protocol error"))
	s.RequestError(flow("https://fixture.test/y"), nil)
	if _, ok := tr.pass.Load(""); ok {
		t.Fatal("an empty host must not be stored")
	}
}
