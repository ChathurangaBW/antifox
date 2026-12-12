package tool

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureResultPage = `<a class="result__a" href="https://example.com/">Fixture</a>` +
	`<div class="result__snippet">Snippet</div>`

func TestDuckDuckGoHTTP202IsNotSearchSuccess(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusAccepted)
		// A result-like link must not turn an unsuccessful response into a hit.
		io.WriteString(w, `<a class="result__a" href="https://example.invalid/">Fixture</a>`)
	}))
	defer server.Close()

	provider := ddgsProvider{client: server.Client(), endpoint: server.URL, attempts: 2, backoff: time.Millisecond}
	results, err := provider.Search(t.Context(), "fixture", 1)
	if err == nil || !strings.Contains(err.Error(), "HTTP 202") || !strings.Contains(err.Error(), "rate-limit") {
		t.Fatalf("expected an HTTP 202 rate-limit error, got %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("unexpected search results on HTTP 202: %d", len(results))
	}
	if requests.Load() != 2 {
		t.Fatalf("expected one retry after HTTP 202, got %d request(s)", requests.Load())
	}
}

func TestDuckDuckGoRetriesRateLimit(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		io.WriteString(w, fixtureResultPage)
	}))
	defer server.Close()

	provider := ddgsProvider{client: server.Client(), endpoint: server.URL, attempts: 2, backoff: time.Millisecond}
	results, err := provider.Search(t.Context(), "fixture", 1)
	if err != nil || len(results) != 1 || requests.Load() != 2 {
		t.Fatalf("results=%d requests=%d err=%v", len(results), requests.Load(), err)
	}
}

func TestDuckDuckGoDoesNotRetryOtherErrors(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	provider := ddgsProvider{client: server.Client(), endpoint: server.URL, attempts: 3, backoff: time.Millisecond}
	_, err := provider.Search(t.Context(), "fixture", 1)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || requests.Load() != 1 {
		t.Fatalf("requests=%d err=%v", requests.Load(), err)
	}
}

func TestSearXNGSearch(t *testing.T) {
	var gotPath, gotQuery, gotFormat string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery, gotFormat = r.URL.Path, r.URL.Query().Get("q"), r.URL.Query().Get("format")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"results":[{"title":"One","url":"https://one.example/","content":"First"},{"title":"Two","url":"https://two.example/","content":"Second"}]}`)
	}))
	defer server.Close()

	provider, err := newSearchProvider(WebSearchConfig{Backend: "searxng", SearxngURL: server.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	results, err := provider.Search(t.Context(), "fixture query", 1)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/search" || gotQuery != "fixture query" || gotFormat != "json" {
		t.Fatalf("path=%q q=%q format=%q", gotPath, gotQuery, gotFormat)
	}
	if len(results) != 1 || results[0].Title != "One" || results[0].URL != "https://one.example/" || results[0].Position != 1 {
		t.Fatalf("unexpected results: %+v", results)
	}
}

func TestSearXNGRequiresURL(t *testing.T) {
	if _, err := newSearchProvider(WebSearchConfig{Backend: "searxng"}); err == nil || !strings.Contains(err.Error(), "SearXNG instance URL") {
		t.Fatalf("expected a missing-URL error, got %v", err)
	}
}

func TestSearXNGFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	provider, err := newSearchProvider(WebSearchConfig{Backend: "searxng", SearxngURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Search(t.Context(), "fixture", 1); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("expected an HTTP 502 error, got %v", err)
	}
}
