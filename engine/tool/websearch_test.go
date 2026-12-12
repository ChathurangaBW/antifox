package tool

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDuckDuckGoHTTP202IsNotSearchSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusAccepted)
		// A result-like link must not turn an unsuccessful response into a hit.
		io.WriteString(w, `<a class="result__a" href="https://example.invalid/">Fixture</a>`)
	}))
	defer server.Close()

	provider := ddgsProvider{client: server.Client(), endpoint: server.URL}
	results, err := provider.Search(t.Context(), "fixture", 1)
	if err == nil || !strings.Contains(err.Error(), "HTTP 202") || !strings.Contains(err.Error(), "rate-limit") {
		t.Fatalf("expected an HTTP 202 rate-limit error, got %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("unexpected search results on HTTP 202: %d", len(results))
	}
}
