package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSearxngBackendRequiresURL(t *testing.T) {
	m := &Manager{webSearchOn: true, webSearchBackend: "searxng"}
	if m.WebSearchOpts().Enabled {
		t.Fatal("searxng without a URL must stay disabled")
	}
	m.searxngURL = "http://127.0.0.1:8080"
	if !m.WebSearchOpts().Enabled {
		t.Fatal("searxng with a URL should be enabled")
	}
}

func TestSearchPreferencePrivacy(t *testing.T) {
	for _, failed := range []string{settingWebSearchOn, settingWebSearchBackend, settingWebSearchProxy, settingBraveKey, settingTavilyKey, settingSearxngURL} {
		t.Run(failed, func(t *testing.T) {
			m := &Manager{}
			m.loadSearchPreferences(func(key string) (string, bool, error) {
				if key == failed {
					return "", false, errors.New("fixture read error")
				}
				return "", false, nil
			})
			if m.WebSearchOpts().Enabled {
				t.Fatal("unreadable settings allowed external queries")
			}
			w := httptest.NewRecorder()
			(&Server{m: m}).testWebSearch(w, httptest.NewRequest(http.MethodPost, "/", nil))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected blocked test request, got %d", w.Code)
			}
			w = httptest.NewRecorder()
			body := strings.NewReader(`{"workers":-1,"web_search_enabled":true}`)
			(&Server{m: m}).putSettings(w, httptest.NewRequest(http.MethodPut, "/", body))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected rejection before processing mixed update, got %d", w.Code)
			}
		})
	}
}
