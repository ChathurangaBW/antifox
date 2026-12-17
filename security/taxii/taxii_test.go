package taxii

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func fixtureServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	authorized := func(w http.ResponseWriter, r *http.Request) bool {
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		if r.Header.Get("Accept") != Accept {
			http.Error(w, "bad accept", http.StatusNotAcceptable)
			return false
		}
		return true
	}
	mux.HandleFunc("/api/collections/", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"collections": []any{
			map[string]any{"id": "c1", "title": "One", "can_read": true},
			map[string]any{"id": "", "title": "invalid"},
		}})
	})
	mux.HandleFunc("/api/collections/c1/objects/", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		if r.URL.RawQuery == "next=2" {
			_, _ = w.Write([]byte(`{"more":false,"objects":[{"type":"domain-name","value":"taxii.example"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"more":true,"next":"?next=2","objects":[{"type":"indicator","pattern":"[ipv4-addr:value = '192.0.2.5']"}]}`))
	})
	mux.HandleFunc("/api/collections/cross/objects/", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		_, _ = w.Write([]byte(`{"more":true,"next":"http://other.invalid/objects/","objects":[]}`))
	})
	mux.HandleFunc("/api/collections/big/objects/", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("x", MaxBody+1)))
	})
	mux.HandleFunc("/redirect/collections/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/api/collections/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDiscoverAndFetchObjects(t *testing.T) {
	srv := fixtureServer(t, "fixture-token")
	apiRoot := srv.URL + "/api"
	collections, err := Discover(context.Background(), Client(), apiRoot, "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	if len(collections) != 1 || collections[0].ID != "c1" || !collections[0].CanRead {
		t.Fatalf("collections: %+v", collections)
	}
	if _, err := Discover(context.Background(), Client(), apiRoot, "wrong"); err == nil {
		t.Fatal("wrong token accepted")
	}
	body, err := FetchObjects(context.Background(), Client(), apiRoot, "c1", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "192.0.2.5") || !strings.Contains(string(body), "taxii.example") {
		t.Fatalf("fetched body: %s", body)
	}
}

func TestFetchRejectsUnsafeBoundaries(t *testing.T) {
	srv := fixtureServer(t, "")
	apiRoot := srv.URL + "/api"
	for _, tc := range []struct{ name, collection string }{
		{"cross-origin next", "cross"},
		{"oversized page", "big"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := FetchObjects(context.Background(), Client(), apiRoot, tc.collection, ""); err == nil {
				t.Fatal("unsafe response accepted")
			}
		})
	}
	if _, err := Discover(context.Background(), Client(), srv.URL+"/redirect", ""); err == nil {
		t.Fatal("redirect was followed")
	}
	for _, root := range []string{"ftp://example.invalid/api", "/relative", "http://user:pass@example.invalid/api"} {
		if _, err := ValidateAPIBase(root); err == nil {
			t.Fatalf("invalid API root accepted: %s", root)
		}
	}
	for _, id := range []string{"", "../escape", "a/b", "a?b"} {
		if _, err := ObjectsURL(apiRoot, id); err == nil {
			t.Fatalf("invalid collection accepted: %q", id)
		}
	}
	if got, err := ObjectsURL(apiRoot, "c1"); err != nil || got != apiRoot+"/collections/c1/objects/" {
		t.Fatalf("objects URL: %q %v", got, err)
	}
}

func TestPaginationPageLimit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/collections/c/objects/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"more":true,"next":%q,"objects":[]}`, r.URL.RequestURI())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	// The next token resolves to the same URL, so pagination never ends.
	if _, err := FetchObjects(context.Background(), Client(), srv.URL, "c", ""); err == nil {
		t.Fatal("unbounded pagination accepted")
	}
}

func TestObjectsURLSinceValidatesCursor(t *testing.T) {
	base, err := ObjectsURL("https://taxii.example/api/", "collection-1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ObjectsURLSince("https://taxii.example/api/", "collection-1", ""); err != nil || got != base {
		t.Fatalf("empty cursor: %q %v", got, err)
	}
	since := "2026-12-17T10:00:00Z"
	got, err := ObjectsURLSince("https://taxii.example/api/", "collection-1", since)
	if err != nil {
		t.Fatal(err)
	}
	if want := base + "?added_after=" + url.QueryEscape(since); got != want {
		t.Fatalf("cursor URL: %q != %q", got, want)
	}
	if _, err := ObjectsURLSince("https://taxii.example/api/", "collection-1", "yesterday"); err == nil {
		t.Fatal("malformed cursor accepted")
	}
	if _, err := ObjectsURLSince("https://taxii.example/api/", "bad/id", since); err == nil {
		t.Fatal("invalid collection id accepted")
	}
	if _, err := ObjectsURLSince("http://user:pass@taxii.example/", "collection-1", since); err == nil {
		t.Fatal("userinfo in API root accepted")
	}
}
