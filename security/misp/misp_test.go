package misp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSearchPaginatesAndSendsCursor(t *testing.T) {
	const token = "fixture-misp-token"
	var pages atomic.Int32
	var sawTimestamp atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/attributes/restSearch" {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if _, ok := request["timestamp"]; ok {
			sawTimestamp.Store(true)
		}
		page := int(request["page"].(float64))
		pages.Add(1)
		if page == 1 {
			_, _ = w.Write([]byte(`{"response":{"Attribute":[
				{"type":"ip-dst","value":"192.0.2.70","timestamp":"1700000000"},
				{"type":"domain","value":"misp-sync.example","timestamp":"1700000001"}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"response":[{"type":"sha256","value":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","timestamp":"1700000002"}]}`))
	}))
	defer srv.Close()
	got, err := NewClient().Search(context.Background(), srv.URL, token, time.Unix(1700000000, 0), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[2].Type != "sha256" || pages.Load() != 2 || !sawTimestamp.Load() {
		t.Fatalf("attributes=%+v pages=%d timestamp=%t", got, pages.Load(), sawTimestamp.Load())
	}
	// A zero cursor omits the timestamp filter.
	sawTimestamp.Store(false)
	if _, err := NewClient().Search(context.Background(), srv.URL, token, time.Time{}, 2); err != nil {
		t.Fatal(err)
	}
	if sawTimestamp.Load() {
		t.Fatal("zero cursor sent a timestamp filter")
	}
}

func TestSearchRejectsUnsafeResponses(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/attributes/restSearch", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Fixture") {
		case "big":
			_, _ = w.Write([]byte(strings.Repeat("x", MaxBody+1)))
		case "endless":
			var attrs []string
			for i := 0; i < 3; i++ {
				attrs = append(attrs, `{"type":"domain","value":"endless.example","timestamp":"1"}`)
			}
			_, _ = w.Write([]byte(`{"response":{"Attribute":[` + strings.Join(attrs, ",") + `]}}`))
		default:
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := &Client{HTTP: &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if _, err := client.Search(context.Background(), srv.URL, "token", time.Time{}, 10); err == nil {
		t.Fatal("redirect was followed")
	}
	big := &Client{HTTP: &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("X-Fixture", "big")
		return http.DefaultTransport.RoundTrip(r)
	})}}
	if _, err := big.Search(context.Background(), srv.URL, "token", time.Time{}, 10); err == nil {
		t.Fatal("oversized response accepted")
	}
	endless := &Client{HTTP: &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("X-Fixture", "endless")
		return http.DefaultTransport.RoundTrip(r)
	})}}
	if _, err := endless.Search(context.Background(), srv.URL, "token", time.Time{}, 3); err == nil {
		t.Fatal("unbounded pagination accepted")
	}
	if _, err := NewClient().Search(context.Background(), srv.URL, "", time.Time{}, 10); err == nil {
		t.Fatal("missing credential accepted")
	}
	for _, base := range []string{"ftp://example.invalid", "/relative", "http://user:pass@example.invalid"} {
		if _, err := NewClient().Search(context.Background(), base, "token", time.Time{}, 10); err == nil {
			t.Fatalf("invalid base accepted: %s", base)
		}
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNewClientIsBoundedAndDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	client := NewClient()
	if client.HTTP.Timeout != 15*time.Second {
		t.Fatalf("timeout = %v, want 15s", client.HTTP.Timeout)
	}
	resp, err := client.HTTP.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect was followed: status %d", resp.StatusCode)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("followed redirect (%d requests); CheckRedirect must stop it", got)
	}
}
