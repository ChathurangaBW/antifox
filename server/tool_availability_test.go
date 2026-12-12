package server

import (
	"encoding/json"
	"testing"

	"antifox/db"
)

func TestToolAvailable(t *testing.T) {
	cases := []struct {
		name string
		tool db.Tool
		want bool
	}{
		{"builtin runs in-process", db.Tool{System: true, Kind: "builtin"}, true},
		{"declared binary on PATH", db.Tool{Kind: "shell", Exec: json.RawMessage(`{"binary":"sh"}`)}, true},
		{"declared binary missing", db.Tool{Kind: "shell", Exec: json.RawMessage(`{"binary":"__antifox_missing_tool__"}`)}, false},
		{"no binary to resolve", db.Tool{Kind: "http", Exec: json.RawMessage(`{"url":"https://example.invalid"}`)}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := toolAvailable(&c.tool); got != c.want {
				t.Fatalf("toolAvailable() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestParseProfileTools(t *testing.T) {
	got := parseProfileTools("# web\nnuclei\n\n sqlmap \n")
	if len(got) != 2 || !got["nuclei"] || !got["sqlmap"] {
		t.Fatalf("parseProfileTools() = %v", got)
	}
	if parseProfileTools("") == nil {
		t.Fatal("empty profile must return an empty, non-nil set")
	}
}
