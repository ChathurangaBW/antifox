package server

import (
	"encoding/json"
	"testing"

	"antifox/db"
)

func TestToolAvailable(t *testing.T) {
	cases := []struct {
		name         string
		tool         db.Tool
		want         bool
		verification string
	}{
		{"builtin runs in-process", db.Tool{System: true, Kind: "builtin"}, true, "builtin"},
		{"declared binary on PATH", db.Tool{Kind: "shell", Exec: json.RawMessage(`{"binary":"sh"}`)}, true, "resolved"},
		{"declared binary missing", db.Tool{Kind: "shell", Exec: json.RawMessage(`{"binary":"__antifox_missing_tool__"}`)}, false, "missing"},
		{"no binary to resolve", db.Tool{Kind: "http", Exec: json.RawMessage(`{"url":"https://example.invalid"}`)}, true, "unverified"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := toolAvailable(&c.tool); got != c.want {
				t.Fatalf("toolAvailable() = %v, want %v", got, c.want)
			}
			if got, _ := toolVerification(&c.tool); got != c.verification {
				t.Fatalf("toolVerification() = %q, want %q", got, c.verification)
			}
		})
	}
}

func TestToolViewsReportVerificationAndBinary(t *testing.T) {
	ts := []*db.Tool{
		{Key: "builtin_example", System: true, Kind: "builtin"},
		{Key: "shell_example", Kind: "shell", Exec: json.RawMessage(`{"binary":"sh"}`)},
		{Key: "http_example", Kind: "http", Exec: json.RawMessage(`{"url":"https://example.invalid"}`)},
	}
	views := toolViews(ts)
	if len(views) != 3 {
		t.Fatalf("toolViews() returned %d rows, want 3", len(views))
	}
	if views[0].Verification != "builtin" || views[0].Binary != "" {
		t.Fatalf("builtin view = %+v", views[0])
	}
	if views[1].Verification != "resolved" || views[1].Binary != "sh" {
		t.Fatalf("shell view = %+v", views[1])
	}
	if views[2].Verification != "unverified" || views[2].Available != true {
		t.Fatalf("http view = %+v", views[2])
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
