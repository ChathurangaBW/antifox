package egress

import "testing"

func TestRulesAllowed(t *testing.T) {
	disabled := Rules{}
	if !disabled.Allowed("anything.example") {
		t.Fatal("disabled rules denied a host")
	}
	enabled, err := Parse(true, []string{"API.Example.com.", "*.wild.example"})
	if err != nil {
		t.Fatal(err)
	}
	if enabled.Patterns[0] != "api.example.com" {
		t.Fatalf("pattern not normalized: %v", enabled.Patterns)
	}
	for _, host := range []string{"api.example.com", "API.EXAMPLE.COM:443", "a.wild.example", "b.a.wild.example"} {
		if !enabled.Allowed(host) {
			t.Fatalf("allowed host %q was denied", host)
		}
	}
	for _, host := range []string{"other.example.com", "example.com", "wild.example", "notwild.example", "evilapi.example.com", ""} {
		if enabled.Allowed(host) {
			t.Fatalf("disallowed host %q was allowed", host)
		}
	}
	all, err := Parse(true, []string{"*"})
	if err != nil || !all.Allowed("anywhere.example") {
		t.Fatalf("global wildcard: %+v %v", all, err)
	}
	empty, err := Parse(true, nil)
	if err != nil || empty.Allowed("anything.example") {
		t.Fatalf("empty enabled list must fail closed: %+v %v", empty, err)
	}
}

func TestParseRejectsInvalidPatterns(t *testing.T) {
	for _, patterns := range [][]string{
		{"https://example.com"},
		{"example.com/path"},
		{"user@example.com"},
		{"*.example.com:443"},
		{"a.*.example.com"},
		{"singlelabel"},
	} {
		if _, err := Parse(true, patterns); err == nil {
			t.Fatalf("invalid pattern accepted: %v", patterns)
		}
	}
	tooMany := make([]string, MaxPatterns+1)
	for i := range tooMany {
		tooMany[i] = "host.example"
	}
	if _, err := Parse(true, tooMany); err == nil {
		t.Fatal("oversized allowlist accepted")
	}
	deduped, err := Parse(false, []string{"same.example", "SAME.example"})
	if err != nil || len(deduped.Patterns) != 1 {
		t.Fatalf("dedupe: %+v %v", deduped, err)
	}
}
