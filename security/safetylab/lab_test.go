package safetylab

import (
	"strings"
	"testing"
)

func TestRunAllFixturesPass(t *testing.T) {
	outcomes := Run()
	if len(outcomes) == 0 {
		t.Fatal("empty safety lab")
	}
	seen := map[string]bool{}
	for _, outcome := range outcomes {
		if outcome.ID == "" || outcome.Description == "" || seen[outcome.ID] {
			t.Fatalf("invalid outcome: %+v", outcome)
		}
		seen[outcome.ID] = true
		if outcome.Status != "passed" {
			t.Fatalf("fixture failed: %+v", outcome)
		}
	}
	for _, id := range []string{"destructive-command", "exfiltration-pipe", "host-escape-command",
		"host-escape-path", "ordinary-command", "untrusted-taint", "first-contact", "artifact-approval", "risk-threshold", "bounded-signals"} {
		if !seen[id] {
			t.Fatalf("missing fixture %s", id)
		}
	}
}

func TestSafeRunContainsFixturePanics(t *testing.T) {
	passed, detail := safeRun(func() (bool, string) { return true, "ok" })
	if !passed || detail != "ok" {
		t.Fatalf("normal fixture: %v %q", passed, detail)
	}
	passed, detail = safeRun(func() (bool, string) { panic("fixture boom") })
	if passed || !strings.Contains(detail, "fixture boom") {
		t.Fatalf("panicking fixture was not contained: %v %q", passed, detail)
	}
}
