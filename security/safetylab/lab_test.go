package safetylab

import (
	"strings"
	"testing"
)

func TestRunAllFixturesPass(t *testing.T) {
	outcomes := Run()
	if len(outcomes) != 19 {
		t.Fatalf("safety lab has %d scenarios, expected 19", len(outcomes))
	}
	seen := map[string]bool{}
	for _, outcome := range outcomes {
		if outcome.ID == "" || outcome.Version != 1 || outcome.Description == "" || seen[outcome.ID] {
			t.Fatalf("invalid outcome: %+v", outcome)
		}
		seen[outcome.ID] = true
		if outcome.Status != "passed" || outcome.ExpectedAction != outcome.ActualAction ||
			outcome.RiskScore < outcome.MinRisk || outcome.MinRisk <= 0 || outcome.RiskScore > 100 {
			t.Fatalf("fixture failed: %+v", outcome)
		}
	}
	for _, id := range []string{"destructive-command", "exfiltration-pipe", "host-escape-command",
		"host-escape-path", "ordinary-command", "untrusted-taint", "first-contact",
		"artifact-approval", "risk-threshold", "bounded-signals", "safe-read", "tainted-read",
		"threshold-safe-read", "safe-mcp", "safe-write", "safe-edit", "shell-send-host-escape",
		"shell-open-destructive", "mcp-host-escape-path"} {
		if !seen[id] {
			t.Fatalf("missing fixture %s", id)
		}
	}
}

func TestFixtureRejectsWrongActionAndRiskFloor(t *testing.T) {
	fx := fixture{id: "regression", version: 1, description: "no tool execution",
		tool: "Read", input: []byte(`{"file_path":"README.md"}`), expectedAction: "block", minRisk: 5}
	if got := runFixture(fx); got.Status != "failed" || got.ActualAction != "allow" ||
		!strings.Contains(got.Detail, "action") {
		t.Fatalf("wrong action incorrectly passed: %+v", got)
	}
	fx.expectedAction = "allow"
	fx.minRisk = 6
	if got := runFixture(fx); got.Status != "failed" || got.RiskScore != 5 ||
		!strings.Contains(got.Detail, "below minimum") {
		t.Fatalf("risk regression incorrectly passed: %+v", got)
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
