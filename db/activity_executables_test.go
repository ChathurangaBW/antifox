package db

import (
	"strings"
	"testing"
)

// TestToolUsageStats exercises the structured executable capture: two nmap
// invocations (one with a failed result) and one ffuf invocation with no
// recorded result.
func TestToolUsageStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("usage test", "record tool usage")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) // cascades activity and activity_executables
	es := d.Exploration(expID)

	appendStep := func(a Activity) {
		t.Helper()
		if _, err := es.AppendActivity(a); err != nil {
			t.Fatalf("append %+v: %v", a, err)
		}
	}
	appendStep(Activity{Kind: "tool_use", Tool: "Bash", ToolUseID: "u1", Executables: []string{"nmap", "nmap"}})
	appendStep(Activity{Kind: "tool_result", Tool: "Bash", ToolUseID: "u1", IsError: true})
	appendStep(Activity{Kind: "tool_use", Tool: "Bash", ToolUseID: "u2", Executables: []string{"nmap"}})
	appendStep(Activity{Kind: "tool_result", Tool: "Bash", ToolUseID: "u2"})
	appendStep(Activity{Kind: "tool_use", Tool: "Bash", ToolUseID: "u3", Executables: []string{"ffuf"}})

	// A second task reusing tool_use_id "u1" with a successful result must not
	// inherit the first task's error.
	exp2, err := d.CreateExploration("usage test 2", "reuse ids")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, exp2)
	es2 := d.Exploration(exp2)
	if _, err := es2.AppendActivity(Activity{Kind: "tool_use", Tool: "Bash", ToolUseID: "u1", Executables: []string{"ffuf"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := es2.AppendActivity(Activity{Kind: "tool_result", Tool: "Bash", ToolUseID: "u1"}); err != nil {
		t.Fatal(err)
	}

	stats, err := d.ToolUsageStats()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ToolUsage{}
	for _, u := range stats {
		if u.Tool == "nmap" || u.Tool == "ffuf" {
			got[u.Tool] = u
		}
	}
	if n := got["nmap"]; n.Calls != 2 || n.Errors != 1 || n.LastUsed.IsZero() {
		t.Fatalf("nmap usage = %+v, want calls=2 errors=1", n)
	}
	if f := got["ffuf"]; f.Calls != 2 || f.Errors != 0 {
		t.Fatalf("ffuf usage = %+v, want calls=2 errors=0 (reused id must not inherit an error)", f)
	}
}

// TestAppendActivityRedactsSecrets verifies the write path, not just the regex:
// a credential in summary/detail must not survive into stored activity.
func TestAppendActivityRedactsSecrets(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("redact test", "do not store secrets")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	id, err := es.AppendActivity(Activity{
		Kind:    "tool_use",
		Tool:    "Bash",
		Summary: `sshpass -p 'hunter2' ssh bob@10.0.0.5`,
		Detail:  `{"command":"MY_PASSWORD=hunter2 sshpass -p 'hunter2' ssh bob@10.0.0.5"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	detail, err := es.ActivityDetail(id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail, "hunter2") {
		t.Fatalf("stored detail still contains the password: %q", detail)
	}
	if !strings.Contains(detail, "[REDACTED]") {
		t.Fatalf("stored detail was not redacted: %q", detail)
	}
}
