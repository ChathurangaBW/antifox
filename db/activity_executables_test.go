package db

import "testing"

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
	if f := got["ffuf"]; f.Calls != 1 || f.Errors != 0 {
		t.Fatalf("ffuf usage = %+v, want calls=1 errors=0", f)
	}
}
