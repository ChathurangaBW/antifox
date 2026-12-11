package db

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDisabledSkillSurvivesSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a, err := d.GetAgentByKey("worker")
	if err != nil || a == nil {
		t.Fatalf("worker: %v", err)
	}
	original, err := d.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.SetAgentSkillVisibility(a.ID, original); err != nil {
			t.Error(err)
		}
	}()
	const name = "api-recon"
	check := func(want bool) {
		t.Helper()
		if err := d.seedBuiltinSkillVisibility(); err != nil {
			t.Fatal(err)
		}
		names, err := d.AgentSkillNames(a.ID)
		if err != nil || slices.Contains(names, name) != want {
			t.Fatalf("after seed: want %s visible=%t, got %v, err=%v", name, want, names, err)
		}
	}
	if err := d.ToggleSkillVisibility(a.ID, name, false); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := d.ToggleSkillVisibility(a.ID, name, true); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := d.SetAgentSkillVisibility(a.ID, nil); err != nil {
		t.Fatal(err)
	}
	check(false)
}

// TestBundledToolSkillsBindToWorker guards the default visibility of the
// bundled tool skills. Installing the skill files alone is not enough: agents
// only receive skills listed in agent_skill_visibility, so omitting these
// bindings leaves workers guessing CLI syntax (e.g. `vulnx cve`).
func TestBundledToolSkillsBindToWorker(t *testing.T) {
	toolSkills := []string{
		"vulnx-cve-lookup",
		"nuclei-scanning",
		"subfinder-enumeration",
		"httpx-probing",
		"katana-crawling",
		"naabu-port-scanning",
		"sqlmap-testing",
	}
	for _, name := range toolSkills {
		agents, ok := builtinSkillVisibility[name]
		if !ok {
			t.Errorf("%s: missing default visibility binding", name)
			continue
		}
		found := false
		for _, key := range agents {
			if key == "worker" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: worker is not bound (got %v)", name, agents)
		}
	}
}

// TestShippedSkillsHaveDeliberateVisibility is the generic conformance gate:
// every skill directory shipped in skills/ must either have default agent
// bindings or be listed here as a deliberate exclusion. This prevents the
// original defect class (tool skills installed but invisible to agents)
// from recurring when new skills are added.
func TestShippedSkillsHaveDeliberateVisibility(t *testing.T) {
	// Skills intentionally not bound by default. Adding a skill here is an
	// explicit architecture decision, not an omission.
	exclusions := map[string]string{
		"incident-response":           "blue-team methodology; not a default execution skill",
		"security-awareness-training": "training orientation; not a default execution skill",
		"playwright-cli":              "opt-in browser automation; enable per agent",
		"scopesentry":                 "opt-in external MCP integration; enable per agent",
		"project-discovery":           "architecture-review skill; enable per agent",
		"nuclei-evidence-review":      "offline reviewer triage; not a default execution skill",
		"report-generation":           "report-engine content read by the server, not an agent skill",
	}

	entries, err := os.ReadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("read shipped skills dir: %v", err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		seen[name] = true
		if _, bound := builtinSkillVisibility[name]; bound {
			continue
		}
		if _, excluded := exclusions[name]; excluded {
			continue
		}
		t.Errorf("shipped skill %q has no default visibility binding and no deliberate exclusion", name)
	}
	for name := range exclusions {
		if !seen[name] {
			t.Errorf("exclusion %q no longer exists under skills/; remove the stale exclusion", name)
		}
	}
}
