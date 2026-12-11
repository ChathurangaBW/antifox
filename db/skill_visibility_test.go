package db

import "testing"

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
