package db

import (
	"fmt"
	"testing"
	"time"
)

// TestInterceptRuleCRUD covers the raw (non-audited) rule lifecycle used by the
// intercept engine: create, list, update, toggle and delete.
func TestInterceptRuleCRUD(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	name := fmt.Sprintf("qa-intercept-%d", time.Now().UnixNano())

	rule, err := d.CreateInterceptRule(name, "tool_name", "string", "fixture_tool", "ask", "initial message", 5, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })
	if rule.ID == 0 || rule.Name != name || !rule.Enabled || rule.Priority != 5 || rule.Action != "ask" {
		t.Fatalf("created rule: %+v", rule)
	}

	rules, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules {
		if r.ID == rule.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("created rule %d missing from list", rule.ID)
	}

	updated, err := d.UpdateInterceptRule(rule.ID, name+"-updated", "tool_input", "regex", `fixture\s+tool`, "deny", "changed message", 9, false, true, 30, "allow")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != name+"-updated" || updated.MatchTarget != "tool_input" || updated.MatchType != "regex" ||
		updated.Pattern != `fixture\s+tool` || updated.Action != "deny" || updated.Priority != 9 ||
		updated.Enabled || !updated.TimeoutEnabled || updated.TimeoutSeconds != 30 || updated.TimeoutAction != "allow" {
		t.Fatalf("updated rule: %+v", updated)
	}

	if err := d.ToggleInterceptRule(rule.ID, true); err != nil {
		t.Fatal(err)
	}
	rules, err = d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.ID == rule.ID && !r.Enabled {
			t.Fatal("toggle did not enable the rule")
		}
	}

	if err := d.DeleteInterceptRule(rule.ID); err != nil {
		t.Fatal(err)
	}
	rules, err = d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.ID == rule.ID {
			t.Fatal("deleted rule still listed")
		}
	}
	if _, err := d.UpdateInterceptRule(rule.ID, "gone", "tool_name", "string", "x", "deny", "", 0, false, false, 0, "deny"); err == nil {
		t.Fatal("updating a deleted rule must fail")
	}
}
