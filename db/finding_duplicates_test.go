package db

import (
	"errors"
	"testing"
)

func TestFindingGrouping(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	newTask := func() (*ExplorationStore, int64) {
		t.Helper()
		task, err := d.CreateTask("group fixture", "", "Review existing records", "", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		return d.Exploration(task.ExplorationID), task.ID
	}
	add := func(store *ExplorationStore) int64 {
		t.Helper()
		id, err := store.AddNode(KindFinding, map[string]any{"summary": "Fixture"}, 0, "confirmed", "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, firstTask := newTask()
	defer d.DeleteTask(firstTask)
	second, secondTask := newTask()
	defer d.DeleteTask(secondTask)
	a, b, c, outsider := add(first), add(first), add(first), add(second)
	for _, pair := range [][2]int64{{a, b}, {b, c}} {
		if err := d.SetFindingPrimary(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SetFindingPrimary(a, outsider); !errors.Is(err, ErrInvalidFindingGroup) {
		t.Fatalf("cross-task group accepted: %v", err)
	}
	groups, err := d.FindingPrimaries([]int64{a, b, c, outsider})
	if err != nil || len(groups) != 2 || groups[a] != c || groups[b] != c {
		t.Fatalf("group merge did not produce a single primary: %v, %v", groups, err)
	}
	if err := d.SetFindingPrimary(a, 0); err != nil {
		t.Fatal(err)
	}
	groups, err = d.FindingPrimaries([]int64{a, b})
	if err != nil || len(groups) != 1 || groups[b] != c {
		t.Fatalf("ungroup affected other observations: %v, %v", groups, err)
	}
	if node, err := first.GetNode(a); err != nil || node == nil {
		t.Fatalf("ungroup lost the observation: %v, %v", node, err)
	}
}
