package db

import (
	"errors"
	"testing"
)

func TestFindingReviewEvidenceHistory(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("review fixture", "", "Review recorded evidence", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	node, err := d.Exploration(task.ExplorationID).AddNode(KindFinding, map[string]any{}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := d.AddFinding(task.ID, node, "fixture", "info", "Recorded observation", "Recorded text", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM findings WHERE id=$1`, finding)
	defer d.Exec(`DELETE FROM finding_traffic WHERE node_id=$1`, node)
	if err := d.LinkFindingTraffic(node, []string{"fixture-original"}, "manual"); err != nil {
		t.Fatal(err)
	}
	before, err := d.FindingReviewHistory(node)
	if err != nil || before == nil || len(before.Reviews) != 0 {
		t.Fatalf("initial history: %+v, %v", before, err)
	}
	if err := d.RecordFindingReview(node, before.EvidenceVersion, "reviewer-1", "fixture-reviewer", "confirmed", "Reviewed original observation"); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingReview(node, before.EvidenceVersion, "reviewer-1", "fixture-reviewer", "fix_confirmed", "No new evidence"); !errors.Is(err, ErrFindingEvidenceChanged) {
		t.Fatalf("confirmed fix without new evidence: %v", err)
	}
	if err := d.LinkFindingTraffic(node, []string{"fixture-follow-up"}, "manual"); err != nil {
		t.Fatal(err)
	}
	after, err := d.FindingReviewHistory(node)
	if err != nil || after == nil || after.EvidenceVersion == before.EvidenceVersion || len(after.Reviews) != 1 {
		t.Fatalf("changed evidence: %+v, %v", after, err)
	}
	if err := d.RecordFindingReview(node, before.EvidenceVersion, "reviewer-1", "fixture-reviewer", "not_confirmed", "Old page"); !errors.Is(err, ErrFindingEvidenceChanged) {
		t.Fatalf("accepted stale evidence version: %v", err)
	}
	if err := d.RecordFindingReview(node, after.EvidenceVersion, "reviewer-2", "second-reviewer", "fix_confirmed", "Reviewed follow-up record"); err != nil {
		t.Fatal(err)
	}
	final, err := d.FindingReviewHistory(node)
	if err != nil || final == nil || len(final.Reviews) != 2 {
		t.Fatalf("final history: %+v, %v", final, err)
	}
	if latest, original := final.Reviews[0], final.Reviews[1]; latest.Verdict != "fix_confirmed" || latest.Reviewer != "second-reviewer" ||
		original.Verdict != "confirmed" || original.EvidenceVersion != before.EvidenceVersion {
		t.Fatalf("review provenance lost: %+v", final.Reviews)
	}
}
