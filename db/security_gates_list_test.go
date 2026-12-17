package db

import (
	"fmt"
	"testing"
	"time"
)

// TestListSecurityReleaseGatesClampsAndOrders exercises the real gate query:
// limit clamping, newest-first ordering and JSON check mapping.
func TestListSecurityReleaseGatesClampsAndOrders(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	suffix := fmt.Sprint(time.Now().UnixNano())
	revision, err := d.CreateSecurityChangeRevision("proposal", 0, "gate-fixture-"+suffix, SecurityChangeBody{
		Title:         "gate fixture " + suffix,
		ChangeSummary: "review-only fixture",
		TestPlan:      "no execution",
		RollbackPlan:  "delete fixture rows",
	})
	if err != nil {
		t.Fatal(err)
	}
	var firstID int64
	for _, status := range []string{"blocked", "ready"} {
		checks := `[{"name":"fixture","passed":` + map[string]string{"blocked": "false", "ready": "true"}[status] + `}]`
		if err := d.QueryRow(`INSERT INTO security_release_gates(subject_kind, subject_id, revision_id, status, checks, actor_id)
			VALUES ('proposal',$1,$1,$2,$3::jsonb,'fixture') RETURNING id`, revision.ID, status, checks).Scan(&firstID); err != nil {
			t.Fatal(err)
		}
	}

	gates, err := d.ListSecurityReleaseGates(0) // clamps to the default limit
	if err != nil {
		t.Fatal(err)
	}
	if len(gates) == 0 || gates[0].ID != firstID {
		t.Fatalf("gates are not newest first: %+v", gates)
	}
	if gates[0].Status != "ready" || len(gates[0].Checks) != 1 || !gates[0].Checks[0].Passed || gates[0].RevisionID != revision.ID {
		t.Fatalf("gate not mapped: %+v", gates[0])
	}

	limited, err := d.ListSecurityReleaseGates(1)
	if err != nil || len(limited) != 1 || limited[0].ID != firstID {
		t.Fatalf("limit not honoured: %v %v", limited, err)
	}
	negative, err := d.ListSecurityReleaseGates(-1) // clamps as well
	if err != nil || len(negative) < len(gates) {
		t.Fatalf("negative limit did not clamp: %d %v", len(negative), err)
	}
}
