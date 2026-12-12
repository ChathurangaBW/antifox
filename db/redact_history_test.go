package db

import (
	"strings"
	"testing"
)

// TestRedactActivityHistory inserts pre-redaction rows directly (AppendActivity
// already redacts) and verifies dry-run changes nothing while apply rewrites
// only the text columns.
func TestRedactActivityHistory(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("history redact", "scrub old secrets")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	var actID int64
	if err := d.QueryRow(`INSERT INTO activity(exploration_id, kind, tool, summary, detail)
VALUES ($1,'tool_use','Bash','sshpass -p hunter2 ssh x','{"command":"MY_PASSWORD=hunter2 run"}')
RETURNING id`, expID).Scan(&actID); err != nil {
		t.Fatal(err)
	}

	conv, err := d.CreateConversation("worker", "history redact", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	var convActID int64
	if err := d.QueryRow(`INSERT INTO conversation_activities(conversation_id, kind, tool, summary, detail)
VALUES ($1,'tool_use','Bash','token=abc123','Authorization: Bearer abc123')
RETURNING id`, conv.ID).Scan(&convActID); err != nil {
		t.Fatal(err)
	}

	var detailBefore string
	if err := d.QueryRow(`SELECT detail FROM activity WHERE id=$1`, actID).Scan(&detailBefore); err != nil {
		t.Fatal(err)
	}

	if _, matched, err := d.RedactActivityHistory(true); err != nil || matched < 2 {
		t.Fatalf("dry run: matched=%d err=%v, want at least 2", matched, err)
	}
	var detailAfter, convDetailAfter string
	if err := d.QueryRow(`SELECT detail FROM activity WHERE id=$1`, actID).Scan(&detailAfter); err != nil {
		t.Fatal(err)
	}
	if detailAfter != detailBefore {
		t.Fatalf("dry run changed a row: %q -> %q", detailBefore, detailAfter)
	}

	if _, matched, err := d.RedactActivityHistory(false); err != nil || matched < 2 {
		t.Fatalf("apply: matched=%d err=%v, want at least 2", matched, err)
	}
	if err := d.QueryRow(`SELECT detail FROM activity WHERE id=$1`, actID).Scan(&detailAfter); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detailAfter, "hunter2") || !strings.Contains(detailAfter, "[REDACTED]") {
		t.Fatalf("activity detail not redacted: %q", detailAfter)
	}
	if err := d.QueryRow(`SELECT detail FROM conversation_activities WHERE id=$1`, convActID).Scan(&convDetailAfter); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(convDetailAfter, "abc123") || !strings.Contains(convDetailAfter, "[REDACTED]") {
		t.Fatalf("conversation detail not redacted: %q", convDetailAfter)
	}
}
