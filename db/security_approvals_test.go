package db

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestSecurityApprovalsAreDistinctAndAtomic(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("database not configured: %v", err)
	}
	pg, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	if err := pg.BootstrapRBAC(""); err != nil {
		t.Fatal(err)
	}
	suffix := fmt.Sprint(time.Now().UnixNano())
	makeUser := func(name, role string) *RBACUser {
		t.Helper()
		u, err := pg.CreateRBACUser(name+suffix, "", "fixture-hash", true, []string{role})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteRBACUser(u.ID) })
		return u
	}
	author := makeUser("author", RBACRoleSecurityAdmin)
	admin := makeUser("admin", RBACRoleAdmin)
	approver := makeUser("approver", RBACRoleApprover)
	subjectID := time.Now().UnixNano()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM security_approval_votes
			WHERE subject_kind IN ('proposal','validation_plan')
			AND subject_id BETWEEN $1 AND $2`, subjectID, subjectID+4)
		_, _ = pg.Exec(`DELETE FROM audit_logs
			WHERE category='security' AND action='approval_vote'
			AND (detail->>'subject_id')::bigint BETWEEN $1 AND $2`, subjectID, subjectID+4)
	})
	key := "approval-fixture-" + suffix
	if err := pg.SetSetting(key, "draft"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, key) })
	transition := func(tx *sql.Tx, result SecurityApprovalResult) error {
		out, err := tx.Exec(`UPDATE settings SET value=$1 WHERE key=$2
			AND value IN ('draft','pending_approval')`, result.Status, key)
		if err != nil {
			return err
		}
		n, _ := out.RowsAffected()
		if n != 1 {
			return errors.New("subject is not awaiting approval")
		}
		return nil
	}
	if _, err := pg.DecideSecurityChange("proposal", subjectID, author.ID, author.ID, true, transition); err == nil {
		t.Fatal("author approved their own proposal")
	}
	first, err := pg.DecideSecurityChange("proposal", subjectID, author.ID, admin.ID, true, transition)
	if err != nil || first.Status != "pending_approval" || first.Mode != "two_person" || first.Required != 2 {
		t.Fatalf("first vote: %+v, %v", first, err)
	}
	if _, err := pg.DecideSecurityChange("proposal", subjectID, author.ID, admin.ID, true, transition); err == nil {
		t.Fatal("same approver cast a second vote")
	}
	second, err := pg.DecideSecurityChange("proposal", subjectID, author.ID, approver.ID, true, transition)
	if err != nil || second.Status != "approved" || second.Approvals != 2 {
		t.Fatalf("second vote: %+v, %v", second, err)
	}
	if _, err := pg.DecideSecurityChange("proposal", subjectID, author.ID, admin.ID, false, transition); err == nil {
		t.Fatal("already-approved proposal was rejected")
	}
	var stored string
	if err := pg.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&stored); err != nil || stored != "approved" {
		t.Fatalf("subject status: %q, %v", stored, err)
	}
	// A failing state transition rolls the vote back as well.
	if _, err := pg.DecideSecurityChange("validation_plan", subjectID+1, author.ID, admin.ID, true,
		func(*sql.Tx, SecurityApprovalResult) error { return errors.New("subject not found") }); err == nil {
		t.Fatal("invalid transition committed")
	}
	var votes int
	if err := pg.QueryRow(`SELECT count(*) FROM security_approval_votes
		WHERE subject_kind='validation_plan' AND subject_id=$1`, subjectID+1).Scan(&votes); err != nil || votes != 0 {
		t.Fatalf("invalid vote persisted: %d, %v", votes, err)
	}
	if err := pg.SetSetting(key, "draft"); err != nil {
		t.Fatal(err)
	}
	rejected, err := pg.DecideSecurityChange("validation_plan", subjectID+2, author.ID, admin.ID, false, transition)
	if err != nil || rejected.Status != "rejected" {
		t.Fatalf("rejection: %+v, %v", rejected, err)
	}
	if _, err := pg.DecideSecurityChange("validation_plan", subjectID+2, author.ID, approver.ID, true, transition); err == nil {
		t.Fatal("rejected subject was approved")
	}
	if err := pg.SetSetting(key, "draft"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	actors := []string{admin.ID, approver.ID}
	results := make([]SecurityApprovalResult, 2)
	errs := make([]error, 2)
	for i, actor := range actors {
		wg.Add(1)
		go func(i int, actor string) {
			defer wg.Done()
			results[i], errs[i] = pg.DecideSecurityChange("proposal", subjectID+4,
				author.ID, actor, true, transition)
		}(i, actor)
	}
	wg.Wait()
	pending, approved := 0, 0
	for i, result := range results {
		if errs[i] != nil {
			t.Fatalf("concurrent vote %d: %v", i, errs[i])
		}
		switch result.Status {
		case "pending_approval":
			pending++
		case "approved":
			approved++
		}
	}
	if pending != 1 || approved != 1 {
		t.Fatalf("concurrent votes: %+v", results)
	}
	disabled := false
	for _, u := range []*RBACUser{author, approver} {
		if err := pg.UpdateRBACUser(u.ID, "", &disabled, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.SetSetting(key, "draft"); err != nil {
		t.Fatal(err)
	}
	single, err := pg.DecideSecurityChange("proposal", subjectID+3, author.ID, admin.ID, true, transition)
	if err != nil || single.Mode != "single_admin" || single.Status != "approved" || single.Required != 1 {
		t.Fatalf("single-admin fallback: %+v, %v", single, err)
	}
	var mode string
	if err := pg.QueryRow(`SELECT approval_mode FROM security_approval_votes
		WHERE subject_kind='proposal' AND subject_id=$1`, subjectID+3).Scan(&mode); err != nil || mode != "single_admin" {
		t.Fatalf("fallback mode not recorded: %q, %v", mode, err)
	}
}
