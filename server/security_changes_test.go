package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"antifox/db"
)

func TestSecurityRevisionsVoteThroughRealAPI(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("database not configured: %v", err)
	}
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	s := New(context.Background(), m, t.TempDir(), dir)
	suffix := fmt.Sprint(time.Now().UnixNano())
	var users []*db.RBACUser
	var groupIDs []string
	t.Cleanup(func() {
		for _, groupID := range groupIDs {
			_, _ = m.pg.Exec(`DELETE FROM audit_logs WHERE category='security'
				AND detail->>'group_id'=$1`, groupID)
			_, _ = m.pg.Exec(`DELETE FROM audit_logs WHERE category='security'
				AND detail->>'subject_id' IN (SELECT id::text FROM security_change_revisions WHERE group_id=$1)`, groupID)
			_, _ = m.pg.Exec(`DELETE FROM security_approval_votes
				WHERE subject_id IN (SELECT id FROM security_change_revisions WHERE group_id=$1)`, groupID)
			_, _ = m.pg.Exec(`DELETE FROM security_change_revisions WHERE group_id=$1`, groupID)
		}
		for _, u := range users {
			_ = m.pg.DeleteRBACUser(u.ID)
		}
		_ = m.Close()
	})
	makeToken := func(label, role string) string {
		t.Helper()
		u, err := m.pg.CreateRBACUser(label+suffix, "", "synthetic-hash", true, []string{role})
		if err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
		token, err := signJWT(s.jwtKey, u.ID, u.Username)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	author := makeToken("review-author-", db.RBACRoleSecurityAdmin)
	first := makeToken("review-first-", db.RBACRoleAdmin)
	second := makeToken("review-second-", db.RBACRoleApprover)
	viewer := makeToken("review-viewer-", db.RBACRoleViewer)
	handler := s.Handler()
	send := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	create := func(path, body string) db.SecurityChangeRevision {
		t.Helper()
		rec := send(http.MethodPost, path, author, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", path, rec.Code, rec.Body.String())
		}
		var change db.SecurityChangeRevision
		if err := json.Unmarshal(rec.Body.Bytes(), &change); err != nil {
			t.Fatal(err)
		}
		if change.Revision == 1 {
			groupIDs = append(groupIDs, change.GroupID)
		}
		return change
	}
	vote := func(path, token string, wantCode int, wantStatus string) {
		t.Helper()
		rec := send(http.MethodPost, path, token, "")
		if rec.Code != wantCode {
			t.Fatalf("vote %s: %d (want %d): %s", path, rec.Code, wantCode, rec.Body.String())
		}
		if wantStatus != "" {
			var response struct {
				Revision db.SecurityChangeRevision `json:"revision"`
				Vote     db.SecurityApprovalResult `json:"vote"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil ||
				response.Vote.Status != wantStatus || response.Revision.Status != wantStatus {
				t.Fatalf("unexpected vote/status: %+v %v", response, err)
			}
		}
	}
	proposalBody := `{"title":"Synthetic change","change_summary":"Document a control",
		"test_plan":"Check the control in a fixture","rollback_plan":"Restore the prior snapshot"}`
	proposals := "/api/v1/security/proposals"
	if rec := send(http.MethodPost, proposals, viewer, proposalBody); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer created proposal: %d", rec.Code)
	}
	proposal := create(proposals, proposalBody)
	if proposal.Status != "draft" || proposal.Revision != 1 {
		t.Fatalf("new proposal state: %+v", proposal)
	}
	oldApprove := fmt.Sprintf("%s/%d/approve", proposals, proposal.ID)
	vote(oldApprove, author, http.StatusConflict, "")
	vote(oldApprove, first, http.StatusOK, "pending_approval")
	vote(oldApprove, first, http.StatusConflict, "")
	revisedBody := `{"title":"Revised synthetic change","change_summary":"Document a better control",
		"test_plan":"Check the revised control","rollback_plan":"Restore the prior snapshot"}`
	revised := create(fmt.Sprintf("%s/%d/revision", proposals, proposal.ID), revisedBody)
	if revised.ID == proposal.ID || revised.GroupID != proposal.GroupID ||
		revised.Revision != 2 || revised.Status != "draft" {
		t.Fatalf("revision did not preserve identity with new immutable id: %+v", revised)
	}
	if rec := send(http.MethodPost, fmt.Sprintf("%s/%d/revision", proposals, proposal.ID),
		author, revisedBody); rec.Code != http.StatusBadRequest {
		t.Fatalf("stale revision was accepted: %d", rec.Code)
	}
	vote(oldApprove, second, http.StatusConflict, "")
	newApprove := fmt.Sprintf("%s/%d/approve", proposals, revised.ID)
	vote(newApprove, first, http.StatusOK, "pending_approval")
	vote(newApprove, second, http.StatusOK, "approved")
	vote(newApprove, first, http.StatusConflict, "")
	if rec := send(http.MethodGet, proposals, viewer, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "Revised synthetic change") ||
		!strings.Contains(rec.Body.String(), "superseded") {
		t.Fatalf("reviewer cannot see revision history: %d %s", rec.Code, rec.Body.String())
	}
	// The DB refuses content edits even by a direct SQL writer. Only new
	// revision rows can change the reviewed payload.
	if _, err := m.pg.Exec(`UPDATE security_change_revisions SET body='{}'::jsonb WHERE id=$1`, revised.ID); err == nil {
		t.Fatal("immutable review content was edited")
	}
	planBody := `{"title":"Synthetic validation","owner":"fixture owner",
		"asset_scope":"fixture-only","window_start":"2030-01-01T00:00:00Z",
		"window_end":"2030-01-02T00:00:00Z","stop_conditions":"Stop on any error",
		"cases":["harmless positive","harmless negative"]}`
	plans := "/api/v1/security/validation/plans"
	plan := create(plans, planBody)
	planApprove := fmt.Sprintf("%s/%d/approve", plans, plan.ID)
	vote(planApprove, first, http.StatusOK, "pending_approval")
	revisedPlanBody := `{"title":"Revised synthetic validation","owner":"fixture owner",
		"asset_scope":"fixture-only","window_start":"2030-01-01T00:00:00Z",
		"window_end":"2030-01-02T00:00:00Z","stop_conditions":"Stop on any error",
		"cases":["harmless positive","harmless negative","revised case"]}`
	revisedPlan := create(fmt.Sprintf("%s/%d/revision", plans, plan.ID), revisedPlanBody)
	if revisedPlan.GroupID != plan.GroupID || revisedPlan.Revision != 2 {
		t.Fatalf("validation plan revision did not preserve group: %+v", revisedPlan)
	}
	vote(planApprove, second, http.StatusConflict, "")
	planApprove = fmt.Sprintf("%s/%d/approve", plans, revisedPlan.ID)
	vote(planApprove, first, http.StatusOK, "pending_approval")
	vote(planApprove, second, http.StatusOK, "approved")
	if rec := send(http.MethodPost, fmt.Sprintf("%s/%d/reject", plans, revisedPlan.ID),
		first, ""); rec.Code != http.StatusConflict {
		t.Fatalf("approved validation plan was rejected: %d", rec.Code)
	}
	for _, change := range []db.SecurityChangeRevision{revised, revisedPlan} {
		var votes int
		if err := m.pg.QueryRow(`SELECT count(*) FROM security_approval_votes
			WHERE subject_kind=$1 AND subject_id=$2`, change.SubjectKind, change.ID).Scan(&votes); err != nil || votes != 2 {
			t.Fatalf("%s revision %d has %d votes: %v", change.SubjectKind, change.ID, votes, err)
		}
		var auditedVotes int
		if err := m.pg.QueryRow(`SELECT count(*) FROM audit_logs
			WHERE category='security' AND action='approval_vote'
				AND detail->>'subject_kind'=$1 AND detail->>'subject_id'=$2`,
			change.SubjectKind, fmt.Sprint(change.ID)).Scan(&auditedVotes); err != nil || auditedVotes != 2 {
			t.Fatalf("%s revision %d has %d audit votes: %v", change.SubjectKind, change.ID, auditedVotes, err)
		}
	}
}
