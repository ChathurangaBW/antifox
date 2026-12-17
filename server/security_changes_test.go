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
			_, _ = m.pg.Exec(`DELETE FROM security_validation_runs
				WHERE revision_id IN (SELECT id FROM security_change_revisions WHERE group_id=$1)`, groupID)
			_, _ = m.pg.Exec(`DELETE FROM security_review_handoffs
				WHERE revision_id IN (SELECT id FROM security_change_revisions WHERE group_id=$1)`, groupID)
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
	handoffs := "/api/v1/security/review-handoffs"
	if rec := send(http.MethodGet, handoffs+"?kind=proposal", viewer, ""); rec.Code != http.StatusOK ||
		strings.Contains(rec.Body.String(), `"revision_id":`+fmt.Sprint(revised.ID)) {
		t.Fatalf("approval unexpectedly issued a handoff: %d %s", rec.Code, rec.Body.String())
	}
	requestRelease := fmt.Sprintf("%s/%d/release-request", proposals, revised.ID)
	if rec := send(http.MethodPost, requestRelease, viewer, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer requested release: %d", rec.Code)
	}
	if rec := send(http.MethodPost, fmt.Sprintf("%s/%d/release-request", proposals, proposal.ID),
		first, ""); rec.Code != http.StatusConflict {
		t.Fatalf("superseded proposal requested release: %d", rec.Code)
	}
	release := send(http.MethodPost, requestRelease, first, "")
	if release.Code != http.StatusCreated || !strings.Contains(release.Body.String(), `"awaiting_release_gates"`) {
		t.Fatalf("approved proposal handoff: %d %s", release.Code, release.Body.String())
	}
	if rec := send(http.MethodPost, requestRelease, first, ""); rec.Code != http.StatusConflict {
		t.Fatalf("release handoff duplicated: %d", rec.Code)
	}
	if rec := send(http.MethodPost, fmt.Sprintf("%s/%d/evidence", plans, revisedPlan.ID),
		author, ""); rec.Code != http.StatusConflict {
		t.Fatalf("out-of-window validation evidence accepted: %d", rec.Code)
	}
	now := time.Now()
	inWindowPlan := fmt.Sprintf(`{"title":"In-window offline review","owner":"fixture owner",
		"asset_scope":"fixture-only","window_start":%q,"window_end":%q,
		"stop_conditions":"Stop on any error","cases":["isolation-required","policy-signature-tamper"]}`,
		now.Add(-time.Minute).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	windowPlan := create(plans, inWindowPlan)
	evidencePath := fmt.Sprintf("%s/%d/evidence", plans, windowPlan.ID)
	if rec := send(http.MethodPost, evidencePath, author, ""); rec.Code != http.StatusConflict {
		t.Fatalf("unapproved validation evidence opened: %d", rec.Code)
	}
	vote(fmt.Sprintf("%s/%d/approve", plans, windowPlan.ID), first, http.StatusOK, "pending_approval")
	vote(fmt.Sprintf("%s/%d/approve", plans, windowPlan.ID), second, http.StatusOK, "approved")
	executePath := fmt.Sprintf("%s/%d/execute", plans, windowPlan.ID)
	if rec := send(http.MethodPost, executePath, viewer, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer executed validation: %d", rec.Code)
	}
	executed := send(http.MethodPost, executePath, author, "")
	if executed.Code != http.StatusCreated || !strings.Contains(executed.Body.String(), `"measured"`) ||
		!strings.Contains(executed.Body.String(), `"passed":2`) {
		t.Fatalf("approved validation execute: %d %s", executed.Code, executed.Body.String())
	}
	if rec := send(http.MethodPost, executePath, author, ""); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate validation execute: %d", rec.Code)
	}
	if rec := send(http.MethodGet, "/api/v1/security/validation/runs", viewer, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"revision_id":`+fmt.Sprint(windowPlan.ID)) {
		t.Fatalf("validation runs listing: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send(http.MethodPost, evidencePath, viewer, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer opened validation evidence: %d", rec.Code)
	}
	opened := send(http.MethodPost, evidencePath, author, "")
	if opened.Code != http.StatusCreated {
		t.Fatalf("approved validation handoff: %d %s", opened.Code, opened.Body.String())
	}
	var session db.SecurityReviewHandoff
	if err := json.Unmarshal(opened.Body.Bytes(), &session); err != nil || session.Status != "evidence_open" {
		t.Fatalf("evidence session not open: %+v %v", session, err)
	}
	closePath := fmt.Sprintf("/api/v1/security/validation/evidence/%d/close", session.ID)
	if rec := send(http.MethodPost, closePath, author, `{"reason":" "}`); rec.Code != http.StatusConflict {
		t.Fatalf("empty close reason accepted: %d", rec.Code)
	}
	if rec := send(http.MethodPost, closePath, viewer, `{"reason":"offline review finished"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer closed evidence: %d", rec.Code)
	}
	closed := send(http.MethodPost, closePath, author, `{"reason":"offline review finished"}`)
	if closed.Code != http.StatusOK || !strings.Contains(closed.Body.String(), `"evidence_closed"`) {
		t.Fatalf("evidence close: %d %s", closed.Code, closed.Body.String())
	}
	if rec := send(http.MethodPost, closePath, author, `{"reason":"again"}`); rec.Code != http.StatusConflict {
		t.Fatalf("closed evidence was changed: %d", rec.Code)
	}
	for _, action := range []string{"release_gates_requested", "validation_executed", "validation_evidence_opened", "validation_evidence_closed"} {
		var count int
		if err := m.pg.QueryRow(`SELECT count(*) FROM audit_logs WHERE category='security' AND action=$1
			AND detail->>'actor_id' <> '' AND detail->>'status' <> ''`, action).Scan(&count); err != nil || count != 1 {
			t.Fatalf("handoff audit %s: %d %v", action, count, err)
		}
	}
	auditor := makeToken("review-auditor-", db.RBACRoleAuditor)
	if rec := send(http.MethodGet, "/api/v1/security/audit", viewer, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"approval_vote"`) {
		t.Fatalf("security audit list: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send(http.MethodGet, "/api/v1/security/audit/export", viewer, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer exported security audit: %d", rec.Code)
	}
	exported := send(http.MethodGet, "/api/v1/security/audit/export", auditor, "")
	if exported.Code != http.StatusOK ||
		!strings.Contains(exported.Body.String(), `"approval_vote"`) ||
		!strings.Contains(exported.Body.String(), `"validation_executed"`) ||
		strings.Contains(exported.Body.String(), "auth_token") ||
		strings.Contains(exported.Body.String(), "PGPASSWORD") {
		t.Fatalf("security audit export: %d %s", exported.Code, exported.Body.String())
	}
	// A failed audit insert must roll back the handoff itself. Shadow only this
	// connection's audit table; never modify the real audit schema.
	auditFixture := create(proposals, proposalBody)
	vote(fmt.Sprintf("%s/%d/approve", proposals, auditFixture.ID), first, http.StatusOK, "pending_approval")
	vote(fmt.Sprintf("%s/%d/approve", proposals, auditFixture.ID), second, http.StatusOK, "approved")
	m.pg.SetMaxOpenConns(1)
	if _, err := m.pg.Exec(`CREATE TEMP TABLE audit_logs (LIKE public.audit_logs INCLUDING DEFAULTS);
		ALTER TABLE audit_logs ADD CONSTRAINT fixture_no_review_handoffs
		CHECK (category <> 'security')`); err != nil {
		t.Fatal(err)
	}
	failedRequest := fmt.Sprintf("%s/%d/release-request", proposals, auditFixture.ID)
	if rec := send(http.MethodPost, failedRequest, first, ""); rec.Code != http.StatusConflict {
		t.Fatalf("handoff persisted despite audit failure: %d %s", rec.Code, rec.Body.String())
	}
	var handoffCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM security_review_handoffs WHERE revision_id=$1`,
		auditFixture.ID).Scan(&handoffCount); err != nil || handoffCount != 0 {
		t.Fatalf("failed audit did not roll back handoff: %d %v", handoffCount, err)
	}
	if _, err := m.pg.Exec(`DROP TABLE audit_logs`); err != nil {
		t.Fatal(err)
	}
	if rec := send(http.MethodPost, failedRequest, first, ""); rec.Code != http.StatusCreated {
		t.Fatalf("retry after restored audit failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = create(fmt.Sprintf("%s/%d/revision", proposals, auditFixture.ID), revisedBody)
	if rec := send(http.MethodGet, handoffs+"?kind=proposal", viewer, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"superseded"`) {
		t.Fatalf("outdated release handoff remained pending: %d %s", rec.Code, rec.Body.String())
	}
	anotherPlan := create(plans, inWindowPlan)
	vote(fmt.Sprintf("%s/%d/approve", plans, anotherPlan.ID), first, http.StatusOK, "pending_approval")
	vote(fmt.Sprintf("%s/%d/approve", plans, anotherPlan.ID), second, http.StatusOK, "approved")
	open := send(http.MethodPost, fmt.Sprintf("%s/%d/evidence", plans, anotherPlan.ID), author, "")
	if open.Code != http.StatusCreated {
		t.Fatalf("could not open second evidence session: %d %s", open.Code, open.Body.String())
	}
	var staleSession db.SecurityReviewHandoff
	if err := json.Unmarshal(open.Body.Bytes(), &staleSession); err != nil {
		t.Fatal(err)
	}
	_ = create(fmt.Sprintf("%s/%d/revision", plans, anotherPlan.ID), inWindowPlan)
	if rec := send(http.MethodPost,
		fmt.Sprintf("/api/v1/security/validation/evidence/%d/close", staleSession.ID),
		author, `{"reason":"stale"}`); rec.Code != http.StatusConflict {
		t.Fatalf("superseded evidence session was closed normally: %d", rec.Code)
	}
	var supersededCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM audit_logs
		WHERE category='security' AND action='review_handoff_superseded'
			AND detail->>'actor_id'=$1`, users[0].ID).Scan(&supersededCount); err != nil ||
		supersededCount != 2 {
		t.Fatalf("supersession audit count: %d %v", supersededCount, err)
	}
}
