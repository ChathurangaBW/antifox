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

func TestSecurityReleaseGateEvaluation(t *testing.T) {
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
	var timelineStart int64
	if err := m.pg.QueryRow(`SELECT COALESCE(MAX(id),0) FROM security_timeline_segments`).Scan(&timelineStart); err != nil {
		t.Fatal(err)
	}
	bundlePolicyID := "gate-bundle-" + suffix
	t.Cleanup(func() {
		for _, groupID := range groupIDs {
			_, _ = m.pg.Exec(`DELETE FROM security_release_gates WHERE revision_id IN
				(SELECT id FROM security_change_revisions WHERE group_id=$1)`, groupID)
			_, _ = m.pg.Exec(`DELETE FROM security_review_handoffs WHERE revision_id IN
				(SELECT id FROM security_change_revisions WHERE group_id=$1)`, groupID)
			_, _ = m.pg.Exec(`DELETE FROM security_approval_votes WHERE subject_id IN
				(SELECT id FROM security_change_revisions WHERE group_id=$1)`, groupID)
			_, _ = m.pg.Exec(`DELETE FROM security_change_revisions WHERE group_id=$1`, groupID)
		}
		_, _ = m.pg.Exec(`DELETE FROM security_policy_bundles WHERE policy_id=$1`, bundlePolicyID)
		_, _ = m.pg.Exec(`DELETE FROM security_timeline_segments WHERE id > $1`, timelineStart)
		for _, u := range users {
			_, _ = m.pg.Exec(`DELETE FROM audit_logs WHERE actor=$1`, u.Username)
			_ = m.pg.DeleteRBACUser(u.ID)
		}
		_ = m.Close()
	})
	makeToken := func(label, role string) (string, *db.RBACUser) {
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
		return token, u
	}
	author, authorUser := makeToken("gate-author-", db.RBACRoleSecurityAdmin)
	first, _ := makeToken("gate-first-", db.RBACRoleAdmin)
	second, _ := makeToken("gate-second-", db.RBACRoleApprover)
	viewer, _ := makeToken("gate-viewer-", db.RBACRoleViewer)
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
	createRevision := func(body string) db.SecurityChangeRevision {
		t.Helper()
		rec := send(http.MethodPost, "/api/v1/security/proposals", author, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create revision: %d %s", rec.Code, rec.Body)
		}
		var change db.SecurityChangeRevision
		if err := json.Unmarshal(rec.Body.Bytes(), &change); err != nil {
			t.Fatal(err)
		}
		groupIDs = append(groupIDs, change.GroupID)
		return change
	}
	approve := func(id int64, token string) {
		t.Helper()
		if rec := send(http.MethodPost, fmt.Sprintf("/api/v1/security/proposals/%d/approve", id), token, ""); rec.Code != http.StatusOK {
			t.Fatalf("approve: %d %s", rec.Code, rec.Body)
		}
	}
	evaluate := func(id int64, token string, want int) *db.SecurityReleaseGate {
		t.Helper()
		rec := send(http.MethodPost, fmt.Sprintf("/api/v1/security/proposals/%d/gate", id), token, "")
		if rec.Code != want {
			t.Fatalf("gate: %d (want %d) %s", rec.Code, want, rec.Body)
		}
		if want != http.StatusCreated {
			return nil
		}
		var gate db.SecurityReleaseGate
		if err := json.Unmarshal(rec.Body.Bytes(), &gate); err != nil {
			t.Fatal(err)
		}
		return &gate
	}
	insertBundle := func() {
		t.Helper()
		if _, err := m.pg.Exec(`INSERT INTO security_policy_bundles
			(digest,signer,policy_id,version,policies,policy_count,expires_at,raw_bundle,signature,submitted_by)
			VALUES ($1,$2,$3,1,'[{"id":"x","action":"deny","match":"m"}]'::jsonb,1,$4,'{}'::jsonb,'fixture-sig',$5)`,
			"digest-"+suffix, "signer-"+suffix, bundlePolicyID, time.Now().Add(time.Hour), authorUser.ID); err != nil {
			t.Fatal(err)
		}
	}

	proposal := createRevision(`{"title":"Gate fixture","change_summary":"Document a control",
		"test_plan":"Check the control","rollback_plan":"Restore the prior snapshot"}`)
	approve(proposal.ID, first)
	approve(proposal.ID, second)
	if rec := send(http.MethodPost, fmt.Sprintf("/api/v1/security/proposals/%d/release-request", proposal.ID), first, ""); rec.Code != http.StatusCreated {
		t.Fatalf("release request: %d %s", rec.Code, rec.Body)
	}
	if rec := send(http.MethodPost, fmt.Sprintf("/api/v1/security/proposals/%d/gate", proposal.ID), viewer, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer gate: %d", rec.Code)
	}
	// Without a signed bundle the gate is blocked, not an error.
	blocked := evaluate(proposal.ID, first, http.StatusCreated)
	if blocked.Status != "blocked" {
		t.Fatalf("gate without bundle: %+v", blocked)
	}
	for _, check := range blocked.Checks {
		if check.Name == "signed_policy_bundle" && check.Passed {
			t.Fatal("missing bundle passed")
		}
	}
	insertBundle()
	if rec := send(http.MethodPost, "/api/v1/security/timeline/seal", first, ""); rec.Code != http.StatusCreated {
		t.Fatalf("seal: %d %s", rec.Code, rec.Body)
	}
	ready := evaluate(proposal.ID, first, http.StatusCreated)
	if ready.Status != "ready" {
		t.Fatalf("gate not ready: %+v", ready)
	}
	for _, check := range ready.Checks {
		if !check.Passed {
			t.Fatalf("check failed: %+v", check)
		}
	}
	// A fresh draft is current but unapproved.
	draft := createRevision(`{"title":"Draft gate fixture","change_summary":"Draft",
		"test_plan":"Check","rollback_plan":"Restore"}`)
	if gate := evaluate(draft.ID, first, http.StatusCreated); gate.Status != "blocked" {
		t.Fatalf("draft gate: %+v", gate)
	}
	// An audit failure rolls the gate record back.
	var before int
	if err := m.pg.QueryRow(`SELECT count(*) FROM security_release_gates`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	restore := blockAuditCategory(t, m, "security")
	if rec := send(http.MethodPost, fmt.Sprintf("/api/v1/security/proposals/%d/gate", proposal.ID), first, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unaudited gate accepted: %d %s", rec.Code, rec.Body)
	}
	restore()
	var after int
	if err := m.pg.QueryRow(`SELECT count(*) FROM security_release_gates`).Scan(&after); err != nil || after != before {
		t.Fatalf("failed-audit gate persisted: %d -> %d (%v)", before, after, err)
	}
}
