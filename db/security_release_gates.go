package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrSecurityGateSubject reports a revision that does not exist for the kind.
var ErrSecurityGateSubject = errors.New("security gate subject not found")

// SecurityGateCheck is one independently evaluated gate condition.
type SecurityGateCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// SecurityReleaseGate is an evaluation record. "ready" does not authorize or
// perform a release.
type SecurityReleaseGate struct {
	ID          int64               `json:"id"`
	SubjectKind string              `json:"subject_kind"`
	SubjectID   int64               `json:"subject_id"`
	RevisionID  int64               `json:"revision_id"`
	Status      string              `json:"status"`
	Checks      []SecurityGateCheck `json:"checks"`
	ActorID     string              `json:"actor_id"`
	CreatedAt   time.Time           `json:"created_at"`
}

const gateCols = `id,subject_kind,subject_id,revision_id,status,checks,actor_id,created_at`

func scanGate(row interface{ Scan(...any) error }) (*SecurityReleaseGate, error) {
	var g SecurityReleaseGate
	var checks []byte
	if err := row.Scan(&g.ID, &g.SubjectKind, &g.SubjectID, &g.RevisionID, &g.Status, &checks, &g.ActorID, &g.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(checks, &g.Checks); err != nil {
		return nil, err
	}
	return &g, nil
}

// EvaluateSecurityReleaseGate records an advisory gate evaluation. It never
// changes a revision status, issues a release or activates a policy.
func (d *DB) EvaluateSecurityReleaseGate(kind string, id int64, actorID, actorName string) (*SecurityReleaseGate, error) {
	if (kind != "proposal" && kind != "validation_plan") || id <= 0 || actorID == "" || actorName == "" {
		return nil, errors.New("invalid security gate request")
	}
	// Timeline verification uses pooled reads, so evaluate it before opening
	// the gate transaction.
	var segments int
	if err := d.QueryRow(`SELECT count(*) FROM security_timeline_segments`).Scan(&segments); err != nil {
		return nil, err
	}
	timelineVerified := false
	if segments > 0 {
		var err error
		timelineVerified, err = d.VerifySecurityTimeline()
		if err != nil {
			return nil, err
		}
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`,
		"security-gate", fmt.Sprintf("%s:%d", kind, id)); err != nil {
		return nil, err
	}
	var groupID, status, authorID string
	var revision int
	if err := tx.QueryRow(`SELECT group_id,revision,status,author_id FROM security_change_revisions
		WHERE id=$1 AND subject_kind=$2`, id, kind).Scan(&groupID, &revision, &status, &authorID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityGateSubject
		}
		return nil, err
	}
	var latest int64
	if err := tx.QueryRow(`SELECT id FROM security_change_revisions
		WHERE subject_kind=$1 AND group_id=$2 ORDER BY revision DESC LIMIT 1`, kind, groupID).Scan(&latest); err != nil {
		return nil, err
	}
	var approvals, rejects, ineligibleApprovers int
	var mode string
	if err := tx.QueryRow(`SELECT
			count(DISTINCT v.actor_id) FILTER (WHERE v.decision='approve'),
			count(*) FILTER (WHERE v.decision='reject'),
			count(*) FILTER (WHERE NOT EXISTS (
				SELECT 1 FROM rbac_users u
				JOIN rbac_user_roles ur ON ur.user_id=u.id
				JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
				WHERE u.id=v.actor_id AND u.enabled AND rp.permission_key='security:approve')),
			COALESCE(min(v.approval_mode),'')
		FROM security_approval_votes v WHERE v.subject_kind=$1 AND v.subject_id=$2`,
		kind, id).Scan(&approvals, &rejects, &ineligibleApprovers, &mode); err != nil {
		return nil, err
	}
	required := 1
	if mode == "two_person" {
		required = 2
	}
	var handoffs int
	if err := tx.QueryRow(`SELECT count(*) FROM security_review_handoffs WHERE revision_id=$1`, id).Scan(&handoffs); err != nil {
		return nil, err
	}
	bundleDigest := ""
	_ = tx.QueryRow(`SELECT digest FROM security_policy_bundles
		WHERE tenant_id='default' AND status='quarantine' AND expires_at > now()
		ORDER BY id DESC LIMIT 1`).Scan(&bundleDigest)

	checks := []SecurityGateCheck{
		{Name: "revision_current", Passed: latest == id, Detail: fmt.Sprintf("latest=%d", latest)},
		{Name: "revision_approved", Passed: status == "approved", Detail: status},
		{Name: "two_person_approval", Passed: rejects == 0 && ineligibleApprovers == 0 && approvals >= required,
			Detail: fmt.Sprintf("%d/%d approvals, %d rejects, %d ineligible", approvals, required, rejects, ineligibleApprovers)},
		{Name: "release_handoff_recorded", Passed: handoffs > 0, Detail: fmt.Sprintf("%d handoffs", handoffs)},
		{Name: "signed_policy_bundle", Passed: bundleDigest != "", Detail: bundleDigest},
		{Name: "audit_timeline_verified", Passed: timelineVerified, Detail: fmt.Sprintf("%d segments", segments)},
	}
	gateStatus := "ready"
	passed := 0
	for _, check := range checks {
		if check.Passed {
			passed++
		} else {
			gateStatus = "blocked"
		}
	}
	raw, err := json.Marshal(checks)
	if err != nil {
		return nil, err
	}
	gate, err := scanGate(tx.QueryRow(`INSERT INTO security_release_gates
		(subject_kind,subject_id,revision_id,status,checks,actor_id)
		VALUES ($1,$2,$2,$3,$4,$5) RETURNING `+gateCols,
		kind, id, gateStatus, string(raw), actorID))
	if err != nil {
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "release_gate_evaluated",
		Message: "release gate evaluated",
		Detail: map[string]any{"gate_id": gate.ID, "subject_kind": kind, "subject_id": id,
			"status": gateStatus, "passed": passed, "total": len(checks), "actor_id": actorID},
	}); err != nil {
		return nil, err
	}
	return gate, tx.Commit()
}

// ListSecurityReleaseGates returns evaluations newest first.
func (d *DB) ListSecurityReleaseGates(limit int) ([]*SecurityReleaseGate, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+gateCols+` FROM security_release_gates ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityReleaseGate{}
	for rows.Next() {
		gate, err := scanGate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, gate)
	}
	return out, rows.Err()
}
