package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SecurityReviewHandoff is an administrative record only. It carries no
// policy payload and cannot instruct an agent, worker or remote service.
type SecurityReviewHandoff struct {
	ID          int64      `json:"id"`
	RevisionID  int64      `json:"revision_id"`
	SubjectKind string     `json:"subject_kind"`
	Status      string     `json:"status"`
	RequestedBy string     `json:"requested_by"`
	ClosedBy    *string    `json:"closed_by,omitempty"`
	CloseReason string     `json:"close_reason"`
	CreatedAt   time.Time  `json:"created_at"`
	ClosedAt    *time.Time `json:"closed_at,omitempty"`
}

var ErrSecurityHandoffState = errors.New("handoff requires an approved latest revision and eligible operator")

const handoffCols = `id,revision_id,subject_kind,status,requested_by,closed_by,close_reason,created_at,closed_at`

func scanHandoff(row interface{ Scan(...any) error }) (*SecurityReviewHandoff, error) {
	var h SecurityReviewHandoff
	err := row.Scan(&h.ID, &h.RevisionID, &h.SubjectKind, &h.Status, &h.RequestedBy,
		&h.ClosedBy, &h.CloseReason, &h.CreatedAt, &h.ClosedAt)
	return &h, err
}

func (d *DB) CreateSecurityReviewHandoff(kind string, revisionID int64, actorID string) (*SecurityReviewHandoff, error) {
	if (kind != "proposal" && kind != "validation_plan") || revisionID <= 0 || actorID == "" {
		return nil, ErrSecurityHandoffState
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var groupID string
	if err := tx.QueryRow(`SELECT group_id FROM security_change_revisions
		WHERE subject_kind=$1 AND id=$2`, kind, revisionID).Scan(&groupID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityHandoffState
		}
		return nil, err
	}
	// Same lock as revision creation and voting: checking "latest" and
	// creating the handoff is one serialized operation.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`, kind, groupID); err != nil {
		return nil, err
	}
	var status string
	var latest int64
	var body SecurityChangeBody
	var bodyBytes []byte
	if err := tx.QueryRow(`SELECT id,status,body FROM security_change_revisions
		WHERE subject_kind=$1 AND group_id=$2 ORDER BY revision DESC LIMIT 1`,
		kind, groupID).Scan(&latest, &status, &bodyBytes); err != nil {
		return nil, err
	}
	if latest != revisionID || status != "approved" {
		return nil, ErrSecurityHandoffState
	}
	if kind == "validation_plan" {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			return nil, err
		}
		now := time.Now()
		if now.Before(body.WindowStart) || !now.Before(body.WindowEnd) {
			return nil, ErrSecurityHandoffState
		}
	}
	permission := "security:write"
	handoffStatus := "evidence_open"
	if kind == "proposal" {
		permission = "security:approve"
		handoffStatus = "awaiting_release_gates"
	}
	var actorName string
	if err := tx.QueryRow(`SELECT u.username FROM rbac_users u
		WHERE u.id=$1 AND u.enabled AND EXISTS (
			SELECT 1 FROM rbac_user_roles ur
			JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
			WHERE ur.user_id=u.id AND rp.permission_key=$2)`,
		actorID, permission).Scan(&actorName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityHandoffState
		}
		return nil, err
	}
	h, err := scanHandoff(tx.QueryRow(`INSERT INTO security_review_handoffs
		(revision_id,subject_kind,status,requested_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (revision_id) DO NOTHING RETURNING `+handoffCols,
		revisionID, kind, handoffStatus, actorID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecurityHandoffState
	}
	if err != nil {
		return nil, err
	}
	action := "validation_evidence_opened"
	if kind == "proposal" {
		action = "release_gates_requested"
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security',$2,'success','review handoff recorded',
		jsonb_build_object('subject_kind',$3::text,'subject_id',$4::bigint,
			'handoff_id',$5::bigint,'actor_id',$6::text,'status',$7::text))`,
		actorName, action, kind, revisionID, h.ID, actorID, handoffStatus); err != nil {
		return nil, err
	}
	return h, tx.Commit()
}

func (d *DB) CloseValidationEvidence(handoffID int64, actorID, reason string, cancelled bool) (*SecurityReviewHandoff, error) {
	reason = strings.TrimSpace(reason)
	if handoffID <= 0 || actorID == "" || reason == "" || len(reason) > 2000 {
		return nil, ErrSecurityHandoffState
	}
	status := "evidence_closed"
	action := "validation_evidence_closed"
	if cancelled {
		status = "evidence_cancelled"
		action = "validation_evidence_cancelled"
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var actorName string
	if err := tx.QueryRow(`SELECT u.username FROM rbac_users u
		WHERE u.id=$1 AND u.enabled AND EXISTS (
			SELECT 1 FROM rbac_user_roles ur
			JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
			WHERE ur.user_id=u.id AND rp.permission_key='security:write')`,
		actorID).Scan(&actorName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityHandoffState
		}
		return nil, err
	}
	h, err := scanHandoff(tx.QueryRow(`UPDATE security_review_handoffs
		SET status=$2,closed_by=$3,close_reason=$4,closed_at=now()
		WHERE id=$1 AND subject_kind='validation_plan' AND status='evidence_open'
		RETURNING `+handoffCols, handoffID, status, actorID, reason))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecurityHandoffState
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security',$2,'success','offline evidence session closed',
		jsonb_build_object('subject_kind','validation_plan','subject_id',$3::bigint,
			'handoff_id',$4::bigint,'actor_id',$5::text,'status',$6::text,
			'reason',$7::text))`,
		actorName, action, h.RevisionID, h.ID, actorID, status, reason); err != nil {
		return nil, err
	}
	return h, tx.Commit()
}

func (d *DB) ListSecurityReviewHandoffs(kind string) ([]*SecurityReviewHandoff, error) {
	if kind != "proposal" && kind != "validation_plan" {
		return nil, fmt.Errorf("invalid handoff kind")
	}
	rows, err := d.Query(`SELECT `+handoffCols+` FROM security_review_handoffs
		WHERE subject_kind=$1 ORDER BY id DESC LIMIT 200`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityReviewHandoff{}
	for rows.Next() {
		h, err := scanHandoff(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
