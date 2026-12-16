package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// SecurityApprovalResult describes a recorded decision. A pending vote does
// not authorize a subject transition to approved or active.
type SecurityApprovalResult struct {
	Status    string `json:"status"` // pending_approval | approved | rejected
	Mode      string `json:"mode"`   // single_admin | two_person
	Required  int    `json:"required"`
	Approvals int    `json:"approvals"`
}

// DecideSecurityChange records an eligible account's vote and calls transition
// inside the same transaction. The caller must validate the subject's current
// state and apply the resulting status using tx; returning an error rolls back
// both the vote and the state change. actorID must come from the verified
// session, and authorID from the stored subject, never from request fields.
func (d *DB) DecideSecurityChange(kind string, id int64, authorID, actorID string, approve bool,
	transition func(tx *sql.Tx, result SecurityApprovalResult) error) (SecurityApprovalResult, error) {
	var result SecurityApprovalResult
	if (kind != "proposal" && kind != "validation_plan") || id <= 0 ||
		authorID == "" || actorID == "" || transition == nil {
		return result, errors.New("invalid security approval request")
	}
	tx, err := d.Begin()
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback() }()
	// Serialize concurrent votes on the same subject. A hash collision only
	// serializes unrelated subjects; it cannot approve one of them.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, kind, fmt.Sprint(id)); err != nil {
		return result, err
	}
	var actorName string
	var actorAdmin bool
	err = tx.QueryRow(`SELECT u.username, EXISTS(
			SELECT 1 FROM rbac_user_roles ur WHERE ur.user_id=u.id AND ur.role_id=$2)
		FROM rbac_users u WHERE u.id=$1 AND u.enabled AND EXISTS(
			SELECT 1 FROM rbac_user_roles ur
			JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
			WHERE ur.user_id=u.id AND rp.permission_key='security:approve')`,
		actorID, RBACRoleAdmin).Scan(&actorName, &actorAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return result, errors.New("actor is not eligible to approve")
	}
	if err != nil {
		return result, err
	}
	var eligible, nonAuthorEligible int
	if err := tx.QueryRow(`SELECT count(DISTINCT u.id),
		count(DISTINCT u.id) FILTER (WHERE u.id<>$1) FROM rbac_users u
		JOIN rbac_user_roles ur ON ur.user_id=u.id
		JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
		WHERE u.enabled AND rp.permission_key='security:approve'`,
		authorID).Scan(&eligible, &nonAuthorEligible); err != nil {
		return result, err
	}
	var prior, rejects int
	var recordedAuthor, mode string
	if err := tx.QueryRow(`SELECT count(*), count(*) FILTER (WHERE decision='reject'),
		COALESCE(min(author_id),''), COALESCE(min(approval_mode),'')
		FROM security_approval_votes WHERE subject_kind=$1 AND subject_id=$2`,
		kind, id).Scan(&prior, &rejects, &recordedAuthor, &mode); err != nil {
		return result, err
	}
	if prior > 0 && recordedAuthor != authorID {
		return result, errors.New("approval author changed")
	}
	if prior > 0 {
		var ineligiblePrior int
		if err := tx.QueryRow(`SELECT count(*) FROM security_approval_votes v
			WHERE v.subject_kind=$1 AND v.subject_id=$2 AND NOT EXISTS (
				SELECT 1 FROM rbac_users u
				JOIN rbac_user_roles ur ON ur.user_id=u.id
				JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
				WHERE u.id=v.actor_id AND u.enabled AND rp.permission_key='security:approve')`,
			kind, id).Scan(&ineligiblePrior); err != nil {
			return result, err
		}
		if ineligiblePrior != 0 {
			return result, errors.New("a prior approver is no longer eligible; submit a new revision")
		}
	}
	if prior == 0 {
		if eligible >= 2 {
			mode = "two_person"
		} else {
			mode = "single_admin"
		}
	}
	result.Mode = mode
	result.Required = 1
	if mode == "two_person" {
		result.Required = 2
		if authorID == actorID {
			return result, errors.New("the author cannot approve their own change")
		}
		if approve && nonAuthorEligible < 2 {
			return result, errors.New("two distinct eligible non-author approvers are required")
		}
	} else if !actorAdmin {
		return result, errors.New("single-approver fallback requires the administrator")
	}
	if rejects > 0 || prior >= result.Required {
		return result, errors.New("security change has already been decided")
	}
	decision := "approve"
	if !approve {
		decision = "reject"
	}
	if _, err := tx.Exec(`INSERT INTO security_approval_votes
		(subject_kind,subject_id,author_id,actor_id,decision,approval_mode)
		VALUES ($1,$2,$3,$4,$5,$6)`,
		kind, id, authorID, actorID, decision, mode); err != nil {
		return result, fmt.Errorf("actor has already voted or vote is invalid: %w", err)
	}
	if approve {
		result.Approvals = prior + 1
		result.Status = "pending_approval"
		if result.Approvals >= result.Required {
			result.Status = "approved"
		}
	} else {
		result.Approvals = prior
		result.Status = "rejected"
	}
	if err := transition(tx, result); err != nil {
		return result, err
	}
	_, err = tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security','approval_vote','success',$2,
			jsonb_build_object('subject_kind',$3::text,'subject_id',$4::bigint,
				'approval_mode',$5::text,'status',$6::text,'actor_id',$7::text))`,
		actorName, decision, kind, id, mode, result.Status, actorID)
	if err != nil {
		return result, err
	}
	if err := tx.Commit(); err != nil {
		return result, err
	}
	return result, nil
}
