package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// SecurityValidationRun is a ledger record that an approved plan was
// executed as a review step. Inserting it must not start tools or traffic.
type SecurityValidationRun struct {
	ID         int64     `json:"id"`
	RevisionID int64     `json:"revision_id"`
	StartedBy  string    `json:"started_by"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

var ErrSecurityValidationRun = errors.New("validation execution requires an approved latest revision")

func (d *DB) ExecuteSecurityValidation(revisionID int64, actorID string) (*SecurityValidationRun, error) {
	if revisionID <= 0 || actorID == "" {
		return nil, ErrSecurityValidationRun
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var groupID string
	if err := tx.QueryRow(`SELECT group_id FROM security_change_revisions
		WHERE subject_kind='validation_plan' AND id=$1`, revisionID).Scan(&groupID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityValidationRun
		}
		return nil, err
	}
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`,
		"validation_plan", groupID); err != nil {
		return nil, err
	}
	var latest int64
	var status string
	var bodyBytes []byte
	if err := tx.QueryRow(`SELECT id,status,body FROM security_change_revisions
		WHERE subject_kind='validation_plan' AND group_id=$1 ORDER BY revision DESC LIMIT 1`,
		groupID).Scan(&latest, &status, &bodyBytes); err != nil {
		return nil, err
	}
	if latest != revisionID || status != "approved" {
		return nil, ErrSecurityValidationRun
	}
	var body SecurityChangeBody
	if err := json.Unmarshal(bodyBytes, &body); err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(body.WindowStart) || !now.Before(body.WindowEnd) {
		return nil, ErrSecurityValidationRun
	}
	var actorName string
	if err := tx.QueryRow(`SELECT u.username FROM rbac_users u
		WHERE u.id=$1 AND u.enabled AND EXISTS (
			SELECT 1 FROM rbac_user_roles ur
			JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
			WHERE ur.user_id=u.id AND rp.permission_key='security:write')`,
		actorID).Scan(&actorName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityValidationRun
		}
		return nil, err
	}
	var run SecurityValidationRun
	err = tx.QueryRow(`INSERT INTO security_validation_runs (revision_id,started_by,status)
		VALUES ($1,$2,'recorded') ON CONFLICT (revision_id) DO NOTHING
		RETURNING id,revision_id,started_by,status,created_at`,
		revisionID, actorID).Scan(&run.ID, &run.RevisionID, &run.StartedBy, &run.Status, &run.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecurityValidationRun
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security','validation_executed','success','validation execution recorded without starting tools',
		jsonb_build_object('subject_kind','validation_plan','subject_id',$2::bigint,
			'run_id',$3::bigint,'actor_id',$4::text,'status',$5::text))`,
		actorName, revisionID, run.ID, actorID, run.Status); err != nil {
		return nil, err
	}
	return &run, tx.Commit()
}

func (d *DB) ListSecurityValidationRuns() ([]*SecurityValidationRun, error) {
	rows, err := d.Query(`SELECT id,revision_id,started_by,status,created_at
		FROM security_validation_runs ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityValidationRun{}
	for rows.Next() {
		var run SecurityValidationRun
		if err := rows.Scan(&run.ID, &run.RevisionID, &run.StartedBy, &run.Status, &run.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &run)
	}
	return out, rows.Err()
}
