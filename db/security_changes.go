package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SecurityChangeBody is review content, not an executable policy or test run.
// Revisions are append-only; approved changes still require a separate signed
// release or validation executor before anything becomes active.
type SecurityChangeBody struct {
	Title          string    `json:"title"`
	ChangeSummary  string    `json:"change_summary,omitempty"`
	TestPlan       string    `json:"test_plan,omitempty"`
	RollbackPlan   string    `json:"rollback_plan,omitempty"`
	Owner          string    `json:"owner,omitempty"`
	AssetScope     string    `json:"asset_scope,omitempty"`
	WindowStart    time.Time `json:"window_start,omitempty"`
	WindowEnd      time.Time `json:"window_end,omitempty"`
	StopConditions string    `json:"stop_conditions,omitempty"`
	Cases          []string  `json:"cases,omitempty"`
}

type SecurityChangeRevision struct {
	ID          int64              `json:"id"`
	SubjectKind string             `json:"subject_kind"`
	GroupID     string             `json:"group_id"`
	Revision    int                `json:"revision"`
	AuthorID    string             `json:"author_id"`
	Body        SecurityChangeBody `json:"body"`
	Status      string             `json:"status"`
	CreatedAt   time.Time          `json:"created_at"`
	DecidedAt   *time.Time         `json:"decided_at,omitempty"`
}

var ErrSecurityChangeState = errors.New("security change is stale or not awaiting review")

const changeCols = `id,subject_kind,group_id,revision,author_id,body,status,created_at,decided_at`

func scanSecurityChange(row interface{ Scan(...any) error }) (*SecurityChangeRevision, error) {
	var c SecurityChangeRevision
	var body []byte
	err := row.Scan(&c.ID, &c.SubjectKind, &c.GroupID, &c.Revision, &c.AuthorID,
		&body, &c.Status, &c.CreatedAt, &c.DecidedAt)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, &c.Body); err != nil {
		return nil, err
	}
	return &c, nil
}

func validateSecurityChange(kind string, b SecurityChangeBody) error {
	if (kind != "proposal" && kind != "validation_plan") ||
		strings.TrimSpace(b.Title) == "" || len(b.Title) > 200 {
		return errors.New("invalid security change title or kind")
	}
	if kind == "proposal" {
		if strings.TrimSpace(b.ChangeSummary) == "" || strings.TrimSpace(b.TestPlan) == "" ||
			strings.TrimSpace(b.RollbackPlan) == "" {
			return errors.New("proposal needs change, test and rollback plans")
		}
	} else if strings.TrimSpace(b.Owner) == "" || strings.TrimSpace(b.AssetScope) == "" ||
		strings.TrimSpace(b.StopConditions) == "" || b.WindowStart.IsZero() ||
		!b.WindowEnd.After(b.WindowStart) || len(b.Cases) == 0 {
		return errors.New("validation plan needs owner, scope, window, stop conditions and cases")
	}
	raw, err := json.Marshal(b)
	if err != nil || len(raw) > 16<<10 {
		return errors.New("security change content exceeds limit")
	}
	for _, c := range b.Cases {
		if strings.TrimSpace(c) == "" {
			return errors.New("validation case name required")
		}
	}
	return nil
}

// CreateSecurityChangeRevision creates a new immutable subject. priorID=0
// begins a group; a later revision is confined to the same author and the
// latest ID, with stale pending votes never carried into the next revision.
func (d *DB) CreateSecurityChangeRevision(kind string, priorID int64, authorID string,
	body SecurityChangeBody) (*SecurityChangeRevision, error) {
	if authorID == "" || priorID < 0 {
		return nil, errors.New("verified author required")
	}
	if err := validateSecurityChange(kind, body); err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(body)
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	groupID := newRBACID()
	revision := 1
	if priorID != 0 {
		var previous SecurityChangeRevision
		if err := tx.QueryRow(`SELECT group_id,author_id,revision FROM security_change_revisions
			WHERE id=$1 AND subject_kind=$2`, priorID, kind).Scan(
			&previous.GroupID, &previous.AuthorID, &previous.Revision); err != nil {
			return nil, ErrSecurityChangeState
		}
		if previous.AuthorID != authorID {
			return nil, ErrSecurityChangeState
		}
		groupID = previous.GroupID
		if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`, kind, groupID); err != nil {
			return nil, err
		}
		var latest int64
		if err := tx.QueryRow(`SELECT id FROM security_change_revisions
			WHERE subject_kind=$1 AND group_id=$2 ORDER BY revision DESC LIMIT 1`, kind, groupID).Scan(&latest); err != nil {
			return nil, err
		}
		if latest != priorID {
			return nil, ErrSecurityChangeState
		}
		revision = previous.Revision + 1
		if _, err := tx.Exec(`UPDATE security_change_revisions SET status='superseded'
			WHERE id=$1 AND status IN ('draft','pending_approval')`, priorID); err != nil {
			return nil, err
		}
		var handoffID int64
		err := tx.QueryRow(`UPDATE security_review_handoffs
			SET status='superseded',closed_by=$2,
				close_reason='superseded by a new review revision',closed_at=now()
			WHERE revision_id=$1 AND status IN ('awaiting_release_gates','evidence_open')
			RETURNING id`, priorID, authorID).Scan(&handoffID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
				VALUES ($1,'security','review_handoff_superseded','success',
					'review handoff closed on new revision',
					jsonb_build_object('subject_kind',$2::text,'subject_id',$3::bigint,
						'handoff_id',$4::bigint,'actor_id',$1::text))`,
				authorID, kind, priorID, handoffID); err != nil {
				return nil, err
			}
		}
	}
	c, err := scanSecurityChange(tx.QueryRow(`INSERT INTO security_change_revisions
		(subject_kind,group_id,revision,author_id,body) VALUES ($1,$2,$3,$4,$5)
		RETURNING `+changeCols, kind, groupID, revision, authorID, string(raw)))
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security','revision_created','success','review subject created',
			jsonb_build_object('subject_kind',$2::text,'subject_id',$3::bigint,
				'group_id',$4::text,'revision',$5::int))`,
		authorID, kind, c.ID, c.GroupID, c.Revision); err != nil {
		return nil, err
	}
	return c, tx.Commit()
}

func (d *DB) GetSecurityChangeRevision(kind string, id int64) (*SecurityChangeRevision, error) {
	c, err := scanSecurityChange(d.QueryRow(`SELECT `+changeCols+` FROM security_change_revisions
		WHERE subject_kind=$1 AND id=$2`, kind, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

func (d *DB) ListSecurityChangeRevisions(kind string) ([]*SecurityChangeRevision, error) {
	rows, err := d.Query(`SELECT `+changeCols+` FROM security_change_revisions
		WHERE subject_kind=$1 ORDER BY id DESC LIMIT 200`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*SecurityChangeRevision
	for rows.Next() {
		c, err := scanSecurityChange(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

// DecideSecurityChangeRevision uses the existing vote ledger on the actual
// revision transition, with revision status and audit committed atomically.
func (d *DB) DecideSecurityChangeRevision(kind string, id int64, actorID string,
	approve bool) (*SecurityChangeRevision, SecurityApprovalResult, error) {
	var empty SecurityApprovalResult
	current, err := d.GetSecurityChangeRevision(kind, id)
	if err != nil || current == nil {
		return nil, empty, ErrSecurityChangeState
	}
	result, err := d.DecideSecurityChange(kind, id, current.AuthorID, actorID, approve,
		func(tx *sql.Tx, vote SecurityApprovalResult) error {
			// Revision creation takes this same group lock before checking the
			// latest ID. Serialize supersession against vote finalization so
			// the vote cannot commit on a revision that became stale.
			if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`,
				kind, current.GroupID); err != nil {
				return err
			}
			var latest int64
			if err := tx.QueryRow(`SELECT id FROM security_change_revisions
				WHERE subject_kind=$1 AND group_id=$2 ORDER BY revision DESC LIMIT 1`,
				kind, current.GroupID).Scan(&latest); err != nil {
				return err
			}
			if latest != id {
				return ErrSecurityChangeState
			}
			out, err := tx.Exec(`UPDATE security_change_revisions
				SET status=$1,decided_at=CASE WHEN $1 IN ('approved','rejected') THEN now() ELSE NULL END
				WHERE id=$2 AND author_id=$3 AND subject_kind=$4
					AND status IN ('draft','pending_approval')`,
				vote.Status, id, current.AuthorID, kind)
			if err != nil {
				return err
			}
			if n, err := out.RowsAffected(); err != nil || n != 1 {
				return fmt.Errorf("%w: %v", ErrSecurityChangeState, err)
			}
			return nil
		})
	if err != nil {
		return nil, result, err
	}
	updated, err := d.GetSecurityChangeRevision(kind, id)
	return updated, result, err
}
