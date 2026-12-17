package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

type SecurityIntelDecision struct {
	ID        int64     `json:"id"`
	SourceID  *int64    `json:"source_id,omitempty"`
	Kind      string    `json:"kind"`
	Subject   string    `json:"subject"`
	Verdict   string    `json:"verdict"`
	PriorID   *int64    `json:"prior_id,omitempty"`
	ActorID   string    `json:"actor_id"`
	CreatedAt time.Time `json:"created_at"`
}

var ErrSecurityIntelState = errors.New("intelligence decision is invalid or not current")

const intelDecisionCols = `id,source_id,kind,subject,verdict,prior_id,actor_id,created_at`

func scanIntelDecision(row interface{ Scan(...any) error }) (*SecurityIntelDecision, error) {
	var d SecurityIntelDecision
	err := row.Scan(&d.ID, &d.SourceID, &d.Kind, &d.Subject, &d.Verdict, &d.PriorID, &d.ActorID, &d.CreatedAt)
	return &d, err
}

func (d *DB) ImportSecurityIntel(sourceID int64, subject, actorID, actorName string) (*SecurityIntelDecision, error) {
	subject = strings.TrimSpace(subject)
	if sourceID <= 0 || actorID == "" || actorName == "" ||
		subject == "" || utf8.RuneCountInString(subject) > 256 {
		return nil, ErrSecurityIntelState
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`,
		"intel-decision", subject); err != nil {
		return nil, err
	}
	var exists int64
	if err := tx.QueryRow(`SELECT id FROM sec_sources WHERE id=$1 AND tenant_id='default'`, sourceID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityIntelState
		}
		return nil, err
	}
	dec, err := scanIntelDecision(tx.QueryRow(`INSERT INTO security_intel_decisions
		(source_id,kind,subject,verdict,actor_id) VALUES ($1,'import',$2,'quarantine',$3)
		RETURNING `+intelDecisionCols, sourceID, subject, actorID))
	if err != nil {
		return nil, err
	}
	if err := auditIntelDecision(tx, actorName, "intel_imported", dec); err != nil {
		return nil, err
	}
	return dec, tx.Commit()
}

func (d *DB) RecordSecurityIntelVerdict(priorID int64, verdict, actorID, actorName string) (*SecurityIntelDecision, error) {
	if verdict != "allow" && verdict != "deny" && verdict != "promote" {
		return nil, ErrSecurityIntelState
	}
	return d.appendIntelDecision(priorID, "verdict", verdict, actorID, actorName, "intel_verdict")
}

func (d *DB) RollbackSecurityIntel(priorID int64, actorID, actorName string) (*SecurityIntelDecision, error) {
	return d.appendIntelDecision(priorID, "rollback", "rolled_back", actorID, actorName, "intel_rolled_back")
}

func (d *DB) appendIntelDecision(priorID int64, kind, verdict, actorID, actorName, action string) (*SecurityIntelDecision, error) {
	if priorID <= 0 || actorID == "" || actorName == "" {
		return nil, ErrSecurityIntelState
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var prior SecurityIntelDecision
	if err := tx.QueryRow(`SELECT `+intelDecisionCols+` FROM security_intel_decisions WHERE id=$1`,
		priorID).Scan(&prior.ID, &prior.SourceID, &prior.Kind, &prior.Subject, &prior.Verdict, &prior.PriorID, &prior.ActorID, &prior.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityIntelState
		}
		return nil, err
	}
	if kind == "verdict" && prior.Kind != "import" && prior.Kind != "verdict" {
		return nil, ErrSecurityIntelState
	}
	if kind == "rollback" && prior.Kind != "verdict" {
		return nil, ErrSecurityIntelState
	}
	// Serialize decisions for this source/subject so concurrent requests
	// cannot both append a successor to the same current revision.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`,
		"intel-decision", prior.Subject); err != nil {
		return nil, err
	}
	var latest int64
	if err := tx.QueryRow(`SELECT id FROM security_intel_decisions WHERE subject=$1
		AND source_id IS NOT DISTINCT FROM $2 ORDER BY id DESC LIMIT 1`,
		prior.Subject, prior.SourceID).Scan(&latest); err != nil {
		return nil, err
	}
	if latest != priorID {
		return nil, ErrSecurityIntelState
	}
	dec, err := scanIntelDecision(tx.QueryRow(`INSERT INTO security_intel_decisions
		(source_id,kind,subject,verdict,prior_id,actor_id) VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING `+intelDecisionCols, prior.SourceID, kind, prior.Subject, verdict, priorID, actorID))
	if err != nil {
		return nil, err
	}
	if err := auditIntelDecision(tx, actorName, action, dec); err != nil {
		return nil, err
	}
	return dec, tx.Commit()
}

func auditIntelDecision(tx *sql.Tx, actorName, action string, dec *SecurityIntelDecision) error {
	_, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security',$2,'success','intelligence decision recorded',
		jsonb_build_object('decision_id',$3::bigint,'kind',$4::text,'verdict',$5::text,
			'subject',$6::text,'actor_id',$7::text))`,
		actorName, action, dec.ID, dec.Kind, dec.Verdict, dec.Subject, dec.ActorID)
	return err
}

func (d *DB) ListSecurityIntelDecisions() ([]*SecurityIntelDecision, error) {
	rows, err := d.Query(`SELECT ` + intelDecisionCols + ` FROM security_intel_decisions ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityIntelDecision{}
	for rows.Next() {
		dec, err := scanIntelDecision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, dec)
	}
	return out, rows.Err()
}
