package db

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrSecurityRuleQuarantineExists reports a duplicate signed body digest.
var ErrSecurityRuleQuarantineExists = errors.New("rule body already quarantined")

// SecurityRuleQuarantine is inert parsed metadata awaiting review.
type SecurityRuleQuarantine struct {
	ID          int64           `json:"id"`
	Engine      string          `json:"engine"`
	Digest      string          `json:"digest"`
	RuleCount   int             `json:"rule_count"`
	Rules       json.RawMessage `json:"rules"`
	SubmittedBy string          `json:"submitted_by"`
	CreatedAt   time.Time       `json:"created_at"`
}

const ruleQuarantineCols = `id,engine,digest,rule_count,payload,submitted_by,created_at`

func scanRuleQuarantine(row interface{ Scan(...any) error }) (*SecurityRuleQuarantine, error) {
	var q SecurityRuleQuarantine
	err := row.Scan(&q.ID, &q.Engine, &q.Digest, &q.RuleCount, &q.Rules, &q.SubmittedBy, &q.CreatedAt)
	return &q, err
}

// RecordSecurityRuleQuarantine stores parsed metadata and its audit row in one
// transaction. The original rule text is not stored and no rule is compiled.
func (d *DB) RecordSecurityRuleQuarantine(engine, digest string, ruleCount int, rules []byte,
	actorID, actorName string) (*SecurityRuleQuarantine, error) {
	if (engine != "sigma" && engine != "yara" && engine != "suricata") ||
		digest == "" || ruleCount <= 0 || !json.Valid(rules) || actorID == "" || actorName == "" {
		return nil, errors.New("invalid rule quarantine record")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	q, err := scanRuleQuarantine(tx.QueryRow(`INSERT INTO security_rule_quarantine
		(engine,digest,rule_count,payload,submitted_by) VALUES ($1,$2,$3,$4::jsonb,$5)
		RETURNING `+ruleQuarantineCols, engine, digest, ruleCount, string(rules), actorID))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrSecurityRuleQuarantineExists
		}
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "rule_quarantine_recorded",
		Message: "parsed rule metadata quarantined for review",
		Detail: map[string]any{"quarantine_id": q.ID, "engine": q.Engine,
			"rule_count": q.RuleCount, "digest": q.Digest, "actor_id": actorID},
	}); err != nil {
		return nil, err
	}
	return q, tx.Commit()
}

// ListSecurityRuleQuarantine returns review metadata newest first.
func (d *DB) ListSecurityRuleQuarantine(limit int) ([]*SecurityRuleQuarantine, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+ruleQuarantineCols+` FROM security_rule_quarantine
		ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityRuleQuarantine{}
	for rows.Next() {
		q, err := scanRuleQuarantine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}
