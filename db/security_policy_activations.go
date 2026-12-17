package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// ErrSecurityPolicyActivation reports an invalid or absent activation.
var ErrSecurityPolicyActivation = errors.New("invalid policy activation")

// SecurityPolicyActivation is a restrict-only policy snapshot loaded from a
// verified bundle. Only one activation is active per tenant.
type SecurityPolicyActivation struct {
	ID           int64           `json:"id"`
	BundleID     int64           `json:"bundle_id"`
	Digest       string          `json:"digest"`
	Status       string          `json:"status"`
	Policies     json.RawMessage `json:"policies"`
	PolicyCount  int             `json:"policy_count"`
	ActivatedBy  string          `json:"activated_by"`
	Reason       string          `json:"reason"`
	CreatedAt    time.Time       `json:"created_at"`
	RevokedBy    string          `json:"revoked_by,omitempty"`
	RevokeReason string          `json:"revoke_reason,omitempty"`
	RevokedAt    *time.Time      `json:"revoked_at,omitempty"`
}

const activationCols = `id,bundle_id,digest,status,policies,policy_count,activated_by,reason,created_at,revoked_by,revoke_reason,revoked_at`

func scanActivation(row interface{ Scan(...any) error }) (*SecurityPolicyActivation, error) {
	var a SecurityPolicyActivation
	err := row.Scan(&a.ID, &a.BundleID, &a.Digest, &a.Status, &a.Policies, &a.PolicyCount,
		&a.ActivatedBy, &a.Reason, &a.CreatedAt, &a.RevokedBy, &a.RevokeReason, &a.RevokedAt)
	return &a, err
}

func lockPolicyActivation(tx *sql.Tx) error {
	_, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext('security-policy-activation'))`)
	return err
}

// ActivateSecurityPolicyBundle supersedes any active policy and records the new
// restrict-only snapshot with an audit row.
func (d *DB) ActivateSecurityPolicyBundle(bundleID int64, digest string, policies []byte,
	policyCount int, actorID, actorName, reason string) (*SecurityPolicyActivation, error) {
	if bundleID <= 0 || digest == "" || !json.Valid(policies) || policyCount <= 0 ||
		actorID == "" || actorName == "" || len(reason) > 256 || reason == "" {
		return nil, ErrSecurityPolicyActivation
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockPolicyActivation(tx); err != nil {
		return nil, err
	}
	var exists int64
	if err := tx.QueryRow(`SELECT id FROM security_policy_bundles WHERE id=$1 AND tenant_id='default'`,
		bundleID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecurityPolicyActivation
		}
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE security_policy_activations
		SET status='revoked',revoked_by=$1,revoke_reason='superseded by a new activation',revoked_at=now()
		WHERE tenant_id='default' AND status='active'`, actorID); err != nil {
		return nil, err
	}
	activation, err := scanActivation(tx.QueryRow(`INSERT INTO security_policy_activations
		(bundle_id,digest,policies,policy_count,activated_by,reason)
		VALUES ($1,$2,$3::jsonb,$4,$5,$6) RETURNING `+activationCols,
		bundleID, digest, string(policies), policyCount, actorID, reason))
	if err != nil {
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "policy_activated",
		Message: "restrict-only policy activation recorded",
		Detail: map[string]any{"activation_id": activation.ID, "bundle_id": bundleID,
			"digest": digest, "policy_count": policyCount, "actor_id": actorID, "reason": reason},
	}); err != nil {
		return nil, err
	}
	return activation, tx.Commit()
}

// RevokeSecurityPolicyActivation ends one active activation.
func (d *DB) RevokeSecurityPolicyActivation(id int64, actorID, actorName, reason string) (*SecurityPolicyActivation, error) {
	if id <= 0 || actorID == "" || actorName == "" || reason == "" || len(reason) > 256 {
		return nil, ErrSecurityPolicyActivation
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockPolicyActivation(tx); err != nil {
		return nil, err
	}
	activation, err := scanActivation(tx.QueryRow(`UPDATE security_policy_activations
		SET status='revoked',revoked_by=$2,revoke_reason=$3,revoked_at=now()
		WHERE id=$1 AND status='active' RETURNING `+activationCols, id, actorID, reason))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecurityPolicyActivation
	}
	if err != nil {
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "policy_activation_revoked",
		Message: "policy activation revoked",
		Detail:  map[string]any{"activation_id": id, "actor_id": actorID, "reason": reason},
	}); err != nil {
		return nil, err
	}
	return activation, tx.Commit()
}

// ActiveSecurityPolicyActivation returns the live activation or nil.
func (d *DB) ActiveSecurityPolicyActivation() (*SecurityPolicyActivation, error) {
	activation, err := scanActivation(d.QueryRow(`SELECT ` + activationCols + ` FROM security_policy_activations
		WHERE tenant_id='default' AND status='active' LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return activation, err
}

// ListSecurityPolicyActivations returns activations newest first.
func (d *DB) ListSecurityPolicyActivations(limit int) ([]*SecurityPolicyActivation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+activationCols+` FROM security_policy_activations
		ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityPolicyActivation{}
	for rows.Next() {
		activation, err := scanActivation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, activation)
	}
	return out, rows.Err()
}
