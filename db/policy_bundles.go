package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrSecurityPolicyBundleExists reports a re-submission of the same signed bytes.
var ErrSecurityPolicyBundleExists = errors.New("policy bundle already recorded")

// ErrSecurityPolicyBundleInvalid reports metadata that cannot be recorded.
var ErrSecurityPolicyBundleInvalid = errors.New("invalid policy bundle record")

// ErrSecurityPolicyBundleNotFound reports an absent bundle id.
var ErrSecurityPolicyBundleNotFound = errors.New("policy bundle not found")

// SecurityPolicyBundleMaterial is the stored signed material used for a
// node-side trust preflight. It is never returned by a JSON handler directly.
type SecurityPolicyBundleMaterial struct {
	ID          int64
	Digest      string
	Signer      string
	ExpiresAt   time.Time
	Status      string
	RawBundle   []byte
	Signature   string
	Policies    []byte
	PolicyCount int
}

// SecurityPolicyBundle is a signature-verified bundle awaiting review. It is
// metadata only: the row never activates a policy.
type SecurityPolicyBundle struct {
	ID          int64           `json:"id"`
	Digest      string          `json:"digest"`
	Signer      string          `json:"signer"`
	PolicyID    string          `json:"policy_id"`
	Version     int             `json:"version"`
	Policies    json.RawMessage `json:"policies"`
	PolicyCount int             `json:"policy_count"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Status      string          `json:"status"`
	SubmittedBy string          `json:"submitted_by"`
	CreatedAt   time.Time       `json:"created_at"`
}

const policyBundleCols = `id,digest,signer,policy_id,version,policies,policy_count,expires_at,status,submitted_by,created_at`

func scanPolicyBundle(row interface{ Scan(...any) error }) (*SecurityPolicyBundle, error) {
	var b SecurityPolicyBundle
	err := row.Scan(&b.ID, &b.Digest, &b.Signer, &b.PolicyID, &b.Version, &b.Policies,
		&b.PolicyCount, &b.ExpiresAt, &b.Status, &b.SubmittedBy, &b.CreatedAt)
	return &b, err
}

// RecordSecurityPolicyBundle persists verified metadata and its audit row in
// one transaction. raw and signature are retained for later re-verification.
func (d *DB) RecordSecurityPolicyBundle(digest, signer, policyID string, version int, policies []byte,
	policyCount int, expiresAt time.Time, raw []byte, signature, actorID, actorName string) (*SecurityPolicyBundle, error) {
	if digest == "" || signer == "" || policyID == "" || version <= 0 || policyCount <= 0 ||
		!json.Valid(policies) || !json.Valid(raw) || signature == "" || actorID == "" || actorName == "" {
		return nil, ErrSecurityPolicyBundleInvalid
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	b, err := scanPolicyBundle(tx.QueryRow(`INSERT INTO security_policy_bundles
		(digest,signer,policy_id,version,policies,policy_count,expires_at,raw_bundle,raw_bundle_exact,signature,submitted_by)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb,$9,$10,$11)
		RETURNING `+policyBundleCols,
		digest, signer, policyID, version, string(policies), policyCount, expiresAt,
		string(raw), string(raw), signature, actorID))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrSecurityPolicyBundleExists
		}
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "policy_bundle_submitted",
		Message: "signed policy bundle recorded for review",
		Detail: map[string]any{"bundle_id": b.ID, "digest": b.Digest, "signer": b.Signer,
			"policy_id": b.PolicyID, "policy_count": b.PolicyCount, "actor_id": actorID},
	}); err != nil {
		return nil, err
	}
	return b, tx.Commit()
}

// SecurityPolicyBundleMaterial returns the stored signed bytes for a trust
// preflight.
func (d *DB) SecurityPolicyBundleMaterial(id int64) (*SecurityPolicyBundleMaterial, error) {
	var material SecurityPolicyBundleMaterial
	err := d.QueryRow(`SELECT id,digest,signer,expires_at,status,raw_bundle_exact,signature,policies,policy_count
		FROM security_policy_bundles WHERE id=$1 AND tenant_id='default'`, id).Scan(
		&material.ID, &material.Digest, &material.Signer, &material.ExpiresAt, &material.Status,
		&material.RawBundle, &material.Signature, &material.Policies, &material.PolicyCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecurityPolicyBundleNotFound
	}
	return &material, err
}

// ListSecurityPolicyBundles returns review metadata, newest first.
func (d *DB) ListSecurityPolicyBundles(limit int) ([]*SecurityPolicyBundle, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+policyBundleCols+` FROM security_policy_bundles
		ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityPolicyBundle{}
	for rows.Next() {
		b, err := scanPolicyBundle(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
