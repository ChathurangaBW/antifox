package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// AssetHoneypotReview is advisory metadata only. Evidence is authenticated
// ciphertext in PostgreSQL, not serialized in list or mutation responses.
type AssetHoneypotReview struct {
	ID            int64      `json:"id"`
	AssetID       int64      `json:"asset_id"` // original id, retained after asset deletion
	ActiveAssetID *int64     `json:"active_asset_id,omitempty"`
	Score         int        `json:"score"`
	Level         string     `json:"level"`
	Signals       []string   `json:"signals"`
	EvidenceSHA   string     `json:"evidence_sha256"`
	Status        string     `json:"status"`
	SubmittedBy   string     `json:"submitted_by"`
	ReviewedBy    *string    `json:"reviewed_by,omitempty"`
	ReviewReason  string     `json:"review_reason"`
	CreatedAt     time.Time  `json:"created_at"`
	ReviewedAt    *time.Time `json:"reviewed_at,omitempty"`
}

var ErrAssetHoneypotState = errors.New("asset review requires an existing asset and eligible operator")
var ErrAssetHoneypotNotFound = errors.New("asset review not found")

const assetHoneypotCols = `id,asset_ref,asset_id,score,level,signals,evidence_sha256,status,
	submitted_by,reviewed_by,review_reason,created_at,reviewed_at`

func scanAssetHoneypot(row interface{ Scan(...any) error }) (*AssetHoneypotReview, error) {
	var review AssetHoneypotReview
	var signals []byte
	err := row.Scan(&review.ID, &review.AssetID, &review.ActiveAssetID, &review.Score, &review.Level,
		&signals, &review.EvidenceSHA, &review.Status, &review.SubmittedBy, &review.ReviewedBy,
		&review.ReviewReason, &review.CreatedAt, &review.ReviewedAt)
	if err == nil {
		err = json.Unmarshal(signals, &review.Signals)
	}
	return &review, err
}

// CreateAssetHoneypotReview records a reviewed input and advisory assessment
// against an actual asset, together with a verified actor and audit event. It
// never changes the asset, guard policy, or task execution.
func (d *DB) CreateAssetHoneypotReview(assetID int64, score int, level string, signals []string,
	digest, sealed, actorID string) (*AssetHoneypotReview, error) {
	if assetID <= 0 || score < 0 || score > 100 ||
		(level != "low" && level != "medium" && level != "high") ||
		len(signals) > 20 || len(digest) != 64 ||
		!strings.HasPrefix(sealed, "enc:evidence:v1:") || len(sealed) > 1400000 || actorID == "" {
		return nil, ErrAssetHoneypotState
	}
	raw, err := json.Marshal(signals)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var actorName string
	if err := tx.QueryRow(`SELECT u.username FROM rbac_users u WHERE u.id=$1 AND u.enabled
		AND EXISTS (SELECT 1 FROM rbac_user_roles ur JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
			WHERE ur.user_id=u.id AND rp.permission_key='security:write')`, actorID).Scan(&actorName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrAssetHoneypotState
		}
		return nil, err
	}
	review, err := scanAssetHoneypot(tx.QueryRow(`INSERT INTO asset_honeypot_reviews
		(asset_id,asset_ref,score,level,signals,evidence_sha256,sealed_evidence,submitted_by)
		SELECT id,id,$2,$3,$4::jsonb,$5,$6,$7 FROM assets WHERE id=$1
		RETURNING `+assetHoneypotCols, assetID, score, level, string(raw), digest, sealed, actorID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAssetHoneypotNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security','asset_honeypot_assessed','success','advisory asset evidence recorded',
		jsonb_build_object('asset_id',$2::bigint,'review_id',$3::bigint,'actor_id',$4::text,
			'score',$5::int,'sha256',$6::text))`,
		actorName, assetID, review.ID, actorID, score, digest); err != nil {
		return nil, err
	}
	return review, tx.Commit()
}

// ListAssetHoneypotReviews includes historical records after asset deletion.
func (d *DB) ListAssetHoneypotReviews(assetID int64) ([]AssetHoneypotReview, error) {
	if assetID <= 0 {
		return nil, ErrAssetHoneypotNotFound
	}
	var known bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1)
		OR EXISTS(SELECT 1 FROM asset_honeypot_reviews WHERE asset_ref=$1)`,
		assetID).Scan(&known); err != nil {
		return nil, err
	}
	if !known {
		return nil, ErrAssetHoneypotNotFound
	}
	rows, err := d.Query(`SELECT `+assetHoneypotCols+` FROM asset_honeypot_reviews
		WHERE asset_ref=$1 ORDER BY id DESC LIMIT 200`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetHoneypotReview{}
	for rows.Next() {
		review, err := scanAssetHoneypot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *review)
	}
	return out, rows.Err()
}

// ReadAssetHoneypotReview is an internal ciphertext read; callers must verify
// the digest and recompute the advisory assessment before exposing the input.
func (d *DB) ReadAssetHoneypotReview(id int64) (*AssetHoneypotReview, string, error) {
	if id <= 0 {
		return nil, "", ErrAssetHoneypotNotFound
	}
	var review AssetHoneypotReview
	var signals []byte
	var sealed string
	err := d.QueryRow(`SELECT `+assetHoneypotCols+`,sealed_evidence
		FROM asset_honeypot_reviews WHERE id=$1`, id).Scan(
		&review.ID, &review.AssetID, &review.ActiveAssetID, &review.Score, &review.Level,
		&signals, &review.EvidenceSHA, &review.Status, &review.SubmittedBy,
		&review.ReviewedBy, &review.ReviewReason, &review.CreatedAt, &review.ReviewedAt, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrAssetHoneypotNotFound
	}
	if err == nil {
		err = json.Unmarshal(signals, &review.Signals)
	}
	if err != nil {
		return nil, "", err
	}
	return &review, sealed, nil
}

// ReviewAssetHoneypot records a single operator verdict without mutating
// runtime safety policy. Repeated or conflicting decisions are refused.
func (d *DB) ReviewAssetHoneypot(id int64, status, reason, actorID string) (*AssetHoneypotReview, error) {
	reason = strings.TrimSpace(reason)
	if id <= 0 || (status != "confirmed" && status != "dismissed") ||
		reason == "" || len(reason) > 2000 || actorID == "" {
		return nil, ErrAssetHoneypotState
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var actorName string
	if err := tx.QueryRow(`SELECT u.username FROM rbac_users u WHERE u.id=$1 AND u.enabled
		AND EXISTS (SELECT 1 FROM rbac_user_roles ur JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
			WHERE ur.user_id=u.id AND rp.permission_key='security:approve')`, actorID).Scan(&actorName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrAssetHoneypotState
		}
		return nil, err
	}
	review, err := scanAssetHoneypot(tx.QueryRow(`UPDATE asset_honeypot_reviews
		SET status=$2,review_reason=$3,reviewed_by=$4,reviewed_at=now()
		WHERE id=$1 AND status='pending' RETURNING `+assetHoneypotCols,
		id, status, reason, actorID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAssetHoneypotState
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security','asset_honeypot_reviewed','success','advisory asset review recorded',
		jsonb_build_object('asset_id',$2::bigint,'review_id',$3::bigint,'actor_id',$4::text,
			'status',$5::text,'reason',$6::text))`,
		actorName, review.AssetID, review.ID, actorID, status, reason); err != nil {
		return nil, err
	}
	return review, tx.Commit()
}
