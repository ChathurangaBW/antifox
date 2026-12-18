package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// SecurityOfflineEvidence is metadata only. The encrypted content never
// appears in lists, audit details or JSON API responses.
type SecurityOfflineEvidence struct {
	ID          int64     `json:"id"`
	HandoffID   int64     `json:"handoff_id"`
	Format      string    `json:"format"`
	RecordCount int       `json:"record_count"`
	SHA256      string    `json:"sha256"`
	SubmittedBy string    `json:"submitted_by"`
	CreatedAt   time.Time `json:"created_at"`
}

var ErrOfflineEvidenceState = errors.New("open validation handoff and eligible operator required")
var ErrOfflineEvidenceNotFound = errors.New("offline evidence not found")

const offlineEvidenceCols = `id,handoff_id,format,record_count,digest,submitted_by,created_at`

func scanOfflineEvidence(row interface{ Scan(...any) error }) (*SecurityOfflineEvidence, error) {
	var e SecurityOfflineEvidence
	err := row.Scan(&e.ID, &e.HandoffID, &e.Format, &e.RecordCount, &e.SHA256, &e.SubmittedBy, &e.CreatedAt)
	return &e, err
}

// CreateSecurityOfflineEvidence accepts only authenticated ciphertext and a
// digest computed by the bounded connector handler. The handoff lock serializes
// imports against a concurrent close/cancel; evidence and audit commit together.
func (d *DB) CreateSecurityOfflineEvidence(handoffID int64, format string, count int, digest, sealed, actorID string) (*SecurityOfflineEvidence, error) {
	if handoffID <= 0 || (format != "csv" && format != "jsonl" && format != "syslog") ||
		count <= 0 || count > 10000 || len(digest) != 64 ||
		!strings.HasPrefix(sealed, "enc:evidence:v1:") || len(sealed) > 1400000 || actorID == "" {
		return nil, ErrOfflineEvidenceState
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var status string
	if err := tx.QueryRow(`SELECT status FROM security_review_handoffs
		WHERE id=$1 AND subject_kind='validation_plan' FOR UPDATE`, handoffID).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOfflineEvidenceState
		}
		return nil, err
	}
	if status != "evidence_open" {
		return nil, ErrOfflineEvidenceState
	}
	var actorName string
	if err := tx.QueryRow(`SELECT u.username FROM rbac_users u
		WHERE u.id=$1 AND u.enabled AND EXISTS (
			SELECT 1 FROM rbac_user_roles ur JOIN rbac_role_permissions rp ON rp.role_id=ur.role_id
			WHERE ur.user_id=u.id AND rp.permission_key='security:write')`,
		actorID).Scan(&actorName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOfflineEvidenceState
		}
		return nil, err
	}
	e, err := scanOfflineEvidence(tx.QueryRow(`INSERT INTO security_offline_evidence
		(handoff_id,format,record_count,digest,sealed_content,submitted_by)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+offlineEvidenceCols,
		handoffID, format, count, digest, sealed, actorID))
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security','offline_evidence_imported','success','sealed offline evidence recorded',
		jsonb_build_object('handoff_id',$2::bigint,'evidence_id',$3::bigint,
			'actor_id',$4::text,'sha256',$5::text,'record_count',$6::int))`,
		actorName, handoffID, e.ID, actorID, digest, count); err != nil {
		return nil, err
	}
	return e, tx.Commit()
}

// ListSecurityOfflineEvidence returns bounded metadata only, including for
// closed sessions. An unrecognized handoff is not silently treated as empty.
func (d *DB) ListSecurityOfflineEvidence(handoffID int64) ([]SecurityOfflineEvidence, error) {
	var exists bool
	if handoffID <= 0 {
		return nil, ErrOfflineEvidenceNotFound
	}
	if err := d.QueryRow(`SELECT true FROM security_review_handoffs WHERE id=$1
		AND subject_kind='validation_plan'`, handoffID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOfflineEvidenceNotFound
		}
		return nil, err
	}
	rows, err := d.Query(`SELECT `+offlineEvidenceCols+` FROM security_offline_evidence
		WHERE handoff_id=$1 ORDER BY id DESC LIMIT 200`, handoffID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityOfflineEvidence{}
	for rows.Next() {
		e, err := scanOfflineEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// ReadSecurityOfflineEvidence retrieves the sealed body for server-side
// authentication and re-parsing. It must never be serialized directly.
func (d *DB) ReadSecurityOfflineEvidence(id int64) (*SecurityOfflineEvidence, string, error) {
	if id <= 0 {
		return nil, "", ErrOfflineEvidenceNotFound
	}
	var e SecurityOfflineEvidence
	var sealed string
	err := d.QueryRow(`SELECT `+offlineEvidenceCols+`,sealed_content FROM security_offline_evidence WHERE id=$1`, id).
		Scan(&e.ID, &e.HandoffID, &e.Format, &e.RecordCount, &e.SHA256, &e.SubmittedBy, &e.CreatedAt, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrOfflineEvidenceNotFound
	}
	if err != nil {
		return nil, "", err
	}
	return &e, sealed, nil
}
