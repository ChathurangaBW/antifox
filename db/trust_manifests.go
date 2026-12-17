package db

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrSecurityTrustManifestExists reports a duplicate signed manifest digest.
var ErrSecurityTrustManifestExists = errors.New("trust manifest already recorded")

// SecurityTrustManifest is a recorded distribution document. It is review
// metadata: it never changes the trusted key set.
type SecurityTrustManifest struct {
	ID          int64           `json:"id"`
	Digest      string          `json:"digest"`
	KeyCount    int             `json:"key_count"`
	BundleCount int             `json:"bundle_count"`
	Manifest    json.RawMessage `json:"manifest"`
	Raw         json.RawMessage `json:"-"`
	Signature   string          `json:"-"`
	SubmittedBy string          `json:"submitted_by"`
	CreatedAt   time.Time       `json:"created_at"`
	Verified    bool            `json:"verified"`
}

const trustManifestCols = `id,digest,key_count,bundle_count,manifest,raw_manifest,signature,submitted_by,created_at`

func scanTrustManifest(row interface{ Scan(...any) error }) (*SecurityTrustManifest, error) {
	var m SecurityTrustManifest
	var raw string
	err := row.Scan(&m.ID, &m.Digest, &m.KeyCount, &m.BundleCount, &m.Manifest,
		&raw, &m.Signature, &m.SubmittedBy, &m.CreatedAt)
	m.Raw = json.RawMessage(raw)
	return &m, err
}

// RecordSecurityTrustManifest stores the exact signed bytes and parsed document
// with an audit row in the same transaction.
func (d *DB) RecordSecurityTrustManifest(digest string, keyCount, bundleCount int, manifest, raw []byte,
	signature, actorID, actorName string) (*SecurityTrustManifest, error) {
	if len(digest) != 64 || keyCount <= 0 || bundleCount < 0 || !json.Valid(manifest) ||
		!json.Valid(raw) || signature == "" || actorID == "" || actorName == "" {
		return nil, errors.New("invalid trust manifest record")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	m, err := scanTrustManifest(tx.QueryRow(`INSERT INTO security_trust_manifests
		(digest,key_count,bundle_count,manifest,raw_manifest,signature,submitted_by)
		VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7) RETURNING `+trustManifestCols,
		digest, keyCount, bundleCount, string(manifest), string(raw), signature, actorID))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrSecurityTrustManifestExists
		}
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "trust_manifest_recorded",
		Message: "signed trust manifest recorded for review",
		Detail: map[string]any{"manifest_id": m.ID, "digest": m.Digest, "key_count": m.KeyCount,
			"bundle_count": m.BundleCount, "actor_id": actorID},
	}); err != nil {
		return nil, err
	}
	return m, tx.Commit()
}

// ListSecurityTrustManifests returns recorded manifests newest first.
func (d *DB) ListSecurityTrustManifests(limit int) ([]*SecurityTrustManifest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+trustManifestCols+` FROM security_trust_manifests
		ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityTrustManifest{}
	for rows.Next() {
		m, err := scanTrustManifest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
