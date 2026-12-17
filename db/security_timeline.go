package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"time"
)

const (
	timelineGenesis = "genesis"
	// maxTimelineSegmentRows bounds one sealing transaction.
	maxTimelineSegmentRows = 5000
)

// ErrTimelineEmpty reports a seal attempt with no new security audit rows.
var ErrTimelineEmpty = errors.New("no new security audit rows to seal")

// SecurityTimelineSegment is one sealed link of the audit hash chain.
type SecurityTimelineSegment struct {
	ID          int64     `json:"id"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
	Digest      string    `json:"digest"`
	AuditCount  int       `json:"audit_count"`
	HeadAuditID int64     `json:"head_audit_id"`
	SealedBy    string    `json:"sealed_by"`
	CreatedAt   time.Time `json:"created_at"`
}

const timelineCols = `id,prev_hash,hash,digest,audit_count,head_audit_id,sealed_by,created_at`

func scanTimelineSegment(row interface{ Scan(...any) error }) (*SecurityTimelineSegment, error) {
	var s SecurityTimelineSegment
	err := row.Scan(&s.ID, &s.PrevHash, &s.Hash, &s.Digest, &s.AuditCount, &s.HeadAuditID, &s.SealedBy, &s.CreatedAt)
	return &s, err
}

func segmentHash(prev, digest string, count int, head int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("antifox-timeline-v1\n%s\n%s\n%d\n%d", prev, digest, count, head)))
	return hex.EncodeToString(sum[:])
}

// writeAuditDigest folds one audit row into outer. Detail stays hashed.
func writeAuditDigest(outer hash.Hash, id int64, at time.Time, actor, category, action, result, ip, message string, detail []byte) {
	canonical := fmt.Sprintf("%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		id, at.UTC().Format(time.RFC3339Nano), actor, category, action, result, ip, message, detail)
	inner := sha256.Sum256([]byte(canonical))
	_, _ = outer.Write(inner[:])
}

// auditDigest accumulates canonical digests of security audit rows in
// (afterID, throughID]. Only the digest is retained, never the detail.
func (d *DB) auditDigest(afterID, throughID int64) (count int, digest string, err error) {
	rows, err := d.Query(`SELECT id,created_at,actor,category,action,result,ip,message,detail
		FROM audit_logs WHERE category='security' AND id>$1 AND id<=$2 ORDER BY id`, afterID, throughID)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	outer := sha256.New()
	for rows.Next() {
		var id int64
		var at time.Time
		var actor, category, action, result, ip, message string
		var detail []byte
		if err := rows.Scan(&id, &at, &actor, &category, &action, &result, &ip, &message, &detail); err != nil {
			return 0, "", err
		}
		writeAuditDigest(outer, id, at, actor, category, action, result, ip, message, detail)
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, "", err
	}
	return count, hex.EncodeToString(outer.Sum(nil)), nil
}

// SealSecurityTimeline appends one chain segment covering new security audit
// rows. Concurrent seals are serialized by an advisory lock.
func (d *DB) SealSecurityTimeline(actorID, actorName string) (*SecurityTimelineSegment, error) {
	if actorID == "" || actorName == "" {
		return nil, errors.New("sealing requires an actor")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext('security-timeline'))`); err != nil {
		return nil, err
	}
	prev := timelineGenesis
	var head int64
	err = tx.QueryRow(`SELECT hash,head_audit_id FROM security_timeline_segments ORDER BY id DESC LIMIT 1`).Scan(&prev, &head)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	rows, err := tx.Query(`SELECT id,created_at,actor,category,action,result,ip,message,detail
		FROM audit_logs WHERE category='security' AND id>$1 ORDER BY id LIMIT $2`, head, maxTimelineSegmentRows)
	if err != nil {
		return nil, err
	}
	outer := sha256.New()
	count := 0
	last := head
	for rows.Next() {
		var id int64
		var at time.Time
		var actor, category, action, result, ip, message string
		var detail []byte
		if err := rows.Scan(&id, &at, &actor, &category, &action, &result, &ip, &message, &detail); err != nil {
			rows.Close()
			return nil, err
		}
		writeAuditDigest(outer, id, at, actor, category, action, result, ip, message, detail)
		count++
		last = id
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if count == 0 {
		return nil, ErrTimelineEmpty
	}
	digest := hex.EncodeToString(outer.Sum(nil))
	hash := segmentHash(prev, digest, count, last)
	seg, err := scanTimelineSegment(tx.QueryRow(`INSERT INTO security_timeline_segments
		(prev_hash,hash,digest,audit_count,head_audit_id,sealed_by)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+timelineCols,
		prev, hash, digest, count, last, actorName))
	if err != nil {
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "timeline_sealed",
		Message: "security audit timeline segment sealed",
		Detail:  map[string]any{"segment_id": seg.ID, "audit_count": count, "head_audit_id": last, "actor_id": actorID},
	}); err != nil {
		return nil, err
	}
	return seg, tx.Commit()
}

// ListSecurityTimelineSegments returns segments newest first.
func (d *DB) ListSecurityTimelineSegments(limit int) ([]*SecurityTimelineSegment, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+timelineCols+` FROM security_timeline_segments ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityTimelineSegment{}
	for rows.Next() {
		seg, err := scanTimelineSegment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, seg)
	}
	return out, rows.Err()
}

// VerifySecurityTimeline recomputes every link and re-digests the exact audit
// rows covered by each segment. A deleted or edited audit row breaks the chain.
func (d *DB) VerifySecurityTimeline() (bool, error) {
	rows, err := d.Query(`SELECT ` + timelineCols + ` FROM security_timeline_segments ORDER BY id`)
	if err != nil {
		return false, err
	}
	var segments []*SecurityTimelineSegment
	for rows.Next() {
		seg, err := scanTimelineSegment(rows)
		if err != nil {
			rows.Close()
			return false, err
		}
		segments = append(segments, seg)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	rows.Close()
	prev := timelineGenesis
	prevHead := int64(0)
	for _, seg := range segments {
		if seg.PrevHash != prev || seg.HeadAuditID <= prevHead {
			return false, nil
		}
		count, digest, err := d.auditDigest(prevHead, seg.HeadAuditID)
		if err != nil {
			return false, err
		}
		if count != seg.AuditCount || digest != seg.Digest ||
			segmentHash(prev, seg.Digest, seg.AuditCount, seg.HeadAuditID) != seg.Hash {
			return false, nil
		}
		prev = seg.Hash
		prevHead = seg.HeadAuditID
	}
	return true, nil
}
