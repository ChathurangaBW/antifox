package db

import (
	"database/sql"
	"errors"
	"time"
)

var ErrFindingEvidenceChanged = errors.New("the evidence changed or this finding is unavailable")

type FindingReview struct {
	ID              int64     `json:"id,string"`
	EvidenceVersion string    `json:"evidence_version"`
	Reviewer        string    `json:"reviewer"`
	Verdict         string    `json:"verdict"`
	Note            string    `json:"note"`
	CreatedAt       time.Time `json:"created_at"`
}

type FindingReviewHistory struct {
	EvidenceVersion string          `json:"evidence_version"`
	Reviews         []FindingReview `json:"reviews"`
}

// The version covers record contents and evidence references, not the bytes of
// an external traffic store or filesystem. It is evaluated in one SQL snapshot.
const findingReviewVersionSQL = `WITH current_finding AS (
	SELECT f.id, encode(sha256(convert_to(jsonb_build_object(
		'summary', f.summary,
		'evidence', f.evidence,
		'reproduction', f.reproduction,
		'quotes', f.evidence_quotes,
		'proof_level', f.poe_level,
		'attachments', COALESCE((
			SELECT jsonb_agg(jsonb_build_array(e.id,e.filename,e.caption,e.step_index,e.sort_order) ORDER BY e.id)
			FROM finding_evidence e WHERE e.node_id=f.node_id
		), '[]'::jsonb),
		'traffic', COALESCE((
			SELECT jsonb_agg(jsonb_build_array(t.exchange_id,t.source,extract(epoch FROM t.created_at)) ORDER BY t.exchange_id)
			FROM finding_traffic t WHERE t.node_id=f.node_id
		), '[]'::jsonb)
	)::text, 'UTF8')), 'hex') AS version,
	COALESCE((
		SELECT jsonb_agg(ref) FROM (
			SELECT jsonb_build_object('attachment',e.id) AS ref FROM finding_evidence e WHERE e.node_id=f.node_id
			UNION ALL
			SELECT jsonb_build_object('traffic',t.exchange_id) FROM finding_traffic t WHERE t.node_id=f.node_id
		) linked
	), '[]'::jsonb) AS refs
	FROM findings f WHERE f.node_id=$1
	ORDER BY f.id DESC LIMIT 1
) `

func (d *DB) FindingReviewHistory(nodeID int64) (*FindingReviewHistory, error) {
	rows, err := d.Query(findingReviewVersionSQL+`
		SELECT f.version, r.id, r.evidence_version, r.reviewer, r.verdict, r.note, r.created_at
		FROM current_finding f LEFT JOIN finding_reviews r ON r.finding_id=f.id
		ORDER BY r.id DESC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var history *FindingReviewHistory
	for rows.Next() {
		var version string
		var id sql.NullInt64
		var evidenceVersion, reviewer, verdict, note sql.NullString
		var createdAt sql.NullTime
		if err := rows.Scan(&version, &id, &evidenceVersion, &reviewer, &verdict, &note, &createdAt); err != nil {
			return nil, err
		}
		if history == nil {
			history = &FindingReviewHistory{EvidenceVersion: version, Reviews: []FindingReview{}}
		}
		if id.Valid {
			history.Reviews = append(history.Reviews, FindingReview{
				ID: id.Int64, EvidenceVersion: evidenceVersion.String, Reviewer: reviewer.String,
				Verdict: verdict.String, Note: note.String, CreatedAt: createdAt.Time,
			})
		}
	}
	return history, rows.Err()
}

func (d *DB) RecordFindingReview(nodeID int64, version, reviewerID, reviewer, verdict, note string) error {
	result, err := d.Exec(findingReviewVersionSQL+`
		INSERT INTO finding_reviews(finding_id,evidence_version,evidence_refs,reviewer_id,reviewer,verdict,note)
		SELECT f.id, f.version, f.refs, $3, $4, $5, $6 FROM current_finding f
		LEFT JOIN LATERAL (
			SELECT r.evidence_refs, r.verdict FROM finding_reviews r
			WHERE r.finding_id=f.id AND r.verdict IN ('confirmed', 'not_confirmed')
			ORDER BY r.id DESC LIMIT 1
		) baseline ON true
		WHERE f.version=$2 AND ($5 <> 'fix_confirmed' OR
			(baseline.verdict='confirmed' AND NOT baseline.evidence_refs @> f.refs))`,
		nodeID, version, reviewerID, reviewer, verdict, note)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrFindingEvidenceChanged
	}
	return err
}
