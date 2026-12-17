package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

type SecurityIntelDecision struct {
	ID             int64     `json:"id"`
	SourceID       *int64    `json:"source_id,omitempty"`
	Kind           string    `json:"kind"`
	Subject        string    `json:"subject"`
	Verdict        string    `json:"verdict"`
	PriorID        *int64    `json:"prior_id,omitempty"`
	ActorID        string    `json:"actor_id"`
	CreatedAt      time.Time `json:"created_at"`
	IndicatorCount int       `json:"indicator_count"`
}

// IntelIndicator is one parsed, quarantined indicator value. It is review
// data only: it is never matched at runtime.
type IntelIndicator struct {
	Kind  string
	Value string
}

const maxIntelIndicators = 10000

var intelIndicatorKinds = map[string]bool{
	"ipv4": true, "ipv6": true, "domain": true, "url": true,
	"email": true, "md5": true, "sha1": true, "sha256": true,
}

var ErrSecurityIntelState = errors.New("intelligence decision is invalid or not current")

const intelDecisionCols = `id,source_id,kind,subject,verdict,prior_id,actor_id,created_at`

func scanIntelDecision(row interface{ Scan(...any) error }) (*SecurityIntelDecision, error) {
	var d SecurityIntelDecision
	err := row.Scan(&d.ID, &d.SourceID, &d.Kind, &d.Subject, &d.Verdict, &d.PriorID, &d.ActorID, &d.CreatedAt)
	return &d, err
}

func (d *DB) ImportSecurityIntel(sourceID int64, subject, actorID, actorName string) (*SecurityIntelDecision, error) {
	return d.ImportSecurityIntelIndicators(sourceID, subject, actorID, actorName, nil)
}

// ImportSecurityIntelIndicators records a quarantined import decision and its
// parsed indicators in one transaction. Duplicate indicators for a source are
// ignored; IndicatorCount reports how many new rows were stored.
func (d *DB) ImportSecurityIntelIndicators(sourceID int64, subject, actorID, actorName string, indicators []IntelIndicator) (*SecurityIntelDecision, error) {
	subject = strings.TrimSpace(subject)
	if sourceID <= 0 || actorID == "" || actorName == "" ||
		subject == "" || utf8.RuneCountInString(subject) > 256 ||
		len(indicators) > maxIntelIndicators {
		return nil, ErrSecurityIntelState
	}
	for _, ind := range indicators {
		if !intelIndicatorKinds[ind.Kind] || ind.Value == "" || utf8.RuneCountInString(ind.Value) > 2048 {
			return nil, ErrSecurityIntelState
		}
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
	inserted, err := insertIntelIndicators(tx, sourceID, dec.ID, indicators)
	if err != nil {
		return nil, err
	}
	dec.IndicatorCount = inserted
	if err := auditIntelDecision(tx, actorName, "intel_imported", dec, inserted, false); err != nil {
		return nil, err
	}
	return dec, tx.Commit()
}

// insertIntelIndicators stores normalized values in quarantine. The unique
// source/kind/fingerprint key makes repeated pulls idempotent.
func insertIntelIndicators(tx *sql.Tx, sourceID, importID int64, indicators []IntelIndicator) (int, error) {
	if len(indicators) == 0 {
		return 0, nil
	}
	kinds := make([]string, 0, len(indicators))
	values := make([]string, 0, len(indicators))
	fingerprints := make([]string, 0, len(indicators))
	seen := make(map[string]struct{}, len(indicators))
	for _, ind := range indicators {
		sum := sha256.Sum256([]byte(ind.Kind + "\x00" + ind.Value))
		fp := hex.EncodeToString(sum[:])
		if _, dup := seen[fp]; dup {
			continue
		}
		seen[fp] = struct{}{}
		kinds = append(kinds, ind.Kind)
		values = append(values, ind.Value)
		fingerprints = append(fingerprints, fp)
	}
	res, err := tx.Exec(`INSERT INTO security_intel_indicators(source_id,import_id,kind,value,fingerprint)
		SELECT $1,$2,i.kind,i.value,i.fingerprint
		FROM unnest($3::text[],$4::text[],$5::text[]) AS i(kind,value,fingerprint)
		ON CONFLICT (source_id,kind,fingerprint) DO NOTHING`,
		sourceID, importID, kinds, values, fingerprints)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// ErrSecurityIntelTagConflict reports a verdict that contradicts operator tags.
var ErrSecurityIntelTagConflict = errors.New("verdict conflicts with indicator tags")

func (d *DB) RecordSecurityIntelVerdict(priorID int64, verdict, actorID, actorName string, override bool) (*SecurityIntelDecision, error) {
	if verdict != "allow" && verdict != "deny" && verdict != "promote" {
		return nil, ErrSecurityIntelState
	}
	return d.appendIntelDecision(priorID, "verdict", verdict, actorID, actorName, "intel_verdict", override)
}

func (d *DB) RollbackSecurityIntel(priorID int64, actorID, actorName string) (*SecurityIntelDecision, error) {
	return d.appendIntelDecision(priorID, "rollback", "rolled_back", actorID, actorName, "intel_rolled_back", false)
}

func (d *DB) appendIntelDecision(priorID int64, kind, verdict, actorID, actorName, action string, override bool) (*SecurityIntelDecision, error) {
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
	if kind == "verdict" && verdict != "promote" {
		root, err := intelImportRoot(tx, priorID)
		if err != nil {
			return nil, err
		}
		conflicts, err := intelConflictingTags(tx, root, verdict)
		if err != nil {
			return nil, err
		}
		if len(conflicts) > 0 && !override {
			return nil, fmt.Errorf("%w: %s", ErrSecurityIntelTagConflict, strings.Join(conflicts, ","))
		}
	}
	dec, err := scanIntelDecision(tx.QueryRow(`INSERT INTO security_intel_decisions
		(source_id,kind,subject,verdict,prior_id,actor_id) VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING `+intelDecisionCols, prior.SourceID, kind, prior.Subject, verdict, priorID, actorID))
	if err != nil {
		return nil, err
	}
	if err := auditIntelDecision(tx, actorName, action, dec, 0, override); err != nil {
		return nil, err
	}
	return dec, tx.Commit()
}

// intelImportRoot walks a decision's predecessor chain to its import record.
func intelImportRoot(tx *sql.Tx, decisionID int64) (int64, error) {
	current := decisionID
	for i := 0; i < 100; i++ {
		var kind string
		var prior *int64
		if err := tx.QueryRow(`SELECT kind,prior_id FROM security_intel_decisions WHERE id=$1`,
			current).Scan(&kind, &prior); err != nil {
			return 0, ErrSecurityIntelState
		}
		if kind == "import" {
			return current, nil
		}
		if prior == nil {
			return 0, ErrSecurityIntelState
		}
		current = *prior
	}
	return 0, ErrSecurityIntelState
}

// intelConflictingTags returns tags that contradict the requested verdict.
func intelConflictingTags(tx *sql.Tx, importID int64, verdict string) ([]string, error) {
	rows, err := tx.Query(`SELECT DISTINCT tag FROM security_intel_indicators, unnest(tags) AS tag
		WHERE import_id=$1 ORDER BY tag`, importID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var conflicts []string
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		if (verdict == "allow" && tag == "malicious") || (verdict == "deny" && tag == "benign") {
			conflicts = append(conflicts, tag)
		}
	}
	return conflicts, rows.Err()
}

func auditIntelDecision(tx *sql.Tx, actorName, action string, dec *SecurityIntelDecision, indicatorCount int, override bool) error {
	_, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security',$2,'success','intelligence decision recorded',
		jsonb_build_object('decision_id',$3::bigint,'kind',$4::text,'verdict',$5::text,
			'subject',$6::text,'actor_id',$7::text,'indicator_count',$8::int,'tag_override',$9::bool))`,
		actorName, action, dec.ID, dec.Kind, dec.Verdict, dec.Subject, dec.ActorID, indicatorCount, override)
	return err
}

func (d *DB) ListSecurityIntelDecisions() ([]*SecurityIntelDecision, error) {
	rows, err := d.Query(`SELECT ` + intelDecisionCols + `,
		(SELECT count(*) FROM security_intel_indicators si WHERE si.import_id = security_intel_decisions.id)
		FROM security_intel_decisions ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityIntelDecision{}
	for rows.Next() {
		var dec SecurityIntelDecision
		if err := rows.Scan(&dec.ID, &dec.SourceID, &dec.Kind, &dec.Subject, &dec.Verdict,
			&dec.PriorID, &dec.ActorID, &dec.CreatedAt, &dec.IndicatorCount); err != nil {
			return nil, err
		}
		out = append(out, &dec)
	}
	return out, rows.Err()
}

// SecurityIntelIndicator is one quarantined review value.
type SecurityIntelIndicator struct {
	ID        int64     `json:"id"`
	SourceID  int64     `json:"source_id"`
	ImportID  int64     `json:"import_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	Tags      []string  `json:"tags"`
	CreatedAt time.Time `json:"created_at"`
}

func splitTags(raw string) []string {
	out := []string{}
	for _, tag := range strings.Split(raw, ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			out = append(out, tag)
		}
	}
	return out
}

// ListSecurityIntelIndicators returns review values filtered by source and/or
// import decision, newest first. Values are inert data, never matched.
func (d *DB) ListSecurityIntelIndicators(sourceID, importID int64, limit, offset int) ([]*SecurityIntelIndicator, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	where := `WHERE tenant_id='default'`
	args := []any{}
	if sourceID > 0 {
		args = append(args, sourceID)
		where += fmt.Sprintf(` AND source_id=$%d`, len(args))
	}
	if importID > 0 {
		args = append(args, importID)
		where += fmt.Sprintf(` AND import_id=$%d`, len(args))
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM security_intel_indicators `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := d.Query(`SELECT id,source_id,import_id,kind,value,COALESCE(array_to_string(tags, ','),''),created_at
		FROM security_intel_indicators `+where+fmt.Sprintf(` ORDER BY id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*SecurityIntelIndicator{}
	for rows.Next() {
		var ind SecurityIntelIndicator
		var tags string
		if err := rows.Scan(&ind.ID, &ind.SourceID, &ind.ImportID, &ind.Kind, &ind.Value, &tags, &ind.CreatedAt); err != nil {
			return nil, 0, err
		}
		ind.Tags = splitTags(tags)
		out = append(out, &ind)
	}
	return out, total, rows.Err()
}

// SetSecurityIntelIndicatorTags replaces operator tags on one indicator and
// records the change atomically. Tags are review metadata, never detections.
func (d *DB) SetSecurityIntelIndicatorTags(id int64, tags []string, actorID, actorName string) (*SecurityIntelIndicator, error) {
	if id <= 0 || actorID == "" || actorName == "" {
		return nil, ErrSecurityIntelState
	}
	normalized, err := normalizeIndicatorTags(tags)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var ind SecurityIntelIndicator
	var stored string
	err = tx.QueryRow(`UPDATE security_intel_indicators SET tags=$2 WHERE id=$1
		RETURNING id,source_id,import_id,kind,value,COALESCE(array_to_string(tags, ','),''),created_at`,
		id, normalized).Scan(&ind.ID, &ind.SourceID, &ind.ImportID, &ind.Kind, &ind.Value, &stored, &ind.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecurityIntelState
	}
	if err != nil {
		return nil, err
	}
	ind.Tags = splitTags(stored)
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "intel_indicator_tagged",
		Message: "indicator review tags changed",
		Detail: map[string]any{"indicator_id": ind.ID, "import_id": ind.ImportID,
			"tags": ind.Tags, "actor_id": actorID},
	}); err != nil {
		return nil, err
	}
	return &ind, tx.Commit()
}

// normalizeIndicatorTags lowercases, deduplicates and bounds review tags.
func normalizeIndicatorTags(tags []string) ([]string, error) {
	if len(tags) > 16 {
		return nil, ErrSecurityIntelState
	}
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range tags {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" {
			continue
		}
		if len(tag) > 64 {
			return nil, ErrSecurityIntelState
		}
		for _, r := range tag {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return nil, ErrSecurityIntelState
			}
		}
		if !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	return out, nil
}
