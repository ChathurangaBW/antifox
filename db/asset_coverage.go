package db

import (
	"database/sql"
	"errors"
	"time"
)

// Asset problem domains and review statuses are fixed vocabularies.
var (
	AssetProblemDomains   = []string{"web", "network", "identity", "cloud", "mobile", "crypto", "osint"}
	AssetCoverageStatuses = []string{"uncovered", "in_progress", "covered"}
)

var (
	// ErrAssetNotFound reports a coverage request for an absent asset.
	ErrAssetNotFound = errors.New("asset not found")
	// ErrAssetCoverageInvalid reports an unknown domain, status or actor.
	ErrAssetCoverageInvalid = errors.New("invalid asset coverage")
)

// AssetDomainCoverage is one asset/domain review status.
type AssetDomainCoverage struct {
	AssetID   int64     `json:"asset_id"`
	Domain    string    `json:"domain"`
	Status    string    `json:"status"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

func validCoverage(domain, status string) bool {
	validDomain, validStatus := false, false
	for _, candidate := range AssetProblemDomains {
		if candidate == domain {
			validDomain = true
		}
	}
	for _, candidate := range AssetCoverageStatuses {
		if candidate == status {
			validStatus = true
		}
	}
	return validDomain && validStatus
}

func assetExists(tx interface {
	QueryRow(string, ...any) *sql.Row
}, assetID int64) error {
	var id int64
	if err := tx.QueryRow(`SELECT id FROM assets WHERE id=$1`, assetID).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAssetNotFound
		}
		return err
	}
	return nil
}

// SetAssetDomainCoverage upserts one domain status and records the actor.
func (d *DB) SetAssetDomainCoverage(assetID int64, domain, status, actorID, actorName string) (*AssetDomainCoverage, error) {
	if assetID <= 0 || !validCoverage(domain, status) || actorID == "" || actorName == "" {
		return nil, ErrAssetCoverageInvalid
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assetExists(tx, assetID); err != nil {
		return nil, err
	}
	var coverage AssetDomainCoverage
	if err := tx.QueryRow(`INSERT INTO asset_domain_coverage(asset_id,domain,status,updated_by)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (asset_id,domain) DO UPDATE
		SET status=EXCLUDED.status, updated_by=EXCLUDED.updated_by, updated_at=now()
		RETURNING asset_id,domain,status,updated_by,updated_at`,
		assetID, domain, status, actorID).Scan(&coverage.AssetID, &coverage.Domain, &coverage.Status,
		&coverage.UpdatedBy, &coverage.UpdatedAt); err != nil {
		return nil, err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "asset", Action: "asset_domain_coverage_updated",
		Message: "asset problem-domain coverage changed",
		Detail:  map[string]any{"asset_id": assetID, "domain": domain, "status": status, "actor_id": actorID},
	}); err != nil {
		return nil, err
	}
	return &coverage, tx.Commit()
}

// ListAssetDomainCoverage returns stored statuses for one asset, ordered by
// domain. A missing asset is an error, not an empty list.
func (d *DB) ListAssetDomainCoverage(assetID int64) ([]AssetDomainCoverage, error) {
	if assetID <= 0 {
		return nil, ErrAssetCoverageInvalid
	}
	if err := assetExists(d.DB, assetID); err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT asset_id,domain,status,updated_by,updated_at
		FROM asset_domain_coverage WHERE asset_id=$1 ORDER BY domain`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetDomainCoverage{}
	for rows.Next() {
		var coverage AssetDomainCoverage
		if err := rows.Scan(&coverage.AssetID, &coverage.Domain, &coverage.Status,
			&coverage.UpdatedBy, &coverage.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, coverage)
	}
	return out, rows.Err()
}
