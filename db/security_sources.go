package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

// SecuritySource exposes metadata only. No credential or ciphertext is
// serialized to an API response.
type SecuritySource struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	SourceType   string `json:"source_type"`
	SourceURI    string `json:"source_uri"`
	CollectionID string `json:"collection_id"`
	Enabled      bool   `json:"enabled"`
	AuthTokenSet bool   `json:"auth_token_set"`
	// Computed by the API at read time; never persisted or returned as a token.
	AuthTokenUnreadable bool `json:"auth_token_unreadable"`
}

var ErrSecuritySourceNotFound = errors.New("security source not found")

const securitySourceCols = `id,name,source_type,source_uri,collection_id,enabled,(auth_token <> '')`

// CreateSecuritySource accepts only credentials sealed by the server's
// per-instance key; registration is inert until a reviewed puller exists.
func (d *DB) CreateSecuritySource(name, sourceType, uri, collectionID, sealedToken, actorID, actorName string) (*SecuritySource, error) {
	name = strings.TrimSpace(name)
	uri = strings.TrimSpace(uri)
	collectionID = strings.TrimSpace(collectionID)
	parsed, uriErr := url.Parse(uri)
	if name == "" || utf8.RuneCountInString(name) > 128 || len(uri) > 2048 ||
		uriErr != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") ||
		parsed.User != nil ||
		(sourceType != "http" && sourceType != "taxii" && sourceType != "misp") ||
		(sealedToken != "" && !strings.HasPrefix(sealedToken, "enc:v1:")) ||
		(sourceType == "misp" && sealedToken == "") ||
		!validCollectionID(collectionID) ||
		(collectionID != "" && sourceType != "taxii") ||
		actorID == "" || actorName == "" {
		return nil, errors.New("invalid security source or sealed credential")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var s SecuritySource
	err = tx.QueryRow(`INSERT INTO sec_sources(name,source_type,source_uri,collection_id,auth_token)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+securitySourceCols,
		name, sourceType, uri, collectionID, sealedToken).Scan(
		&s.ID, &s.Name, &s.SourceType, &s.SourceURI, &s.CollectionID, &s.Enabled, &s.AuthTokenSet)
	if err != nil {
		return nil, err
	}
	if err := auditSecuritySourceMutation(tx, s.ID, actorID, actorName, "source_registered"); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &s, nil
}

func (d *DB) ListSecuritySources() ([]SecuritySource, error) {
	rows, err := d.Query(`SELECT ` + securitySourceCols + ` FROM sec_sources
		WHERE tenant_id='default' ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SecuritySource{}
	for rows.Next() {
		var s SecuritySource
		if err := rows.Scan(&s.ID, &s.Name, &s.SourceType, &s.SourceURI, &s.CollectionID, &s.Enabled, &s.AuthTokenSet); err != nil {
			return nil, err
		}
		result = append(result, s)
	}
	return result, rows.Err()
}

// ReplaceSecuritySourceToken rotates a credential or clears it for non-MISP
// sources. A nil token at the API layer should bypass this method entirely.
func (d *DB) ReplaceSecuritySourceToken(id int64, sealedToken, actorID, actorName string) (*SecuritySource, error) {
	if id <= 0 || actorID == "" || actorName == "" ||
		(sealedToken != "" && !strings.HasPrefix(sealedToken, "enc:v1:")) {
		return nil, errors.New("invalid sealed credential")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var s SecuritySource
	err = tx.QueryRow(`UPDATE sec_sources SET auth_token=$2 WHERE id=$1 AND tenant_id='default'
		AND (source_type <> 'misp' OR $2 <> '')
		RETURNING `+securitySourceCols, id, sealedToken).Scan(
		&s.ID, &s.Name, &s.SourceType, &s.SourceURI, &s.CollectionID, &s.Enabled, &s.AuthTokenSet)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecuritySourceNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := auditSecuritySourceMutation(tx, s.ID, actorID, actorName, "source_credential_rotated"); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &s, nil
}

func auditSecuritySourceMutation(tx *sql.Tx, sourceID int64, actorID, actorName, action string) error {
	_, err := tx.Exec(`INSERT INTO audit_logs(actor,category,action,result,message,detail)
		VALUES ($1,'security',$2,'success','intelligence source credential change',
			jsonb_build_object('source_id',$3::bigint,'actor_id',$4::text))`,
		actorName, action, sourceID, actorID)
	return err
}

// StoredSecuritySourceToken is for the internal puller, never a public handler.
// It rejects plaintext or malformed values rather than passing them through.
func (d *DB) StoredSecuritySourceToken(id int64) (string, error) {
	var stored string
	err := d.QueryRow(`SELECT auth_token FROM sec_sources WHERE id=$1 AND tenant_id='default'`, id).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrSecuritySourceNotFound
	}
	if err != nil {
		return "", err
	}
	if stored != "" && !strings.HasPrefix(stored, "enc:v1:") {
		return "", fmt.Errorf("security source %d has an unsealed credential", id)
	}
	return stored, nil
}

// validCollectionID keeps TAXII collection identifiers path-safe. Empty clears
// the selection.
func validCollectionID(id string) bool {
	if id == "" {
		return true
	}
	if len(id) > 256 {
		return false
	}
	for _, r := range id {
		if r != '-' && r != '_' && r != '.' && r != ':' &&
			(r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// SetSecuritySourceCollection records the TAXII collection chosen by an
// operator. It does not enable the source or start a scheduler.
func (d *DB) SetSecuritySourceCollection(id int64, collectionID, actorID, actorName string) (*SecuritySource, error) {
	collectionID = strings.TrimSpace(collectionID)
	if id <= 0 || !validCollectionID(collectionID) || actorID == "" || actorName == "" {
		return nil, errors.New("invalid TAXII collection")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var s SecuritySource
	err = tx.QueryRow(`UPDATE sec_sources SET collection_id=$2
		WHERE id=$1 AND tenant_id='default' AND source_type='taxii'
		RETURNING `+securitySourceCols, id, collectionID).Scan(
		&s.ID, &s.Name, &s.SourceType, &s.SourceURI, &s.CollectionID, &s.Enabled, &s.AuthTokenSet)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecuritySourceNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := auditSecuritySourceMutation(tx, s.ID, actorID, actorName, "source_collection_set"); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &s, nil
}
