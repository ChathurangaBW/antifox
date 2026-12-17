package db

import (
	"database/sql"
	"errors"
	"sort"
	"strings"
)

// SetSecuritySettingsAudited persists security-related settings and their
// actor-attributed audit rows in one transaction. An audit failure rolls the
// settings back so a security change never lands without its audit record.
func (d *DB) SetSecuritySettingsAudited(values map[string]string, actorID, actorName, ip string) error {
	if strings.TrimSpace(actorID) == "" || strings.TrimSpace(actorName) == "" || len(values) == 0 {
		return errors.New("audited security settings update requires an actor and at least one setting")
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		if strings.TrimSpace(key) == "" {
			return errors.New("audited security settings update requires non-empty setting keys")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range keys {
		var previous string
		err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&previous)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		hadPrevious := err == nil
		value := values[key]
		if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,$2)
			ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, key, value); err != nil {
			return err
		}
		detail := map[string]any{"key": key, "new": value, "actor_id": actorID}
		if hadPrevious {
			detail["old"] = previous
		}
		if err := insertAuditTx(tx, AuditEntry{
			Actor: actorName, IP: ip, Category: "security", Action: "security_setting_updated",
			Message: "security setting updated", Detail: detail,
		}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
