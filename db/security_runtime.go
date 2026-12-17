package db

import (
	"errors"
	"strings"
)

// EmergencyStopRuntime revokes every issued session token and disables all
// intelligence sources in one audited transaction. It does not delete data or
// change roles. A caller's own token is revoked too.
func (d *DB) EmergencyStopRuntime(actorID, actorName, reason string) (revoked, disabledSources int, err error) {
	reason = strings.TrimSpace(reason)
	if actorID == "" || actorName == "" || reason == "" || len(reason) > 256 {
		return 0, 0, errors.New("emergency stop requires an actor and a bounded reason")
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`UPDATE rbac_users SET token_version=token_version+1, updated_at=now()`)
	if err != nil {
		return 0, 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	revoked = int(n)
	res, err = tx.Exec(`UPDATE sec_sources SET enabled=false WHERE enabled`)
	if err != nil {
		return 0, 0, err
	}
	n, err = res.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	disabledSources = int(n)
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "emergency_stop",
		Message: "runtime emergency stop executed",
		Detail: map[string]any{"reason": reason, "revoked_sessions": revoked,
			"disabled_sources": disabledSources, "actor_id": actorID},
	}); err != nil {
		return 0, 0, err
	}
	return revoked, disabledSources, tx.Commit()
}
