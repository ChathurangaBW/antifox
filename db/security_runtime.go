package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

const emergencyStopKey = "runtime_emergency_stopped"

// EmergencyStopped reads the durable stop switch for each prospective tool
// call. An unreadable or malformed setting must be treated as a failure by the
// caller, never as permission to run the tool.
func (d *DB) EmergencyStopped(ctx context.Context) (bool, error) {
	var value string
	err := d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, emergencyStopKey).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, errors.New("invalid emergency stop state")
	}
}

// EmergencyStopRuntime revokes every issued session token and disables all
// intelligence sources, freezes new tool calls and pauses non-terminal tasks
// in one audited transaction. It does not delete data or change roles.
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
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true')
		ON CONFLICT (key) DO UPDATE SET value='true', updated_at=now()`, emergencyStopKey); err != nil {
		return 0, 0, err
	}
	if _, err := tx.Exec(`UPDATE tasks SET paused=true
		WHERE deleted_at IS NULL AND status NOT IN ('done','failed','timeout')`); err != nil {
		return 0, 0, err
	}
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

// ResumeEmergencyRuntime lifts only the global tool-call freeze. Tasks remain
// paused and feeds disabled until an operator explicitly reviews and resumes
// them. Requires a fresh administrator session after EmergencyStopRuntime.
func (d *DB) ResumeEmergencyRuntime(actorID, actorName, reason string) error {
	reason = strings.TrimSpace(reason)
	if actorID == "" || actorName == "" || reason == "" || len(reason) > 256 {
		return errors.New("emergency recovery requires an actor and a bounded reason")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE settings SET value='false', updated_at=now()
		WHERE key=$1 AND value='true'`, emergencyStopKey); err != nil {
		return err
	}
	if err := insertAuditTx(tx, AuditEntry{
		Actor: actorName, Category: "security", Action: "emergency_resume",
		Message: "runtime emergency stop cleared",
		Detail:  map[string]any{"reason": reason, "actor_id": actorID},
	}); err != nil {
		return err
	}
	return tx.Commit()
}
