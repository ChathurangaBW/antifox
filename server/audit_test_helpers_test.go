package server

import (
	"regexp"
	"sync"
	"testing"
)

// blockAuditCategory swaps the audit_logs table for one that rejects the given
// category, so any mutation that would record an audit row must roll back.
// The original table is restored by the returned function or test cleanup.
func blockAuditCategory(t *testing.T, m *Manager, category string) func() {
	t.Helper()
	if !regexp.MustCompile(`^[a-z_]+$`).MatchString(category) {
		t.Fatalf("invalid audit category %q", category)
	}
	const backup = "audit_logs_blocked_backup"
	var once sync.Once
	restore := func() {
		once.Do(func() {
			if _, err := m.pg.Exec(`DROP TABLE IF EXISTS audit_logs`); err != nil {
				t.Errorf("restore audit table drop: %v", err)
			}
			if _, err := m.pg.Exec(`ALTER TABLE IF EXISTS ` + backup + ` RENAME TO audit_logs`); err != nil {
				t.Errorf("restore audit table rename: %v", err)
			}
		})
	}
	t.Cleanup(restore)
	if _, err := m.pg.Exec(`DROP TABLE IF EXISTS ` + backup); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`ALTER TABLE audit_logs RENAME TO ` + backup); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`CREATE TABLE audit_logs (LIKE ` + backup + ` INCLUDING DEFAULTS)`); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`ALTER TABLE audit_logs ADD CHECK (category <> '` + category + `')`); err != nil {
		t.Fatal(err)
	}
	return restore
}
