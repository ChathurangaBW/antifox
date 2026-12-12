package db

import (
	"database/sql"
	"os"
	"testing"
)

func TestSearchOptOutOnUpgrade(t *testing.T) {
	dsn := os.Getenv("ANTIFOX_OPT_OUT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires an empty antifox_optout_fixture database")
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var isolated bool
	if err := conn.QueryRow(`SELECT current_database()='antifox_optout_fixture'
		AND to_regclass('agents') IS NULL AND to_regclass('settings') IS NULL`).Scan(&isolated); err != nil || !isolated {
		t.Fatal("expected empty disposable database", err)
	}
	// Leave the fixture empty for the next run: CI runs the suite twice
	// (plain and with the race detector) against the same database.
	defer func() { _, _ = conn.Exec(`DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public`) }()
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// Simulate the previous schema and a saved opt-out before first upgrade.
	if _, err := d.Exec(`ALTER TABLE agents ALTER COLUMN web_search SET DEFAULT false;
		UPDATE agents SET web_search=false WHERE builtin`); err != nil {
		t.Fatal(err)
	}
	if err := d.SetBool("web_search_enabled", false); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var total, enabled int
	if err := reopened.QueryRow(`SELECT count(*), count(*) FILTER (WHERE web_search)
		FROM agents WHERE builtin`).Scan(&total, &enabled); err != nil {
		t.Fatal(err)
	}
	if total == 0 || enabled != 0 || reopened.GetBool("web_search_enabled", true) {
		t.Fatal("upgrade did not preserve search opt-outs")
	}
	t.Logf("global opt-out and %d agent opt-outs preserved", total)
}
