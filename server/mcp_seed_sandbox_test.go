package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "antifox/db"
)

func openScopedSandboxTestDB(t *testing.T) *pgdb.DB {
	t.Helper()
	dsn, _, err := pgdb.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	owner, err := pgdb.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { owner.Close() })

	schema := fmt.Sprintf("mcp_sandbox_%d", time.Now().UnixNano())
	if _, err := owner.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = owner.Exec(`DROP SCHEMA ` + schema + ` CASCADE`) })

	scoped := dsn
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		parsed, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		query := parsed.Query()
		query.Set("search_path", schema+",public")
		parsed.RawQuery = query.Encode()
		scoped = parsed.String()
	} else {
		scoped += " search_path=" + schema + ",public"
	}
	pg, err := pgdb.Open(scoped)
	if err != nil {
		t.Fatalf("open scoped database: %v", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

func sandboxMCP(t *testing.T, pg *pgdb.DB) *pgdb.MCPServer {
	t.Helper()
	servers, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		if s.Name == "filesystem" {
			return s
		}
	}
	t.Fatal("filesystem MCP missing from seeded rows")
	return nil
}

func sandboxArgs(t *testing.T, s *pgdb.MCPServer) []string {
	t.Helper()
	var args []string
	if err := json.Unmarshal(s.Args, &args); err != nil {
		t.Fatalf("filesystem args %s: %v", s.Args, err)
	}
	return args
}

func TestEnsureFilesystemMCPSandboxSelfHealsSeed(t *testing.T) {
	pg := openScopedSandboxTestDB(t)
	m := &Manager{pg: pg, dir: t.TempDir()}

	fresh := sandboxMCP(t, pg)
	if fresh.Command != "/usr/local/bin/mcp-server-filesystem" {
		t.Fatalf("fresh filesystem command = %q", fresh.Command)
	}
	if got := sandboxArgs(t, fresh); len(got) != 1 || got[0] != "/tmp/antifox-fs" {
		t.Fatalf("fresh filesystem args = %v", got)
	}

	want := filepath.Join(m.dir, "fs-sandbox")
	m.ensureFilesystemMCPSandbox()
	got := sandboxArgs(t, sandboxMCP(t, pg))
	if len(got) != 1 || got[0] != want {
		t.Fatalf("migrated filesystem args = %v, want [%s]", got, want)
	}
	if info, err := os.Stat(want); err != nil || !info.IsDir() {
		t.Fatalf("sandbox dir %s not created: %v", want, err)
	}

	// A restored DB from another host carries its old .../fs-sandbox path.
	srv := sandboxMCP(t, pg)
	srv.Args = json.RawMessage(`["/foreign/data/fs-sandbox"]`)
	if _, err := pg.SaveMCP(srv); err != nil {
		t.Fatal(err)
	}
	m.ensureFilesystemMCPSandbox()
	got = sandboxArgs(t, sandboxMCP(t, pg))
	if len(got) != 1 || got[0] != want {
		t.Fatalf("stale host path args = %v, want [%s]", got, want)
	}

	// A genuinely custom directory is preserved and created if absent.
	custom := filepath.Join(t.TempDir(), "custom-sandbox")
	srv = sandboxMCP(t, pg)
	srv.Args = json.RawMessage(`["` + custom + `"]`)
	if _, err := pg.SaveMCP(srv); err != nil {
		t.Fatal(err)
	}
	m.ensureFilesystemMCPSandbox()
	got = sandboxArgs(t, sandboxMCP(t, pg))
	if len(got) != 1 || got[0] != custom {
		t.Fatalf("custom path changed to %v", got)
	}
	if info, err := os.Stat(custom); err != nil || !info.IsDir() {
		t.Fatalf("custom sandbox dir %s not created: %v", custom, err)
	}
}
