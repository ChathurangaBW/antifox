package db

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// openScopedMCPTestDB gives a test a private PostgreSQL schema so seeded MCP
// rows can be inspected/mutated without touching the shared test database.
func openScopedMCPTestDB(t *testing.T) (*DB, string) {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	owner, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { owner.Close() })

	schema := fmt.Sprintf("mcp_seed_%d", time.Now().UnixNano())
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
	pg, err := Open(scoped)
	if err != nil {
		t.Fatalf("open scoped database: %v", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg, scoped
}

func mcpServersByName(t *testing.T, d *DB) map[string]*MCPServer {
	t.Helper()
	list, err := d.ListMCP()
	if err != nil {
		t.Fatalf("list MCP servers: %v", err)
	}
	out := make(map[string]*MCPServer, len(list))
	for _, s := range list {
		out[s.Name] = s
	}
	return out
}

func decodeMCPArgs(t *testing.T, s *MCPServer) []string {
	t.Helper()
	var args []string
	if err := json.Unmarshal(s.Args, &args); err != nil {
		t.Fatalf("%s args %s: %v", s.Name, s.Args, err)
	}
	return args
}

func assertArgs(t *testing.T, s *MCPServer, want ...string) {
	t.Helper()
	got := decodeMCPArgs(t, s)
	if len(got) != len(want) {
		t.Fatalf("%s args = %v, want %v", s.Name, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s args = %v, want %v", s.Name, got, want)
		}
	}
}

func TestFreshOpenSeedsInstalledMCPBinaries(t *testing.T) {
	d, _ := openScopedMCPTestDB(t)
	servers := mcpServersByName(t, d)

	browser := servers["browser"]
	if browser == nil {
		t.Fatal("browser MCP seed missing")
	}
	if browser.Transport != "stdio" || browser.Command != seededBrowserMCPCommand || !browser.Enabled {
		t.Fatalf("browser seed wrong: %+v", browser)
	}
	assertArgs(t, browser, "--headless")

	fs := servers["filesystem"]
	if fs == nil {
		t.Fatal("filesystem MCP seed missing")
	}
	if fs.Transport != "stdio" || fs.Command != seededFilesystemMCPCommand || !fs.Enabled {
		t.Fatalf("filesystem seed wrong: %+v", fs)
	}
	assertArgs(t, fs, "/tmp/antifox-fs")

	gh := servers["github"]
	if gh == nil {
		t.Fatal("github MCP seed missing")
	}
	if gh.Transport != "stdio" || gh.Command != seededGithubMCPCommand || gh.Enabled {
		t.Fatalf("github seed wrong: %+v", gh)
	}
	assertArgs(t, gh)
	var env map[string]string
	if err := json.Unmarshal(gh.Env, &env); err != nil {
		t.Fatalf("github env %s: %v", gh.Env, err)
	}
	if _, ok := env["GITHUB_PERSONAL_ACCESS_TOKEN"]; !ok {
		t.Fatalf("github env missing token placeholder: %v", env)
	}

	for name, s := range servers {
		if s.Command == "npx" {
			t.Fatalf("%s still seeded with npx", name)
		}
	}
}

func TestOpenMigratesLegacyNpxMCPSeeds(t *testing.T) {
	d, scoped := openScopedMCPTestDB(t)
	if _, err := d.Exec(`UPDATE mcp_servers SET command='npx', args=$1 WHERE name='browser'`,
		`["@playwright/mcp","--headless","--proxy-server","http://127.0.0.1:8080"]`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE mcp_servers SET command='npx', args=$1 WHERE name='filesystem'`,
		`["@modelcontextprotocol/server-filesystem","/custom/sandbox"]`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE mcp_servers SET command='npx', args=$1, env=$2, enabled=true WHERE name='github'`,
		`["@modelcontextprotocol/server-github"]`, `{"GITHUB_PERSONAL_ACCESS_TOKEN":"ghp_fixture"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SaveMCP(&MCPServer{
		Name: "custom-npx", Transport: "stdio", Command: "npx",
		Args: json.RawMessage(`["@playwright/mcp","--headless"]`), Env: json.RawMessage(`{}`), Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(scoped)
	if err != nil {
		t.Fatalf("reopen migrated database: %v", err)
	}
	servers := mcpServersByName(t, reopened)

	browser := servers["browser"]
	if browser.Command != seededBrowserMCPCommand {
		t.Fatalf("browser command = %q, want %q", browser.Command, seededBrowserMCPCommand)
	}
	assertArgs(t, browser, "--headless", "--proxy-server", "http://127.0.0.1:8080")

	fs := servers["filesystem"]
	if fs.Command != seededFilesystemMCPCommand {
		t.Fatalf("filesystem command = %q, want %q", fs.Command, seededFilesystemMCPCommand)
	}
	assertArgs(t, fs, "/custom/sandbox")

	gh := servers["github"]
	if gh.Command != seededGithubMCPCommand || !gh.Enabled {
		t.Fatalf("github migration lost command/enabled: %+v", gh)
	}
	assertArgs(t, gh)
	var env map[string]string
	if err := json.Unmarshal(gh.Env, &env); err != nil {
		t.Fatalf("github env %s: %v", gh.Env, err)
	}
	if env["GITHUB_PERSONAL_ACCESS_TOKEN"] != "ghp_fixture" {
		t.Fatalf("github env not preserved: %v", env)
	}

	custom := servers["custom-npx"]
	if custom == nil || custom.Command != "npx" {
		t.Fatalf("custom MCP row was modified: %+v", custom)
	}
	assertArgs(t, custom, "@playwright/mcp", "--headless")
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	// Idempotent second open.
	idem, err := Open(scoped)
	if err != nil {
		t.Fatal(err)
	}
	assertArgs(t, mcpServersByName(t, idem)["browser"], "--headless", "--proxy-server", "http://127.0.0.1:8080")
	if err := idem.Close(); err != nil {
		t.Fatal(err)
	}

	// A row pointing npx at a different package is an operator customization and
	// must not be rewritten.
	if _, err := d.Exec(`UPDATE mcp_servers SET command='npx', args=$1 WHERE name='filesystem'`,
		`["some-other-mcp","/x"]`); err != nil {
		t.Fatal(err)
	}
	kept, err := Open(scoped)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	servers = mcpServersByName(t, kept)
	fs = servers["filesystem"]
	if fs.Command != "npx" {
		t.Fatalf("custom npx package was rewritten to %q", fs.Command)
	}
	assertArgs(t, fs, "some-other-mcp", "/x")
}

func TestMigratedLegacyMCPArgs(t *testing.T) {
	cases := []struct {
		name    string
		command string
		raw     string
		pkg     string
		want    string
		ok      bool
	}{
		{"package only", "npx", `["@modelcontextprotocol/server-github"]`, "@modelcontextprotocol/server-github", `[]`, true},
		{"extra flags preserved", "npx", `["@playwright/mcp","--headless","--proxy-server","http://x"]`, "@playwright/mcp", `["--headless","--proxy-server","http://x"]`, true},
		{"non npx untouched", "/usr/local/bin/playwright-mcp", `["--headless"]`, "@playwright/mcp", "", false},
		{"wrong package untouched", "npx", `["@other/package","--headless"]`, "@playwright/mcp", "", false},
		{"empty args untouched", "npx", `[]`, "@playwright/mcp", "", false},
		{"malformed json untouched", "npx", `not-json`, "@playwright/mcp", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := migratedLegacyMCPArgs(tc.command, []byte(tc.raw), tc.pkg)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (args=%s)", ok, tc.ok, got)
			}
			if ok && string(got) != tc.want {
				t.Fatalf("args = %s, want %s", got, tc.want)
			}
		})
	}
}
