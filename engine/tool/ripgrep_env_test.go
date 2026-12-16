//go:build !windows

package tool

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRipgrepAndNpmLookupExcludeControllerCredentials(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "child-audit")
	script := `#!/bin/sh
if [ -n "$ANTIFOX_PG_DSN" ] || [ -n "$PGPASSWORD" ] ||
  [ -n "$GITHUB_TOKEN" ] || [ "$AWS_REGION" != "eu-west-1" ]; then
  echo unsafe >> "$CHILD_AUDIT_FILE"
  exit 47
fi
echo "$1" >> "$CHILD_AUDIT_FILE"
if [ "$1" = root ]; then
  echo "$CHILD_ROOT"
else
  echo synthetic-hit
fi
`
	for _, name := range []string{"rg", "npm"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CHILD_AUDIT_FILE", audit)
	t.Setenv("CHILD_ROOT", dir)
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-controller-dsn")
	t.Setenv("PGPASSWORD", "synthetic-controller-password")
	t.Setenv("GITHUB_TOKEN", "synthetic-controller-token")
	if _, ok := runWithRipgrep(filepath.Join(dir, "rg"), ripgrepReq{
		root: dir, pattern: "synthetic",
	}, nil); !ok {
		t.Fatal("sanitized ripgrep child could not run")
	}
	if got := npmGlobalRipgrep(); got != "" {
		t.Fatal("fixture unexpectedly installed ripgrep")
	}
	if got := installRipgrepViaNpm(); got != filepath.Join(dir, "rg") {
		t.Fatalf("fixture npm install did not preserve ripgrep resolution: %q", got)
	}
	data, err := os.ReadFile(audit)
	if err != nil || string(data) != "--color\nroot\ninstall\n" {
		t.Fatalf("unexpected rg/npm audit: %q %v", data, err)
	}
}
