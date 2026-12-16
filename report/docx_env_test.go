//go:build !windows

package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportPythonProbesAndRendererDoNotInheritControllerCredentials(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "child-audit")
	py := filepath.Join(dir, "python3")
	script := `#!/bin/sh
if [ -n "$ANTIFOX_PG_DSN" ] || [ -n "$PGPASSWORD" ] || [ -n "$GITHUB_TOKEN" ]; then
  echo leaked >> "$CHILD_AUDIT_FILE"
  exit 47
fi
if [ "$AWS_REGION" != "eu-west-1" ]; then
  echo missing-region >> "$CHILD_AUDIT_FILE"
  exit 48
fi
if [ "$1" = "-c" ]; then
  echo probe >> "$CHILD_AUDIT_FILE"
  exit 0
fi
echo render >> "$CHILD_AUDIT_FILE"
: > "$3"
`
	if err := os.WriteFile(py, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CHILD_AUDIT_FILE", audit)
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-controller-dsn")
	t.Setenv("PGPASSWORD", "synthetic-controller-password")
	t.Setenv("GITHUB_TOKEN", "synthetic-controller-token")
	// A pre-existing project venv must not bypass this fixture's interpreter.
	if got := findPython(); got != py {
		t.Skipf("project venv takes precedence over test PATH: %s", got)
	}
	if !PythonAvailable() {
		t.Fatal("sanitized child could not pass python-docx probe")
	}
	path, err := GenerateDocx(context.Background(), nil, &GenInput{}, t.TempDir(), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "leaked") || strings.Contains(string(data), "missing-region") ||
		!strings.Contains(string(data), "probe\n") || !strings.Contains(string(data), "render\n") {
		t.Fatalf("unexpected probe/render audit: %q", data)
	}
}
