//go:build !windows

package knowledge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPythonDocumentProbeAndExtractionDoNotInheritControllerCredentials(t *testing.T) {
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
if [ "$#" -eq 2 ]; then
  echo probe >> "$CHILD_AUDIT_FILE"
  exit 0
fi
echo extract >> "$CHILD_AUDIT_FILE"
echo synthetic-document-text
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
	for _, name := range []string{"sample.docx", "sample.pdf"} {
		got, err := ExtractText(name, []byte("synthetic-upload"))
		if err != nil || strings.TrimSpace(got) != "synthetic-document-text" {
			t.Fatalf("%s: text=%q err=%v", name, got, err)
		}
	}
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "probe\nextract\nprobe\nextract\n" {
		t.Fatalf("unexpected probe/extractor audit: %q", data)
	}
}
