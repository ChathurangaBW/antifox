//go:build !windows

package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestToolVersionProbeDoesNotInheritControllerCredentials(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "synthetic-version-probe")
	script := `#!/bin/sh
if [ -n "$ANTIFOX_PG_DSN" ] || [ -n "$PGPASSWORD" ] ||
  [ -n "$GITHUB_TOKEN" ] || [ "$AWS_REGION" != "eu-west-1" ]; then
  exit 47
fi
echo "synthetic-version-1"
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-controller-dsn")
	t.Setenv("PGPASSWORD", "synthetic-controller-password")
	t.Setenv("GITHUB_TOKEN", "synthetic-controller-token")
	t.Setenv("AWS_REGION", "eu-west-1")
	status := CheckKaliToolStatus(context.Background(), KaliToolSpec{
		Key: "synthetic-probe", Binary: filepath.Base(bin), VersionArgs: []string{"--version"},
	}, true)
	if !status.Installed || status.Version != "synthetic-version-1" {
		t.Fatalf("version probe did not run with filtered environment: %+v", status)
	}
}
