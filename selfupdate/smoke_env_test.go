//go:build !windows

package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSmokeTestExcludesControllerCredentials(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "synthetic-update")
	audit := filepath.Join(dir, "smoke-audit")
	script := `#!/bin/sh
if [ "$ANTIFOX_SELFUPDATE_SMOKE" != 1 ] ||
  [ -n "$ANTIFOX_PG_DSN" ] || [ -n "$PGPASSWORD" ] ||
  [ -n "$GITHUB_TOKEN" ] || [ "$AWS_REGION" != "eu-west-1" ]; then
  exit 47
fi
echo smoke > "$SMOKE_AUDIT_FILE"
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMOKE_AUDIT_FILE", audit)
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-controller-dsn")
	t.Setenv("PGPASSWORD", "synthetic-controller-password")
	t.Setenv("GITHUB_TOKEN", "synthetic-controller-token")
	t.Setenv("AWS_REGION", "eu-west-1")
	if err := smokeTest(bin); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(audit); err != nil || string(data) != "smoke\n" {
		t.Fatalf("smoke child did not run successfully: %q %v", data, err)
	}
}
