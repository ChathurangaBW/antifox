package server

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Fixture executables only inspect their environment. No package manager,
// network installer, assessment tool or arbitrary download is invoked.
func TestInstallerChildFiltersControllerCredentials(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses a POSIX shell")
	}
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-controller-dsn")
	t.Setenv("ANTIFOX_SECRET_KEY_PATH", "synthetic-secret-path")
	t.Setenv("PGPASSWORD", "synthetic-password")
	t.Setenv("GH_TOKEN", "synthetic-github-token")
	t.Setenv("FIXTURE_ALLOWED", "inherited")
	fixture := filepath.Join(t.TempDir(), "env-fixture")
	content := `#!/bin/sh
set -eu
test -z "${ANTIFOX_PG_DSN+x}"
test -z "${ANTIFOX_SECRET_KEY_PATH+x}"
test -z "${PGPASSWORD+x}"
test -z "${GH_TOKEN+x}"
test "$FIXTURE_ALLOWED" = inherited
test "$1" = --version
printf "inert fixture version 1\n"
`
	if err := os.WriteFile(fixture, []byte(content), 0700); err != nil {
		t.Fatal(err)
	}
	status := CheckKaliToolStatus(context.Background(), KaliToolSpec{
		Key: "synthetic-environment-fixture", Binary: fixture,
		VersionArgs: []string{"--version"},
	}, true)
	if !status.Installed || status.Version != "inert fixture version 1" {
		t.Fatalf("actual version probe inherited credentials: %+v", status)
	}
	for _, stage := range []string{"post-install", "git", "pip", "apt"} {
		t.Run(stage, func(t *testing.T) {
			cmd := installerCommand(context.Background(), fixture, "--version")
			for _, entry := range cmd.Environ() {
				if strings.HasPrefix(entry, "ANTIFOX_") || strings.HasPrefix(entry, "PGPASSWORD=") ||
					strings.HasPrefix(entry, "GH_TOKEN=") {
					t.Fatal("installer command inherited a controller credential key")
				}
			}
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != "inert fixture version 1\n" {
				t.Fatalf("filtered child fixture failed: %v %q", err, out)
			}
		})
	}
}
