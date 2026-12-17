package server

import (
	"context"
	"errors"
	"os"
	"os/exec"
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
echo ran > "$FIXTURE_MARKER"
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
	if !status.Installed || status.Version != "" ||
		!strings.Contains(status.Message, "version probe unavailable") {
		t.Fatalf("unisolated version probe was not refused: %+v", status)
	}
	marker := filepath.Join(t.TempDir(), "installer-ran")
	t.Setenv("FIXTURE_MARKER", marker)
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
			if !errors.Is(err, ErrInstallerIsolationUnavailable) || len(out) != 0 {
				t.Fatalf("installer helper started a child: %v %q", err, out)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("installer child ran: %v", err)
			}
		})
	}
}

func TestRuntimeInstallFailsClosedBeforeFilesystemOrChildAccess(t *testing.T) {
	catalog := KaliToolCatalog()
	if len(catalog) == 0 {
		t.Fatal("empty tool catalog")
	}
	// The controller can read this canary, but no installer may be launched
	// under the same identity to do so. The failed request must not even create
	// the bin/tools directory or mutate the fixture secret.
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secrets, 0700); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(secrets, "secret.key")
	if err := os.WriteFile(canary, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"install", "update", ""} {
		t.Run("action="+action, func(t *testing.T) {
			status, err := InstallOrUpdateKaliTool(context.Background(), dir, catalog[0].Key, action)
			if !errors.Is(err, ErrInstallerIsolationUnavailable) ||
				status.Key != catalog[0].Key || status.Message != ErrInstallerIsolationUnavailable.Error() {
				t.Fatalf("runtime installer did not refuse missing filesystem boundary: %+v %v", status, err)
			}
			for _, path := range []string{"bin", "tools"} {
				if _, err := os.Stat(filepath.Join(dir, path)); !os.IsNotExist(err) {
					t.Fatalf("failed installation touched %s: %v", path, err)
				}
			}
			if got, err := os.ReadFile(canary); err != nil || string(got) != "synthetic-controller-only" {
				t.Fatalf("failed installation changed controller canary: %v", err)
			}
		})
	}
}

func TestStandaloneInstallerRefusesBeforeAnyExternalCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("standalone helper is a POSIX shell script")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(binDir, "antifox-tool")
	if err := os.WriteFile(cli, []byte(antifoxToolCLIScript), 0700); err != nil {
		t.Fatal(err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	onlyBash := t.TempDir()
	if err := os.Symlink(bash, filepath.Join(onlyBash, "bash")); err != nil {
		t.Fatal(err)
	}
	// No curl, git, pip, apt, mkdir, uname or dirname is on this PATH.
	// A removed guard cannot accidentally fetch or install during this test.
	for _, action := range []string{"install", "update"} {
		cmd := exec.Command(cli, action, "nuclei")
		cmd.Env = []string{"PATH=" + onlyBash}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "requires a filesystem-isolated installer") {
			t.Fatalf("%s did not refuse before external commands: %v %q", action, err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "tools")); !os.IsNotExist(err) {
			t.Fatalf("%s touched tool directory: %v", action, err)
		}
	}
}
