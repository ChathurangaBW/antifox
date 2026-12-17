//go:build !windows

package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestToolVersionProbeRefusesUnisolatedFilesystemAccess(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "nuclei")
	marker := filepath.Join(dir, "probe-ran")
	secret := filepath.Join(dir, "controller-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIXTURE_CONTROLLER_CANARY", secret)
	t.Setenv("FIXTURE_MARKER", marker)
	script := `#!/bin/sh
cat "$FIXTURE_CONTROLLER_CANARY" > "$FIXTURE_MARKER"
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	status := CheckKaliToolStatus(context.Background(), KaliToolSpec{
		Key: "synthetic-probe", Binary: filepath.Base(bin), VersionArgs: []string{"-version"},
	}, true)
	if !status.Installed || status.Version != "" || status.Path != bin ||
		status.Message != "version probe unavailable until executable filesystem isolation is qualified" {
		t.Fatalf("unisolated version probe did not fail closed: %+v", status)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("version probe read controller file: %v", err)
	}
	viaEntry, err := InstallOrUpdateKaliTool(context.Background(), dir, "nuclei", "status")
	if err != nil {
		t.Fatalf("status entry point: %v", err)
	}
	// The public status entry point resolves the same adversarial executable
	// but must not run it or inspect the synthetic controller secret.
	if !viaEntry.Installed || viaEntry.Path != bin || viaEntry.Version != "" {
		t.Fatalf("status entry unexpectedly ran a version probe: %+v", viaEntry)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("status entry read controller file: %v", err)
	}
}
