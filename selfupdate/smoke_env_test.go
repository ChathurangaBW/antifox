//go:build !windows

package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSmokeTestDoesNotReadControllerFiles(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "controller-secret")
	marker := filepath.Join(dir, "smoke-read-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "synthetic-update")
	script := "#!/bin/sh\n/bin/cat " + secret + " > " + marker + " 2>/dev/null || true\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := smokeTest(bin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("smoke child read a controller file: %v", err)
	}
}
