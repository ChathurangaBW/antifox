//go:build !windows

package report

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDocxRendererFailsClosedWithoutStartingPython(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "controller-secret")
	marker := filepath.Join(dir, "python-read-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIXTURE_SECRET", secret)
	t.Setenv("FIXTURE_MARKER", marker)
	py := filepath.Join(dir, "python3")
	if err := os.WriteFile(py, []byte("#!/bin/sh\n/bin/cat \"$FIXTURE_SECRET\" > \"$FIXTURE_MARKER\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if PythonAvailable() {
		t.Fatal("unisolated python-docx must not be treated as available")
	}
	work := t.TempDir()
	path, err := GenerateDocx(context.Background(), nil, &GenInput{}, work, "fixture")
	if !errors.Is(err, ErrRendererIsolationUnavailable) || path != "" {
		t.Fatalf("unisolated renderer did not fail closed: %q %v", path, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("python child read a controller file: %v", err)
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed renderer wrote files: %v", entries)
	}
}
