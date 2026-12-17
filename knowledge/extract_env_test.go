//go:build !windows

package knowledge

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBinaryDocumentExtractionFailsClosedWithoutStartingPython(t *testing.T) {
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
	got, err := ExtractText("notes.txt", []byte("plain fixture"))
	if err != nil || got != "plain fixture" {
		t.Fatalf("text extract: %q %v", got, err)
	}
	for _, name := range []string{"sample.docx", "sample.pdf"} {
		got, err := ExtractText(name, []byte("synthetic-upload"))
		if !errors.Is(err, ErrExtractorIsolationUnavailable) || got != "" {
			t.Fatalf("%s: unisolated extractor did not fail closed: %q %v", name, got, err)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("python child read a controller file: %v", err)
	}
}
