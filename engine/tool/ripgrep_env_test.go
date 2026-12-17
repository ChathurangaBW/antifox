//go:build !windows

package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnisolatedGrepUsesGoFallbackWithoutStartingRGOrNpm(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "controller-secret")
	marker := filepath.Join(dir, "child-read-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIXTURE_SECRET", secret)
	t.Setenv("FIXTURE_MARKER", marker)
	// If either executable is started, it copies a controller-readable canary.
	// No network connection or actual npm installation is attempted.
	fixture := "#!/bin/sh\n/bin/cat \"$FIXTURE_SECRET\" > \"$FIXTURE_MARKER\"\n"
	for _, name := range []string{"rg", "npm"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(fixture), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.txt"), []byte("fixture-hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if got := resolveRipgrep(); got != filepath.Join(dir, "rg") {
		t.Fatalf("PATH-only resolver: %q", got)
	}
	// Direct calls must fail closed as well as the public Grep entry.
	if _, ok := runWithRipgrep(context.Background(), filepath.Join(dir, "rg"),
		ripgrepReq{root: dir, pattern: "fixture-hit"}, &ToolContext{WorkingDir: dir}); ok {
		t.Fatal("ripgrep ran without a process boundary")
	}
	badBoundary := WithProcessIsolation(context.Background(), &ProcessIsolation{
		workspace: dir, launcher: filepath.Join(dir, "missing-launcher"),
	})
	if _, ok := runWithRipgrep(badBoundary, filepath.Join(dir, "rg"),
		ripgrepReq{root: dir, pattern: "fixture-hit"}, &ToolContext{WorkingDir: dir}); ok {
		t.Fatal("ripgrep ran after failing the process boundary preflight")
	}
	args, _ := json.Marshal(map[string]any{"pattern": "fixture-hit", "path": dir})
	res, err := runGrep(context.Background(), args, &ToolContext{WorkingDir: dir})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "sample.txt") {
		t.Fatalf("Go grep fallback failed: %v %+v", err, res)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unisolated grep or npm read a controller file: %v", err)
	}
}

func TestRipgrepResolverNeverRunsNpmWhenMissing(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "npm-ran")
	if err := os.WriteFile(filepath.Join(dir, "npm"), []byte("#!/bin/sh\necho invoked > \"$FIXTURE_MARKER\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIXTURE_MARKER", marker)
	t.Setenv("PATH", dir)
	if got := resolveRipgrep(); got != "" {
		t.Fatalf("missing rg should use Go fallback, got %q", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("npm ran outside isolation: %v", err)
	}
}
