package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	actool "antifox/engine/tool"
)

func TestResolveToolDir(t *testing.T) {
	work := t.TempDir()
	if err := os.Chmod(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveToolDir(work, nil, false); err != nil || got != work {
		t.Fatalf("shared dir: %q %v", got, err)
	}
	if _, err := resolveToolDir(work, nil, true); err == nil {
		t.Fatal("required isolation with no boundary was accepted")
	}
	if runtime.GOOS != "linux" {
		t.Skip("process isolation is Linux-only")
	}
	sandbox := filepath.Join(work, "sandboxes", "1")
	if err := os.MkdirAll(sandbox, 0o700); err != nil {
		t.Fatal(err)
	}
	isolation, err := actool.NewProcessIsolation(sandbox)
	if err != nil {
		t.Skipf("bubblewrap unavailable: %v", err)
	}
	if got, err := resolveToolDir(work, isolation, true); err != nil || got != sandbox {
		t.Fatalf("task sandbox: %q %v", got, err)
	}
	exact, err := actool.NewProcessIsolation(work)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := resolveToolDir(work, exact, true); err != nil || got != work {
		t.Fatalf("exact boundary: %q %v", got, err)
	}
	outside := t.TempDir()
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign, err := actool.NewProcessIsolation(outside)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolveToolDir(work, foreign, false); err == nil {
		t.Fatal("sandbox outside the work dir was accepted")
	}
}
