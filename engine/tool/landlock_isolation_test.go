//go:build linux

package tool

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain doubles as the re-exec target for the Landlock launcher: the child
// invocation is recognized before the testing flags are parsed.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__landlock_child" {
		os.Exit(RunLandlockChild(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func landlockWorkspace(t *testing.T) string {
	t.Helper()
	workspace := t.TempDir()
	if err := os.Chmod(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	return workspace
}

func TestLandlockIsolationDeniesControllerFiles(t *testing.T) {
	if !LandlockAvailable() {
		t.Skip("landlock unavailable on this kernel")
	}
	workspace := landlockWorkspace(t)
	isolation, err := NewLandlockProcessIsolation(workspace)
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "controller-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `printf canary > inside.txt && cat inside.txt && echo &&
		if cat ` + secret + ` >/dev/null 2>&1; then echo LEAKED; else echo DENIED; fi &&
		if cat /proc/self/environ >/dev/null 2>&1; then echo PROC_READABLE; else echo PROC_DENIED; fi &&
		echo x >/dev/null && echo DEVNULL_OK &&
		printf '%s' "$FIXTURE_TOKEN"`
	cmd := exec.Command("/usr/bin/bash", "-c", script)
	if err := isolation.PrepareProcess(cmd, "FIXTURE_TOKEN=explicit-value", "ANTIFOX_PG_DSN=controller-secret"); err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated child failed: %v\n%s", err, out)
	}
	got := string(out)
	for _, want := range []string{"canary", "DENIED", "PROC_DENIED", "DEVNULL_OK", "explicit-value"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in child output: %s", want, got)
		}
	}
	for _, forbidden := range []string{"LEAKED", "PROC_READABLE", "controller-secret"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("child exposed %q: %s", forbidden, got)
		}
	}
	if data, err := os.ReadFile(filepath.Join(workspace, "inside.txt")); err != nil || string(data) != "canary" {
		t.Fatalf("workspace write: %q %v", data, err)
	}
}

func TestLandlockIsolationRewritesChildAndValidatesWorkspace(t *testing.T) {
	if !LandlockAvailable() {
		t.Skip("landlock unavailable on this kernel")
	}
	workspace := landlockWorkspace(t)
	isolation, err := NewLandlockProcessIsolation(workspace)
	if err != nil {
		t.Fatal(err)
	}
	if err := isolation.ValidateWorkspace(workspace); err != nil {
		t.Fatal(err)
	}
	if err := isolation.ValidateWorkspace(t.TempDir()); err == nil {
		t.Fatal("a foreign workspace was accepted")
	}
	cmd := exec.Command("/usr/bin/true")
	if err := isolation.PrepareProcess(cmd); err != nil {
		t.Fatal(err)
	}
	if len(cmd.Args) < 4 || cmd.Args[1] != "__landlock_child" || cmd.Args[2] != workspace || cmd.Args[3] != "--" {
		t.Fatalf("unexpected child invocation: %v", cmd.Args)
	}
	if cmd.Dir != workspace {
		t.Fatalf("child working directory: %q", cmd.Dir)
	}
	var hasTmp, hasPath bool
	for _, entry := range cmd.Env {
		hasTmp = hasTmp || entry == "TMPDIR="+filepath.Join(workspace, "tmp")
		hasPath = hasPath || entry == "PATH=/usr/local/bin:/usr/bin:/bin"
	}
	if !hasTmp || !hasPath {
		t.Fatalf("child environment is incomplete: %v", cmd.Env)
	}
}

func TestLandlockIsolationRefusesUnsafeLaunch(t *testing.T) {
	if !LandlockAvailable() {
		t.Skip("landlock unavailable on this kernel")
	}
	public := t.TempDir()
	if err := os.Chmod(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLandlockProcessIsolation(public); err == nil {
		t.Fatal("a world-accessible workspace was accepted")
	}
	isolation, err := NewLandlockProcessIsolation(landlockWorkspace(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	if err := isolation.PrepareProcess(exec.Command("/usr/bin/true")); err == nil {
		t.Fatal("a proxy-configured child was accepted")
	}
	if err := isolation.PrepareProcess(exec.Command("/home/sniffer/not-in-runtime")); err == nil {
		t.Fatal("an executable outside the system runtime was accepted")
	}
	var uninitialized *ProcessIsolation
	if err := uninitialized.PrepareProcess(exec.Command("/usr/bin/true")); !errors.Is(err, ErrProcessIsolationRequired) {
		t.Fatalf("uninitialized boundary: %v", err)
	}
}

func TestNewFilesystemIsolationRunsChild(t *testing.T) {
	workspace := landlockWorkspace(t)
	isolation, err := NewFilesystemIsolation(workspace)
	if err != nil {
		t.Skipf("no filesystem boundary on this host: %v", err)
	}
	cmd := exec.Command("/usr/bin/bash", "-c", "printf ok > child.txt && cat child.txt")
	if err := isolation.PrepareProcess(cmd); err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("child under the selected boundary: %v %q", err, out)
	}
	if data, err := os.ReadFile(filepath.Join(workspace, "child.txt")); err != nil || string(data) != "ok" {
		t.Fatalf("workspace write: %q %v", data, err)
	}
	t.Logf("selected boundary: bwrap=%v landlock=%v", BubblewrapUsable(), isolation.landlock)
}
