package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIsolationLaunchFailureDoesNotRunHostCommand(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux worker boundary")
	}
	root := t.TempDir()
	ctx := WithProcessIsolation(context.Background(), &ProcessIsolation{
		workspace: root,
		launcher:  filepath.Join(root, "missing-launcher"),
	})
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, "")
	}
	command := json.RawMessage(`{"command":"printf unsafe-fallback > marker.txt"}`)
	got, err := NewBash().Call(ctx, command, &ToolContext{WorkingDir: root})
	if err != nil || !got.IsError {
		t.Fatalf("expected isolated launch failure: %v %s", err, got.Flatten())
	}
	if _, err := os.Stat(filepath.Join(root, "marker.txt")); !os.IsNotExist(err) {
		t.Fatalf("host command ran despite the isolation launch failure: %v", err)
	}
}

func TestIsolatedBashCanaryPreservesWorkspaceFunctionality(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux worker boundary")
	}
	workspace := t.TempDir()
	if err := os.Chmod(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	isolation, err := NewProcessIsolation(workspace)
	if err != nil {
		t.Skipf("bubblewrap unavailable: %v", err)
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "controller-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	command, err := json.Marshal(map[string]string{
		"command": "printf canary > inside.txt && cat inside.txt && " +
			"if cat " + secret + " >/dev/null 2>&1; then echo LEAKED; else echo DENIED; fi",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewBash().Call(WithProcessIsolation(context.Background(), isolation), command,
		&ToolContext{WorkingDir: workspace})
	if err != nil || res.IsError {
		t.Fatalf("isolated canary failed: %v %s", err, res.Flatten())
	}
	got := res.Flatten()
	if !strings.Contains(got, "canary") || !strings.Contains(got, "DENIED") || strings.Contains(got, "LEAKED") {
		t.Fatalf("unexpected canary output: %s", got)
	}
	data, err := os.ReadFile(filepath.Join(workspace, "inside.txt"))
	if err != nil || string(data) != "canary" {
		t.Fatalf("workspace write not preserved: %q %v", data, err)
	}
}

func TestUnisolatedBashAndPTYFailClosedBeforeChild(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "controller-secret")
	marker := filepath.Join(dir, "child-read-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	command, err := json.Marshal(map[string]string{
		"command": "cat " + secret + " > " + marker,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewBash().Call(context.Background(), command, &ToolContext{WorkingDir: dir})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), ErrProcessIsolationRequired.Error()) {
		t.Fatalf("unisolated bash did not fail closed: %v %s", err, res.Flatten())
	}
	manager, err := NewManager("canary")
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Cleanup()
	res, err = NewBash().Call(context.Background(), command, &ToolContext{WorkingDir: dir, Tasks: manager})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), ErrProcessIsolationRequired.Error()) {
		t.Fatalf("unisolated managed bash did not fail closed: %v %s", err, res.Flatten())
	}
	res, err = NewShellOpen().Call(context.Background(), command, &ToolContext{WorkingDir: dir, Tasks: manager})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), ErrProcessIsolationRequired.Error()) {
		t.Fatalf("unisolated PTY did not fail closed: %v %s", err, res.Flatten())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unisolated child read a controller file: %v", err)
	}
}
