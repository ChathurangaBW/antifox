package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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
