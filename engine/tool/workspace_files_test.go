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

func TestIsolatedFileTools(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux worker boundary")
	}
	workspace, peer := t.TempDir(), t.TempDir()
	canary := filepath.Join(peer, "secret.txt")
	if err := os.WriteFile(canary, []byte("private-canary"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"peer-file": canary, "peer-dir": peer, "local-file": "notes.txt"} {
		if err := os.Symlink(target, filepath.Join(workspace, name)); err != nil {
			t.Fatal(err)
		}
	}
	isolation := &ProcessIsolation{workspace: workspace}
	ctx := WithProcessIsolation(context.Background(), isolation)
	tc := &ToolContext{WorkingDir: workspace}
	call := func(t *testing.T, entry CoreTool, input map[string]any) Result {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		res, err := entry.Call(ctx, raw, tc)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	edit := map[string]any{"old_string": "private-canary", "new_string": "replacement"}
	for _, tc := range []struct {
		tool  CoreTool
		input map[string]any
	}{
		{NewRead(), map[string]any{"file_path": canary}},
		{NewRead(), map[string]any{"file_path": "peer-file"}},
		{NewWrite(), map[string]any{"file_path": "peer-dir/extra.txt", "content": "replacement"}},
		{NewWrite(), map[string]any{"file_path": "peer-file", "content": "replacement"}},
		{NewEdit(), map[string]any{"file_path": "peer-file", "old_string": "private-canary", "new_string": "replacement"}},
		{NewMultiEdit(), map[string]any{"file_path": "peer-file", "edits": []map[string]any{edit}}},
		{NewLS(), map[string]any{"path": "peer-dir"}},
		{NewGlob(), map[string]any{"path": "peer-dir", "pattern": "*"}},
		{NewGrep(), map[string]any{"path": "peer-dir", "pattern": "private-canary", "output_mode": "content"}},
	} {
		t.Run(tc.tool.Name()+"_denied", func(t *testing.T) {
			res := call(t, tc.tool, tc.input)
			if !res.IsError || strings.Contains(res.Flatten(), "private-canary") {
				t.Fatalf("expected escape to be denied: %q", res.Flatten())
			}
		})
	}
	if data, err := os.ReadFile(canary); err != nil || string(data) != "private-canary" {
		t.Fatalf("peer file unexpectedly changed: %q %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(peer, "extra.txt")); !os.IsNotExist(err) {
		t.Fatalf("write escaped to peer workspace: %v", err)
	}

	for _, tc := range []struct {
		tool  CoreTool
		input map[string]any
		want  string
	}{
		{NewWrite(), map[string]any{"file_path": "notes.txt", "content": "draft"}, "Created"},
		{NewEdit(), map[string]any{"file_path": "notes.txt", "old_string": "draft", "new_string": "updated"}, "Edited"},
		{NewMultiEdit(), map[string]any{"file_path": "notes.txt", "edits": []map[string]any{
			{"old_string": "updated", "new_string": "fixture-reviewed"},
		}}, "Applied"},
		{NewRead(), map[string]any{"file_path": "local-file"}, "fixture-reviewed"},
		{NewLS(), map[string]any{}, "notes.txt"},
		{NewGlob(), map[string]any{"pattern": "*.txt"}, filepath.Join(workspace, "notes.txt")},
		{NewGrep(), map[string]any{"pattern": "fixture-reviewed", "output_mode": "content"}, "fixture-reviewed"},
	} {
		t.Run(tc.tool.Name()+"_workspace", func(t *testing.T) {
			res := call(t, tc.tool, tc.input)
			if res.IsError || !strings.Contains(res.Flatten(), tc.want) {
				t.Fatalf("expected workspace operation to work: %q", res.Flatten())
			}
		})
	}
	t.Run("output_spill", func(t *testing.T) {
		ctx := &ToolContext{Isolation: isolation, MaxOutputChars: 16}
		for _, dir := range []string{peer, filepath.Join(workspace, "peer-dir")} {
			ctx.OutputDir = dir
			if result := Capture(ctx, strings.Repeat("fixture output", 30)); strings.Contains(result, "<persisted-output>") {
				t.Fatalf("output escaped outside the workspace: %q", result)
			}
		}
		entries, err := os.ReadDir(peer)
		if err != nil || len(entries) != 1 {
			t.Fatalf("unexpected write into peer workspace: %v %v", entries, err)
		}
		ctx.OutputDir = filepath.Join(workspace, "output")
		if result := Capture(ctx, strings.Repeat("fixture output", 30)); !strings.Contains(result, "<persisted-output>") {
			t.Fatalf("workspace output was not saved: %q", result)
		}
	})
}
