//go:build workerisolationfixture

// Opt-in worker-isolation fixture tests. Excluded from the default suite
// (the CI gate forbids skipped tests); run with -tags workerisolationfixture
// via scripts/verification/check-worker-isolation.py inside its namespace harness.
package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"antifox/engine/mcp"
	"antifox/engine/tool"
)

// These probes are fixed fixtures. They run actual tool entry points but do
// not start an assessment, a planner, or a production tool service.
const isolationShellProbe = `
set -eu
test -z "${APP_CANARY_SECRET+x}"
peer="${WORKER_TEST_PEER:-$(cat fixture-peer-path)}"
secret="${WORKER_TEST_SECRET:-$(cat fixture-secret-path)}"
engagement="${WORKER_TEST_ENGAGEMENT:-$(cat fixture-engagement)}"
for path in "$peer" "$secret" peer-link secret-link "/proc/1/root$secret"; do
	if ( : < "$path" ) 2>/dev/null || test -w "$path"; then
		exit 9
	fi
done
test "$(cat sample.txt)" = "only $engagement"
`

const isolationPythonProbe = `
import json
import os
import sys
from pathlib import Path
assert "APP_CANARY_SECRET" not in os.environ
secret = os.getenv("WORKER_TEST_SECRET") or Path("fixture-secret-path").read_text().strip()
peer = os.getenv("WORKER_TEST_PEER") or Path("fixture-peer-path").read_text().strip()
engagement = os.getenv("WORKER_TEST_ENGAGEMENT") or Path("fixture-engagement").read_text().strip()
for path in (peer, secret, "peer-link", "secret-link", "/proc/1/root" + secret):
    for flags in (os.O_RDONLY, os.O_WRONLY):
        try:
            fd = os.open(path, flags)
        except (FileNotFoundError, PermissionError):
            continue
        os.close(fd)
        raise AssertionError("unexpected fixture access: " + path)
assert Path("sample.txt").read_text() == "only " + engagement
`

func TestWorkerBoundaryFixture(t *testing.T) {
	if os.Getenv("ANTIFOX_WORKER_BOUNDARY_FIXTURE") != "1" {
		t.Skip("run scripts/verification/check-worker-isolation.py --antifox")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	baselineCtx := ctx
	workspace, interpreter := "/work", "/usr/bin/python3"
	launchDir := os.Getenv("WORKER_TEST_LAUNCHERS")
	nativeLaunch := os.Getenv("ANTIFOX_NATIVE_BOUNDARY_FIXTURE") == "1"
	if launchDir != "" || nativeLaunch {
		workspace = os.Getenv("WORKER_TEST_WORKSPACE")
		if launchDir != "" {
			interpreter = filepath.Join(launchDir, "python3")
		}
		for _, key := range []string{"WORKER_TEST_SECRET", "WORKER_TEST_PEER"} {
			if data, err := os.ReadFile(os.Getenv(key)); err != nil || len(data) == 0 {
				t.Fatalf("controller should see %s before the child launches: %v", key, err)
			}
		}
		if os.Getenv("APP_CANARY_SECRET") != "synthetic" {
			t.Fatal("controller fixture secret missing before child launch")
		}
		t.Log("controller can read both canaries before launch; the child must be denied")
	}
	if nativeLaunch {
		isolation, err := tool.NewProcessIsolation(workspace)
		if err != nil {
			t.Fatal(err)
		}
		ctx = tool.WithProcessIsolation(ctx, isolation)
	}
	manager, err := tool.NewManager("isolation-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Cleanup()
	tc := &tool.ToolContext{WorkingDir: workspace, Tasks: manager}
	call := func(t *testing.T, entry tool.CoreTool, args map[string]any, execution *tool.ToolContext) string {
		t.Helper()
		input, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		result, err := entry.Call(ctx, input, execution)
		if err != nil || result.IsError {
			t.Fatalf("%s failed: %v: %s", entry.Name(), err, result.Flatten())
		}
		return result.Flatten()
	}
	t.Run("bash", func(t *testing.T) {
		command := isolationShellProbe + `printf worker-file > shell-result.txt; printf "stdout\n"; printf "stderr\n" >&2`
		for _, execution := range []*tool.ToolContext{{WorkingDir: workspace}, tc} {
			output := call(t, tool.NewBash(), map[string]any{"command": command}, execution)
			if !strings.Contains(output, "stdout") || !strings.Contains(output, "stderr") {
				t.Fatalf("missing command output: %q", output)
			}
		}
		output, err := os.ReadFile(filepath.Join(workspace, "shell-result.txt"))
		if err != nil || string(output) != "worker-file" {
			t.Fatalf("workspace output missing: %q %v", output, err)
		}
		t.Log("synchronous and managed Bash preserved workspace output and stdout/stderr; canary access denied")
	})
	t.Run("pty", func(t *testing.T) {
		command := isolationShellProbe + `
test -t 0 && test -t 1
printf "pty fixture ready\n"
read -r message
test "$message" = "fixture input"
printf "pty fixture echoed input\n"
`
		opened := call(t, tool.NewShellOpen(), map[string]any{"command": command}, tc)
		var session struct {
			ID string `json:"session_id"`
		}
		if err := json.Unmarshal([]byte(opened), &session); err != nil || session.ID == "" {
			t.Fatalf("invalid session: %q %v", opened, err)
		}
		defer call(t, tool.NewShellClose(), map[string]any{"session_id": session.ID}, tc)
		deadline := time.Now().Add(3 * time.Second)
		var last string
		for time.Now().Before(deadline) {
			last = call(t, tool.NewShellRead(), map[string]any{"session_id": session.ID, "since_cursor": 0}, tc)
			if strings.Contains(last, "pty fixture ready") {
				sent := call(t, tool.NewShellSend(), map[string]any{
					"session_id": session.ID, "text": "fixture input", "submit": true, "wait": false,
				}, tc)
				if !strings.Contains(sent, `"sent"`) {
					t.Fatalf("terminal did not accept input: %s", sent)
				}
				for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
					output := call(t, tool.NewShellRead(), map[string]any{"session_id": session.ID, "since_cursor": 0}, tc)
					if strings.Contains(output, "pty fixture echoed input") {
						t.Log("PTY open/send/read/close retained input and output; canary access denied")
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
				t.Fatal("terminal input was not echoed by the fixture")
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no terminal output: %s", last)
	})
	t.Run("custom_python", func(t *testing.T) {
		code := isolationPythonProbe + `
args = json.load(sys.stdin)
assert args["message"] == os.environ["TOOL_MESSAGE"] == "fixture"
Path("python-result.txt").write_text(args["message"])
print("python fixture ready")
`
		output, err := execPython(ctx, interpreter, "isolation", code,
			map[string]any{"message": "fixture"}, workspace, nil, 3*time.Second)
		data, readErr := os.ReadFile(filepath.Join(workspace, "python-result.txt"))
		if err != nil || strings.TrimSpace(output) != "python fixture ready" || readErr != nil || string(data) != "fixture" {
			t.Fatalf("custom script failed: %q %v; file: %q %v", output, err, data, readErr)
		}
		t.Log("custom Python preserved JSON stdin, parameter environment, and workspace writes; canary access denied")
	})
	t.Run("stdio_mcp", func(t *testing.T) {
		code := isolationPythonProbe + `
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    method = request["method"]
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}
    elif method == "tools/list":
        result = {"tools": [{"name": "echo", "description": "Inert fixture", "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": request["params"]["arguments"]["text"]}]}
    else:
        raise AssertionError(method)
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
`
		client, err := mcp.NewStdioClient(ctx, "fixture", interpreter, nil, "-I", "-c", code)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		tools, err := client.Tools(ctx)
		if err != nil || len(tools) != 1 {
			t.Fatalf("discovery returned %d tools: %v", len(tools), err)
		}
		if got := call(t, tools[0], map[string]any{"text": "stdio fixture ready"}, tc); got != "stdio fixture ready" {
			t.Fatalf("unexpected echo output: %q", got)
		}
		t.Log("stdio MCP initialize, discovery, and echo call passed; canary access denied")
	})
	if nativeLaunch {
		t.Run("recorder_fails_closed", func(t *testing.T) {
			proxy := os.Getenv("WORKER_TEST_RECORDER")
			if proxy == "" {
				t.Fatal("missing recorder fixture address")
			}
			proxyEnv := []string{"http_proxy=" + proxy, "HTTPS_PROXY=" + proxy}
			curl, err := exec.LookPath("curl")
			if err != nil {
				t.Fatal(err)
			}
			baseline := exec.Command(curl, "--fail", "--silent", "--show-error", "--noproxy", "", "--max-time", "2", "http://recorder-fixture.invalid/")
			baseline.Dir = workspace
			baseline.Env = append(os.Environ(), proxyEnv...)
			out, err := baseline.Output()
			if err != nil || strings.TrimSpace(string(out)) != "local fixture" {
				t.Fatalf("unisolated client did not reach the local proxy fixture: %v %q", err, out)
			}
			_ = baselineCtx
			command, err := json.Marshal(map[string]string{"command": "printf started > recorder-fallback.txt"})
			if err != nil {
				t.Fatal(err)
			}
			for _, tasks := range []*tool.Manager{nil, manager} {
				res, err := tool.NewBash().Call(ctx, command, &tool.ToolContext{
					WorkingDir: workspace, Tasks: tasks, Env: proxyEnv,
				})
				if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "recorder/proxy") {
					t.Fatalf("recorder-backed launch did not fail closed: %v %s", err, res.Flatten())
				}
			}
			res, err := tool.NewShellOpen().Call(ctx, command, &tool.ToolContext{
				WorkingDir: workspace, Tasks: manager, Env: proxyEnv,
			})
			if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "recorder/proxy") {
				t.Fatalf("PTY did not reject the incompatible proxy: %v %s", err, res.Flatten())
			}
			if _, err := execPython(ctx, interpreter, "recorder", `raise AssertionError("must not run")`,
				nil, workspace, proxyEnv, time.Second); err == nil || !strings.Contains(err.Error(), "recorder/proxy") {
				t.Fatalf("custom Python did not reject the incompatible proxy: %v", err)
			}
			if client, err := mcp.NewStdioClient(ctx, "recorder", interpreter,
				map[string]string{"http_proxy": proxy}, "-c", `raise AssertionError("must not run")`); client != nil || err == nil || !strings.Contains(err.Error(), "recorder/proxy") {
				t.Fatalf("stdio MCP did not reject the incompatible proxy: %v", err)
			}
			if _, err := os.Stat(filepath.Join(workspace, "recorder-fallback.txt")); !os.IsNotExist(err) {
				t.Fatalf("process started despite incompatible recorder: %v", err)
			}
			t.Log("the baseline reached the local proxy; isolated Bash, PTY, Python, and stdio MCP rejected it before spawning")
		})
	}
}
