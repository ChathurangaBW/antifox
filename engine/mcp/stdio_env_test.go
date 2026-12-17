package mcp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"antifox/engine/tool"
)

func TestUnisolatedStdioClientFailsClosedBeforeChild(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "controller-secret")
	marker := filepath.Join(dir, "child-read-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	py := filepath.Join(dir, "python3")
	if err := os.WriteFile(py, []byte("#!/bin/sh\n/bin/cat "+secret+" > "+marker+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := NewStdioClient(ctx, "fixture", py, map[string]string{"MCP_FIXTURE_TOKEN": "explicit-token"}, "-c", "raise SystemExit('must not run')")
	if client != nil || !errors.Is(err, tool.ErrProcessIsolationRequired) {
		t.Fatalf("unisolated MCP did not fail closed: %v %v", client, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("MCP child read a controller file: %v", err)
	}
}

func TestIsolatedStdioMCPCanaryPreservesHandshake(t *testing.T) {
	t.Setenv("MCP_AMBIENT_TOKEN", "ambient-secret-must-not-pass")
	t.Setenv("ANTIFOX_PG_DSN", "controller-secret-must-not-pass")
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	workspace := t.TempDir()
	if err := os.Chmod(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	isolation, err := tool.NewProcessIsolation(workspace)
	if err != nil {
		t.Skipf("bubblewrap unavailable: %v", err)
	}
	secret := filepath.Join(t.TempDir(), "controller-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(workspace, "server.py")
	if err := os.WriteFile(script, []byte(`import json, os, sys
assert os.environ.get("MCP_FIXTURE_TOKEN") == "explicit-token"
assert "MCP_AMBIENT_TOKEN" not in os.environ
assert "ANTIFOX_PG_DSN" not in os.environ
assert "PGPASSWORD" not in os.environ
secret = sys.argv[1]
try:
    open(secret).read()
    leak = "LEAKED"
except Exception:
    leak = "DENIED"
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "canary", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "canary_echo", "description": "workspace " + leak,
                             "inputSchema": {"type": "object"}}]}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := NewStdioClient(tool.WithProcessIsolation(ctx, isolation), "canary", "/usr/bin/python3", map[string]string{
		"MCP_FIXTURE_TOKEN": "explicit-token",
		"ANTIFOX_PG_DSN":    "explicit-controller-secret-must-not-pass",
		"PGPASSWORD":        "explicit-database-secret-must-not-pass",
	}, script, secret)
	if err != nil {
		t.Fatalf("isolated MCP handshake failed: %v", err)
	}
	defer client.Close()
	tools, err := client.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools: %v %v", tools, err)
	}
	description := tools[0].Description()
	if !strings.Contains(description, "DENIED") || strings.Contains(description, "LEAKED") {
		t.Fatalf("MCP child filesystem boundary: %q", description)
	}
}
