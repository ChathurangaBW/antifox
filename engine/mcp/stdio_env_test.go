package mcp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
