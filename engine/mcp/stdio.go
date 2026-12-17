package mcp

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strings"

	"antifox/engine/tool"
	"antifox/security/processenv"
)

// stdioCloser shuts down a spawned MCP server process and its pipes.
type stdioCloser struct {
	cmd   *exec.Cmd
	stdin io.Closer
}

func (s *stdioCloser) Close() error {
	if s.stdin != nil {
		s.stdin.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_ = s.cmd.Wait()
	}
	return nil
}

// NewStdioClient spawns an MCP server as a subprocess, performs the handshake,
// and returns a connected Client (FR-10.1). Call Close to terminate it.
//
// env holds explicit per-server variables (e.g. an MCP-specific token). The
// inherited parent environment is filtered; controller-only credentials are
// never forwarded, even when present in env. Pass nil for no extras.
func NewStdioClient(ctx context.Context, server, command string, env map[string]string, args ...string) (*Client, error) {
	cmd := exec.Command(command, args...)
	cmd.Env = processenv.Inherited(os.Environ())
	var explicitEnv []string
	for k, v := range env {
		if k != "" && !processenv.ControllerSecret(k) && !strings.ContainsAny(k, "=\x00") && !strings.ContainsRune(v, 0) {
			entry := k + "=" + v
			explicitEnv = append(explicitEnv, entry)
			cmd.Env = append(cmd.Env, entry)
		}
	}
	if err := tool.ProcessIsolationFrom(ctx).PrepareProcess(cmd, explicitEnv...); err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &Client{
		server: server,
		conn:   newConn(stdout, stdin),
		closer: &stdioCloser{cmd: cmd, stdin: stdin},
	}
	if err := c.initialize(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// newClientWithConn builds a Client over an arbitrary transport (used by tests).
func newClientWithConn(ctx context.Context, server string, r io.Reader, w io.Writer, closer io.Closer) (*Client, error) {
	c := &Client{server: server, conn: newConn(r, w), closer: closer}
	if err := c.initialize(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
