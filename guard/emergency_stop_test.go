package guard

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEmergencyStopBlocksInteractiveAndUnattendedTools(t *testing.T) {
	var stopped atomic.Bool
	g := NewWithOptions(nil, Options{
		EmergencyStopped: func(context.Context) (bool, error) { return stopped.Load(), nil },
	})
	for _, hooks := range []struct {
		name string
		run  func(context.Context, string, []byte) (bool, string, []byte)
	}{
		{"interactive", g.Hooks().PreToolUse},
		{"unattended", g.UnattendedHooks().PreToolUse},
	} {
		if blocked, _, _ := hooks.run(context.Background(), "Read", []byte(`{"file_path":"fixture"}`)); blocked {
			t.Fatalf("%s: safe read blocked before stop", hooks.name)
		}
		stopped.Store(true)
		for _, tool := range []string{"Read", "Bash", "mcp__fixture__read_file"} {
			if blocked, message, _ := hooks.run(context.Background(), tool, []byte(`{}`)); !blocked || !strings.Contains(message, "Emergency stop") {
				t.Fatalf("%s: %s allowed after stop: blocked=%v message=%q", hooks.name, tool, blocked, message)
			}
		}
		stopped.Store(false)
	}
}

func TestEmergencyStopReadFailureFailsClosed(t *testing.T) {
	g := NewWithOptions(nil, Options{
		EmergencyStopped: func(context.Context) (bool, error) {
			return false, errors.New("private database error")
		},
	})
	if blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "Read", nil); !blocked ||
		!strings.Contains(message, "unavailable") || strings.Contains(message, "private database error") {
		t.Fatalf("failed stop-state read allowed or disclosed details: blocked=%v message=%q", blocked, message)
	}
}

func TestEmergencyStopRechecksAfterPolicyWait(t *testing.T) {
	var reads atomic.Int32
	g := NewWithOptions(nil, Options{
		EmergencyStopped: func(context.Context) (bool, error) {
			return reads.Add(1) == 2, nil
		},
	})
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Read", nil); !blocked || reads.Load() != 2 {
		t.Fatalf("stop committed during policy evaluation was ignored: blocked=%v reads=%d", blocked, reads.Load())
	}
}
