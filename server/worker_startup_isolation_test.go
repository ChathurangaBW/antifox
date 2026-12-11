//go:build workerisolationfixture

// Opt-in worker-isolation fixture tests. Excluded from the default suite
// (the CI gate forbids skipped tests); run with -tags workerisolationfixture
// via scripts/verification/check-worker-isolation.py inside its namespace harness.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/engine/tool"
)

type inertWorkerProvider struct {
	turns           int
	gotCanaryResult bool
	gotToolError    bool
	command         string
	toolName        string
	input           json.RawMessage
	wantOutput      string
}

func (p *inertWorkerProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("fixture expects streaming")
}

func (p *inertWorkerProvider) Stream(_ context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.turns++
		var events []llm.StreamEvent
		if p.turns == 1 {
			name, args := p.toolName, p.input
			if name == "" {
				name = "Bash"
				command := p.command
				if command == "" {
					command = isolationShellProbe + `printf "worker startup canaries denied"; printf "fixture" > startup-result.txt`
				}
				var err error
				args, err = json.Marshal(map[string]string{"command": command})
				if err != nil {
					yield(llm.StreamEvent{}, err)
					return
				}
			}
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "fixture", ToolName: name},
				{Type: llm.SEToolInputJSON, Text: string(args)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		} else {
			want := p.wantOutput
			if want == "" {
				want = "worker startup canaries denied"
			}
			for _, message := range request.Messages {
				for _, block := range message.Content {
					if block.Type != llm.BlockToolResult || block.ToolUseID != "fixture" {
						continue
					}
					if block.IsError {
						p.gotToolError = true
						continue
					}
					for _, output := range block.Content {
						if strings.Contains(output.Text, want) {
							p.gotCanaryResult = true
						}
					}
				}
			}
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "Inert launch fixture finished."},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func TestIsolatedWorkerStartupFixture(t *testing.T) {
	if os.Getenv("ANTIFOX_NATIVE_BOUNDARY_FIXTURE") != "1" {
		t.Skip("run scripts/verification/check-worker-isolation.py --antifox-startup")
	}
	workspace := os.Getenv("WORKER_TEST_WORKSPACE")
	for _, key := range []string{"WORKER_TEST_SECRET", "WORKER_TEST_PEER"} {
		if data, err := os.ReadFile(os.Getenv(key)); err != nil || len(data) == 0 {
			t.Fatalf("controller canary %s is missing: %v", key, err)
		}
	}
	isolation, err := tool.NewProcessIsolation(workspace)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	scoped := tool.WithProcessIsolation(ctx, isolation)
	conn := &telemetryConnector{}
	_, task := telemetryFixture(t, conn)
	intent := &db.Node{ID: 1, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"Run one inert worker canary fixture"}`)}

	for _, tc := range []struct {
		name      string
		ctx       context.Context
		workspace string
		proxy     string
		want      string
	}{
		{"missing_boundary", ctx, workspace, "", "not initialized"},
		{"wrong_workspace", scoped, filepath.Dir(workspace), "", "does not match"},
		{"host_recorder", scoped, workspace, os.Getenv("WORKER_TEST_RECORDER"), "configured recorder is outside"},
		{"matching_boundary", scoped, workspace, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &inertWorkerProvider{}
			worker := agent.NewWorker(provider, "inert-fixture", tc.workspace, nil, 0, 4)
			worker.RequireProcessIsolation()
			if tc.name == "host_recorder" && tc.proxy == "" {
				t.Fatal("missing recorder fixture endpoint")
			}
			worker.SetProxy(tc.proxy, "")
			reason, _, err := worker.Execute(tc.ctx, "fixture-worker", 5, nil, task.Store, intent, nil, nil, nil)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) || reason != harness.ReasonHookStopped || provider.turns != 0 {
					t.Fatalf("expected startup refusal before model use: %s, %v, model turns=%d", reason, err, provider.turns)
				}
				if _, err := os.Stat(filepath.Join(workspace, "startup-result.txt")); !os.IsNotExist(err) {
					t.Fatalf("child was started despite startup refusal: %v", err)
				}
				t.Logf("startup refused before any model or tool call: %v", err)
				return
			}
			if err != nil || reason != harness.ReasonCompleted || !provider.gotCanaryResult || provider.turns != 2 {
				t.Fatalf("worker did not finish the isolated fixture: %s, %v, canary=%t, model turns=%d",
					reason, err, provider.gotCanaryResult, provider.turns)
			}
			if output, err := os.ReadFile(filepath.Join(workspace, "startup-result.txt")); err != nil || string(output) != "fixture" {
				t.Fatalf("isolated worker could not write in its own workspace: %q %v", output, err)
			}
			t.Log("normal worker startup carried the boundary into Bash; peer and secret access denied")
		})
	}
	for _, tc := range []struct {
		name, path string
		wantError  bool
	}{
		{"controller_read_peer", os.Getenv("WORKER_TEST_PEER"), true},
		{"controller_read_secret_link", "secret-link", true},
		{"controller_read_own_file", "sample.txt", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{"file_path": tc.path})
			if err != nil {
				t.Fatal(err)
			}
			provider := &inertWorkerProvider{
				toolName: "Read", input: input, wantOutput: "only " + os.Getenv("WORKER_TEST_ENGAGEMENT"),
			}
			worker := agent.NewWorker(provider, "inert-fixture", workspace, nil, 0, 4)
			worker.RequireProcessIsolation()
			reason, _, err := worker.Execute(scoped, "fixture-worker", 5, nil, task.Store, intent, nil, nil, nil)
			if err != nil || reason != harness.ReasonCompleted || provider.turns != 2 ||
				provider.gotToolError != tc.wantError || provider.gotCanaryResult == tc.wantError {
				t.Fatalf("unexpected controller file result: %s, %v, tool error=%t, workspace contents=%t",
					reason, err, provider.gotToolError, provider.gotCanaryResult)
			}
			t.Logf("normal worker Read matched workspace policy: denied=%t", tc.wantError)
		})
	}
}
