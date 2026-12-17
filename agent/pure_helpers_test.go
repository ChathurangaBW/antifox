package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"antifox/engine/llm"
)

func TestClampMaxDuration(t *testing.T) {
	if got, clamped := clampMaxDuration(0, 30*time.Minute); got != 30*time.Minute || clamped {
		t.Fatalf("no deadline: %v %v", got, clamped)
	}
	if got, clamped := clampMaxDuration(0, 0); got != 0 || clamped {
		t.Fatalf("unlimited without deadline: %v %v", got, clamped)
	}
	deadline := time.Now().Add(10 * time.Minute)
	if got, clamped := clampMaxDuration(deadline.Unix(), 30*time.Minute); !clamped || got <= 0 || got > 10*time.Minute {
		t.Fatalf("task deadline binds: %v %v", got, clamped)
	}
	if got, clamped := clampMaxDuration(deadline.Unix(), 5*time.Minute); clamped || got != 5*time.Minute {
		t.Fatalf("own budget binds: %v %v", got, clamped)
	}
	if got, clamped := clampMaxDuration(deadline.Unix(), 0); !clamped || got <= 0 {
		t.Fatalf("unlimited own budget with deadline: %v %v", got, clamped)
	}
	if got, clamped := clampMaxDuration(time.Now().Add(-time.Hour).Unix(), 30*time.Minute); !clamped || got != time.Second {
		t.Fatalf("expired deadline floors at one second: %v %v", got, clamped)
	}
}

func TestCompactionWindowBounds(t *testing.T) {
	for _, tc := range []struct {
		in   int
		want int
	}{
		{0, 200_000}, {-1, 200_000}, {16, 32_000}, {32, 32_000}, {128, 128_000}, {1000, 1_000_000}, {5000, 1_000_000},
	} {
		if got := (Config{ContextWindowK: tc.in}).CompactionWindow(); got != tc.want {
			t.Errorf("CompactionWindow(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
	if got := compactionConfig(0); got == nil || got.ContextWindow != 200_000 {
		t.Fatalf("default compaction config: %+v", got)
	}
	if got := compactionConfig(64_000); got == nil || got.ContextWindow != 64_000 {
		t.Fatalf("explicit compaction config: %+v", got)
	}
}

func TestBlocksTextJoinsOnlyNonEmptyText(t *testing.T) {
	blocks := []llm.ContentBlock{
		{Type: llm.BlockText, Text: "first"},
		{Type: llm.BlockText, Text: ""},
		{Type: llm.BlockThinking, Text: "ignored"},
		{Type: llm.BlockText, Text: "second"},
	}
	if got := blocksText(blocks); got != "first\nsecond" {
		t.Fatalf("blocksText = %q", got)
	}
	if got := blocksText(nil); got != "" {
		t.Fatalf("empty blocks = %q", got)
	}
}

func TestWriteCountsSummary(t *testing.T) {
	w := WriteCounts{Facts: 1, Assets: 25}
	if w.Total() != 26 {
		t.Fatalf("total = %d", w.Total())
	}
	if got := w.String(); !strings.Contains(got, "Facts1") || !strings.Contains(got, "Assets25") {
		t.Fatalf("summary = %q", got)
	}
	if (WriteCounts{}).Total() != 0 {
		t.Fatal("zero write counts must total zero")
	}
}

func TestTaskClockContextRoundTrip(t *testing.T) {
	if got := taskClockFrom(context.Background()); got != (TaskClock{}) {
		t.Fatalf("absent clock = %+v", got)
	}
	want := TaskClock{DeadlineUnix: 1234, Final: true}
	if got := taskClockFrom(WithTaskClock(context.Background(), want)); got != want {
		t.Fatalf("clock = %+v, want %+v", got, want)
	}
}

func TestPromptBlockNamesTheTaskAndGoal(t *testing.T) {
	b := &TaskBinding{TaskID: 7, Name: "Acme audit", Goal: "Review the login flow"}
	got := b.promptBlock()
	for _, want := range []string{"#7", "Acme audit", "Review the login flow", "report_finding"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	plain := (&TaskBinding{TaskID: 8}).promptBlock()
	if !strings.Contains(plain, "#8") || strings.Contains(plain, "Task goal:") {
		t.Fatalf("unexpected prompt for a task without name/goal: %q", plain)
	}
}
