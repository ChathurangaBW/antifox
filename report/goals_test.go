package report

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"

	"antifox/db"
)

func TestGoalOutcomeExports(t *testing.T) {
	goals := &GoalSnapshot{
		TaskStatus:  "timeout",
		Interrupted: true,
		Outcomes: []GoalOutcome{
			{Text: "Reviewed recorded configuration", State: "met"},
			{Text: "Review additional evidence", State: "open"},
		},
	}
	groupCount := 1
	input := &GenInput{Locale: "en-US", Goals: goals, IssueGroups: &groupCount, Findings: []FindingInput{
		{VulnClass: "Recorded observation", Severity: "low", Review: &db.FindingReviewHistory{
			EvidenceVersion: "current-version",
			Reviews: []db.FindingReview{
				{Verdict: "confirmed", EvidenceVersion: "prior-version", Reviewer: "fixture-reviewer"},
			},
		}},
		{VulnClass: "Related observation", Severity: "low", Review: &db.FindingReviewHistory{
			EvidenceVersion: "follow-up-version",
			Reviews: []db.FindingReview{
				{Verdict: "fix_confirmed", EvidenceVersion: "follow-up-version", Reviewer: "fixture-reviewer"},
			},
		}},
	}}
	check := func(t *testing.T, text string) {
		t.Helper()
		for _, want := range []string{
			"Goal outcomes", "Marked met by agent", "Inconclusive · goal not marked met",
			"Review additional evidence", "not attributed to a specific goal", "reached its time limit",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q", want)
			}
		}
		if strings.Contains(text, "overall security posture is good") {
			t.Error("an incomplete assessment was described as having a good security posture")
		}
	}
	t.Run("preview", func(t *testing.T) {
		check(t, Markdown(Input{Goals: goals}))
	})
	t.Run("markdown_archive", func(t *testing.T) {
		path, err := GenerateMarkdownFile(context.Background(), nil, input, t.TempDir(), "fixture")
		if err != nil {
			t.Fatal(err)
		}
		text := readGoalExport(t, path, "report.md")
		check(t, text)
		if !strings.Contains(text, "Needs review: the evidence version changed") {
			t.Error("stale review was not identified")
		}
		if !strings.Contains(text, "observations: 2; issue groups: 1") {
			t.Error("incorrect observation and issue group counts")
		}
		if !strings.Contains(text, "\nFix confirmed\n") {
			t.Error("fix review did not update the remediation status")
		}
	})
	t.Run("docx", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			if _, err := GenerateDocx(context.Background(), nil, input, t.TempDir(), "fixture"); !errors.Is(err, ErrRendererIsolationUnavailable) {
				t.Fatalf("unsupported renderer must fail closed: %v", err)
			}
			return
		}
		if !PythonAvailable() {
			t.Fatal("isolated python-docx renderer unavailable; provision bubblewrap and system python-docx")
		}
		path, err := GenerateDocx(context.Background(), nil, input, t.TempDir(), "fixture")
		if err != nil {
			t.Fatal(err)
		}
		text := readGoalExport(t, path, "word/document.xml")
		check(t, text)
		if !strings.Contains(text, "Assessment coverage was not established") {
			t.Error("missing incomplete coverage in the report conclusion")
		}
		if !strings.Contains(text, "Needs review: the evidence version changed") {
			t.Error("stale review was not identified")
		}
		if !strings.Contains(text, "observations: 2; issue groups: 1") {
			t.Error("incorrect observation and issue group counts")
		}
		if !strings.Contains(text, ">Fix confirmed<") {
			t.Error("fix review did not update the remediation status")
		}
	})
}

func readGoalExport(t *testing.T, path, entry string) string {
	t.Helper()
	archive, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	reader, err := archive.Open(entry)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
