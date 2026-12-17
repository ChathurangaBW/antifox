package report

// Deterministic docx pipeline: assemble reportDoc → JSON → python-docx renderer.
// The renderer is embedded so it ships in the single binary; it's written to disk
// per run and invoked as a subprocess. Requires python3 + python-docx at runtime;
// callers fall back to the Markdown report when GenerateDocx returns an error.

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"antifox/db"
)

//go:embed pybuilder/report_builder.py
var reportBuilderPy string

// ErrRendererIsolationUnavailable prevents spawning python-docx as the
// controller. Callers already fall back to the Markdown report.
var ErrRendererIsolationUnavailable = errors.New("docx rendering requires a filesystem-isolated python; use the markdown report")

// GenerateDocx builds the report and renders it to a .docx under workDir. Returns
// the absolute path to the generated file. taskID is used only to name the file.
// Unisolated python is never started.
func GenerateDocx(ctx context.Context, pg *db.DB, in *GenInput, workDir, taskID string) (string, error) {
	if err := requireRendererFilesystemBoundary(); err != nil {
		return "", err
	}
	py := findPython()
	if py == "" {
		return "", fmt.Errorf("No available found python3(Report docx Rendering needs python3 + python-docx)")
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return "", fmt.Errorf("Failed to create report directory: %w", err)
	}

	doc := BuildDoc(ctx, pg, in)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("assembly report JSON Failed: %w", err)
	}

	// write the embedded renderer + the input JSON to disk
	builderPath := filepath.Join(workDir, "report_builder.py")
	if err := os.WriteFile(builderPath, []byte(reportBuilderPy), 0o644); err != nil {
		return "", fmt.Errorf("Writing renderer failed: %w", err)
	}
	stamp := nowStamp(ctx)
	inPath := filepath.Join(workDir, fmt.Sprintf("task-%s-%s.json", safeName(taskID), stamp))
	outPath := filepath.Join(workDir, fmt.Sprintf("task-%s-%s.docx", safeName(taskID), stamp))
	if err := os.WriteFile(inPath, data, 0o644); err != nil {
		return "", fmt.Errorf("Writing Report JSON Failed: %w", err)
	}
	defer os.Remove(inPath)

	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, py, builderPath, inPath, outPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("python Rendering failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if _, err := os.Stat(outPath); err != nil {
		return "", fmt.Errorf("Render completed but output file not found: %w", err)
	}
	return outPath, nil
}

// findPython prefers a project venv (which would have python-docx installed),
// then falls back to python3 / python on PATH.
func findPython() string {
	candidates := []string{
		"venv/bin/python3", "venv/bin/python",
		".venv/bin/python3", ".venv/bin/python",
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "venv", "bin", "python3"),
			filepath.Join(dir, "venv", "bin", "python3.exe"),
		)
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			if abs, err := filepath.Abs(c); err == nil {
				return abs
			}
			return c
		}
	}
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python.exe", "python3.exe", "python"}
	}
	var cands []string
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			cands = append(cands, p)
		}
	}
	if runtime.GOOS != "windows" {
		if home, err := os.UserHomeDir(); err == nil {
			cands = append(cands, filepath.Join(home, ".pyenv", "shims", "python3"))
		}
		cands = append(cands, "/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3")
	}
	// prefer a python that can import python-docx; fall back to the first found so
	// the caller still surfaces the real stderr instead of "no python".
	var first string
	seen := map[string]bool{}
	for _, p := range cands {
		if p == "" || seen[p] {
			continue
		}
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			continue
		}
		seen[p] = true
		if first == "" {
			first = p
		}
	}
	return first
}

// requireRendererFilesystemBoundary is fail-closed. Do not replace this with
// an environment variable: python-docx can still read controller files.
func requireRendererFilesystemBoundary() error {
	return ErrRendererIsolationUnavailable
}

// PythonAvailable reports whether an isolated python-docx renderer can run.
// Unisolated interpreters are not probed.
func PythonAvailable() bool {
	return requireRendererFilesystemBoundary() == nil
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := b.String()
	if out == "" {
		return "report"
	}
	return out
}

// Keep rapid retries from replacing an earlier export in the same second.
func nowStamp(_ context.Context) string {
	return time.Now().Format("20060102-150405.000000000")
}
