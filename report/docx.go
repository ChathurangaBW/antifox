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
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"antifox/db"
	"antifox/engine/tool"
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
	py, err := rendererPython()
	if err != nil {
		return "", err
	}
	workDir, err = filepath.Abs(workDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return "", fmt.Errorf("Failed to create report directory: %w", err)
	}

	workspace, err := os.MkdirTemp(workDir, ".docx-")
	if err != nil {
		return "", fmt.Errorf("create renderer workspace: %w", err)
	}
	defer os.RemoveAll(workspace)
	isolation, err := tool.NewFilesystemIsolation(workspace)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrRendererIsolationUnavailable, err)
	}
	doc := BuildDoc(ctx, pg, in)
	if err := stageDocxImages(doc, workspace); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("assembly report JSON Failed: %w", err)
	}

	// write the embedded renderer + the input JSON to disk
	builderPath := filepath.Join(workspace, "report_builder.py")
	if err := os.WriteFile(builderPath, []byte(reportBuilderPy), 0o600); err != nil {
		return "", fmt.Errorf("Writing renderer failed: %w", err)
	}
	stamp := nowStamp(ctx)
	inPath := filepath.Join(workspace, "report.json")
	outPath := filepath.Join(workDir, fmt.Sprintf("task-%s-%s.docx", safeName(taskID), stamp))
	renderedPath := filepath.Join(workspace, "report.docx")
	if err := os.WriteFile(inPath, data, 0o600); err != nil {
		return "", fmt.Errorf("Writing Report JSON Failed: %w", err)
	}
	defer os.Remove(inPath)

	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd, err := rendererCommand(cctx, isolation, py, builderPath, inPath, renderedPath)
	if err != nil {
		return "", err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("python Rendering failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if _, err := os.Stat(renderedPath); err != nil {
		return "", fmt.Errorf("Render completed but output file not found: %w", err)
	}
	if err := os.Chmod(renderedPath, 0o600); err != nil {
		return "", fmt.Errorf("protect rendered report: %w", err)
	}
	if err := os.Rename(renderedPath, outPath); err != nil {
		return "", fmt.Errorf("publish rendered report: %w", err)
	}
	return outPath, nil
}

func rendererCommand(ctx context.Context, isolation *tool.ProcessIsolation, python string, args ...string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, python, args...)
	cmd.Dir = isolation.Workspace()
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if err := isolation.PrepareProcess(cmd); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRendererIsolationUnavailable, err)
	}
	return cmd, nil
}

// Stage only the images explicitly included in this report, not their parent
// directories. Rewrite paths so the renderer never needs controller filesystem
// access. Missing optional images retain the existing renderer's skip behavior.
func stageDocxImages(doc *reportDoc, workspace string) error {
	staged := map[string]string{}
	stage := func(path string) (string, error) {
		if path == "" {
			return "", nil
		}
		if name, ok := staged[path]; ok {
			return name, nil
		}
		src, err := os.Open(path)
		if os.IsNotExist(err) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("open report image: %w", err)
		}
		defer src.Close()
		info, err := src.Stat()
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("report image must be a regular file")
		}
		name := fmt.Sprintf("image-%d%s", len(staged), filepath.Ext(path))
		dst, err := os.OpenFile(filepath.Join(workspace, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", err
		}
		_, copyErr := io.Copy(dst, src)
		closeErr := dst.Close()
		if copyErr != nil {
			return "", fmt.Errorf("stage report image: %w", copyErr)
		}
		if closeErr != nil {
			return "", closeErr
		}
		staged[path] = name
		return name, nil
	}
	var err error
	doc.Meta.LogoPath, err = stage(doc.Meta.LogoPath)
	if err != nil {
		return err
	}
	for i := range doc.SystemsDetail {
		for j := range doc.SystemsDetail[i].Vulns {
			for k := range doc.SystemsDetail[i].Vulns[j].TestProcess {
				block := &doc.SystemsDetail[i].Vulns[j].TestProcess[k]
				if block.Type == "image" {
					block.Path, err = stage(block.Path)
					if err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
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

// Only a system-runtime interpreter can be exposed by ProcessIsolation. Do not
// fall back to a project interpreter running with controller filesystem access.
func rendererPython() (string, error) {
	if runtime.GOOS != "linux" {
		return "", ErrRendererIsolationUnavailable
	}
	if !tool.BubblewrapUsable() && !tool.LandlockAvailable() {
		return "", fmt.Errorf("%w: no filesystem boundary is available", ErrRendererIsolationUnavailable)
	}
	py, err := filepath.EvalSymlinks(findPython())
	if err != nil || !strings.HasPrefix(py, "/usr/") {
		return "", ErrRendererIsolationUnavailable
	}
	return py, nil
}

// PythonAvailable reports whether an isolated python-docx renderer can run.
// Unisolated interpreters are not probed.
func PythonAvailable() bool {
	py, err := rendererPython()
	if err != nil {
		return false
	}
	workspace, err := os.MkdirTemp("", "antifox-docx-probe-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(workspace)
	if err := os.Chmod(workspace, 0o700); err != nil {
		return false
	}
	isolation, err := tool.NewFilesystemIsolation(workspace)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd, err := rendererCommand(ctx, isolation, py, "-c", "import docx")
	if err != nil {
		return false
	}
	return cmd.Run() == nil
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
