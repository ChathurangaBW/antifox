//go:build linux

package report

import (
	"archive/zip"
	"context"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"antifox/engine/tool"
)

func TestRendererBoundaryDeniesControllerSecrets(t *testing.T) {
	workspace := t.TempDir()
	if err := os.Chmod(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "controller-secret")
	if err := os.WriteFile(secret, []byte("synthetic-controller-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-database-secret")
	t.Setenv("MCP_AMBIENT_TOKEN", "synthetic-provider-secret")
	isolation, err := tool.NewProcessIsolation(workspace)
	if err != nil {
		t.Fatal(err)
	}
	python, err := rendererPython()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd, err := rendererCommand(ctx, isolation, python, "-c", `
import os, pathlib, sys
assert "ANTIFOX_PG_DSN" not in os.environ
assert "MCP_AMBIENT_TOKEN" not in os.environ
try:
    pathlib.Path(sys.argv[1]).read_bytes()
except (FileNotFoundError, PermissionError):
    pass
else:
    raise AssertionError("controller secret was readable")
pathlib.Path("inside.txt").write_text("isolated")
print("secret denied")
`, secret)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "secret denied") {
		t.Fatalf("renderer boundary: %v %s", err, out)
	}
	if data, err := os.ReadFile(filepath.Join(workspace, "inside.txt")); err != nil || string(data) != "isolated" {
		t.Fatalf("workspace write: %q %v", data, err)
	}
}

func TestIsolatedDocxIncludesLogoAndCleansWorkspace(t *testing.T) {
	logo := filepath.Join(t.TempDir(), "logo.png")
	f, err := os.Create(logo)
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	if err := png.Encode(f, img); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	path, err := GenerateDocx(context.Background(), nil, &GenInput{Locale: "en-US", LogoPath: logo}, outDir, "logo-fixture")
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	foundImage := false
	for _, entry := range archive.File {
		if strings.HasPrefix(entry.Name, "word/media/") {
			foundImage = true
		}
	}
	if !foundImage {
		t.Fatal("the staged logo was not embedded in the real DOCX")
	}
	entries, err := os.ReadDir(outDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("renderer left intermediate files: %v %v", entries, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("report permissions: %v %v", info, err)
	}
}

func TestDocxImageStagingIsExplicitAndDeduplicated(t *testing.T) {
	assetDir := t.TempDir()
	imagePath := filepath.Join(assetDir, "evidence.png")
	if err := os.WriteFile(imagePath, []byte("image-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "controller-secret"), []byte("do not copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := &reportDoc{
		Meta: docMeta{LogoPath: imagePath},
		SystemsDetail: []systemDetail{{Vulns: []vulnDetail{{TestProcess: []procBlock{
			{Type: "image", Path: imagePath},
			{Type: "image", Path: filepath.Join(assetDir, "missing.png")},
		}}}}},
	}
	workspace := t.TempDir()
	if err := stageDocxImages(doc, workspace); err != nil {
		t.Fatal(err)
	}
	blocks := doc.SystemsDetail[0].Vulns[0].TestProcess
	if blocks[0].Path != doc.Meta.LogoPath || blocks[1].Path != "" || filepath.IsAbs(blocks[0].Path) {
		t.Fatalf("image paths were not staged correctly: %+v", blocks)
	}
	entries, err := os.ReadDir(workspace)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected staged files: %v %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(workspace, "controller-secret")); !os.IsNotExist(err) {
		t.Fatal("unreferenced controller file was exposed")
	}
}
