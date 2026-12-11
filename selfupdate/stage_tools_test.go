package selfupdate

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestExtractBundledTools(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range map[string]string{
		"antifox-v9-linux-arm64/antifox":                          "binary",
		"antifox-v9-linux-arm64/tools/nuclei":                     "nuclei-bin",
		"antifox-v9-linux-arm64/tools/VERSIONS.txt":               "nuclei=v3\n",
		"antifox-v9-linux-arm64/tools/licenses/nuclei-LICENSE.md": "license",
		"antifox-v9-linux-arm64/tools/../evil":                    "escape",
		"antifox-v9-linux-arm64/skills/x.md":                      "ignored",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	dest := filepath.Join(t.TempDir(), "tools")
	if err := extractBundledTools(zipPath, dest); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"nuclei":                     "nuclei-bin",
		"VERSIONS.txt":               "nuclei=v3\n",
		"licenses/nuclei-LICENSE.md": "license",
	} {
		got, err := os.ReadFile(filepath.Join(dest, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s: got %q err=%v want %q", name, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil")); !os.IsNotExist(err) {
		t.Fatalf("path traversal entry was extracted, stat err=%v", err)
	}
}

// makeBundleZip builds a release-style archive whose tools/ tree holds
// files (name -> content) and a VERSIONS.txt generated from versions
// (tool -> version) with correct SHA-256 lines, unless shaOverride
// supplies a different digest for a tool.
func makeBundleZip(t *testing.T, files, versions, shaOverride map[string]string) string {
	t.Helper()
	keys := make([]string, 0, len(versions))
	for k := range versions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var manifest strings.Builder
	for _, tool := range keys {
		fmt.Fprintf(&manifest, "%s=%s\n", tool, versions[tool])
		digest := shaOverride[tool]
		if digest == "" {
			// Archive components (sqlmap) are keyed by their zip filename.
			content, ok := files[tool]
			if !ok {
				content, ok = files[tool+".zip"]
			}
			if ok {
				sum := sha256.Sum256([]byte(content))
				digest = hex.EncodeToString(sum[:])
			}
		}
		if digest != "" {
			fmt.Fprintf(&manifest, "%s.sha256=%s\n", tool, digest)
		}
	}
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	add := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	add("antifox-v9/antifox", "binary")
	for name, content := range files {
		add("antifox-v9/tools/"+name, content)
	}
	add("antifox-v9/tools/VERSIONS.txt", manifest.String())
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return zipPath
}

func writeStageFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readStageFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestExtractBundledToolsAtomicSuccess(t *testing.T) {
	toolsDir := filepath.Join(t.TempDir(), "tools")
	writeStageFile(t, filepath.Join(toolsDir, "nuclei"), "old-nuclei")
	writeStageFile(t, filepath.Join(toolsDir, "stale.txt"), "stale")
	// A previous rollback generation exists; the swap must replace it, so
	// exactly one generation (the bundle being replaced) remains.
	writeStageFile(t, filepath.Join(toolsDir+".old", "junk"), "junk")
	zipPath := makeBundleZip(t,
		map[string]string{"nuclei": "new-nuclei"},
		map[string]string{"nuclei": "v3"},
		nil)
	if err := extractBundledToolsAtomic(zipPath, toolsDir); err != nil {
		t.Fatal(err)
	}
	if got := readStageFile(t, filepath.Join(toolsDir, "nuclei")); got != "new-nuclei" {
		t.Fatalf("tools/nuclei = %q, want new bundle", got)
	}
	if _, err := os.Stat(filepath.Join(toolsDir, "stale.txt")); !os.IsNotExist(err) {
		t.Fatalf("stale file survived wholesale bundle swap, stat err=%v", err)
	}
	if got := readStageFile(t, filepath.Join(toolsDir+".old", "nuclei")); got != "old-nuclei" {
		t.Fatalf("rollback generation tools.old/nuclei = %q, want previous bundle", got)
	}
	if _, err := os.Stat(filepath.Join(toolsDir+".old", "junk")); !os.IsNotExist(err) {
		t.Fatalf("previous rollback generation not replaced, stat err=%v", err)
	}
	if _, err := os.Stat(toolsDir + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staging dir left behind, stat err=%v", err)
	}
}

func TestExtractBundledToolsAtomicIncompleteKeepsOld(t *testing.T) {
	toolsDir := filepath.Join(t.TempDir(), "tools")
	writeStageFile(t, filepath.Join(toolsDir, "nuclei"), "old-nuclei")
	writeStageFile(t, filepath.Join(toolsDir, "extra.txt"), "keep-me")
	// subfinder is listed in VERSIONS.txt but missing from the archive:
	// the staged bundle is incomplete and must be rejected whole.
	zipPath := makeBundleZip(t,
		map[string]string{"nuclei": "new-nuclei"},
		map[string]string{"nuclei": "v3", "subfinder": "v2"},
		nil)
	if err := extractBundledToolsAtomic(zipPath, toolsDir); err == nil {
		t.Fatal("incomplete bundle was accepted")
	}
	if got := readStageFile(t, filepath.Join(toolsDir, "nuclei")); got != "old-nuclei" {
		t.Fatalf("old bundle touched by rejected update: %q", got)
	}
	if got := readStageFile(t, filepath.Join(toolsDir, "extra.txt")); got != "keep-me" {
		t.Fatalf("old bundle file touched by rejected update: %q", got)
	}
	if _, err := os.Stat(toolsDir + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staging dir left behind after rejection, stat err=%v", err)
	}
	if _, err := os.Stat(toolsDir + ".old"); !os.IsNotExist(err) {
		t.Fatalf("rollback generation created by rejected update, stat err=%v", err)
	}
}

func TestExtractBundledToolsAtomicCorruptHashKeepsOld(t *testing.T) {
	toolsDir := filepath.Join(t.TempDir(), "tools")
	writeStageFile(t, filepath.Join(toolsDir, "nuclei"), "old-nuclei")
	bad := sha256.Sum256([]byte("something-else"))
	zipPath := makeBundleZip(t,
		map[string]string{"nuclei": "new-nuclei"},
		map[string]string{"nuclei": "v3"},
		map[string]string{"nuclei": hex.EncodeToString(bad[:])})
	if err := extractBundledToolsAtomic(zipPath, toolsDir); err == nil {
		t.Fatal("hash-mismatched bundle was accepted")
	}
	if got := readStageFile(t, filepath.Join(toolsDir, "nuclei")); got != "old-nuclei" {
		t.Fatalf("old bundle touched by rejected update: %q", got)
	}
	if _, err := os.Stat(toolsDir + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staging dir left behind after rejection, stat err=%v", err)
	}
}

func TestExtractBundledToolsAtomicRecoversBackup(t *testing.T) {
	toolsDir := filepath.Join(t.TempDir(), "tools")
	// Simulate a crash between the swap's two renames: tools/ is gone,
	// the previous bundle sits in tools.old.
	writeStageFile(t, filepath.Join(toolsDir+".old", "nuclei"), "backup-nuclei")
	badZip := makeBundleZip(t,
		map[string]string{"nuclei": "new-nuclei"},
		map[string]string{"nuclei": "v3", "subfinder": "v2"},
		nil)
	if err := extractBundledToolsAtomic(badZip, toolsDir); err == nil {
		t.Fatal("incomplete bundle was accepted")
	}
	if got := readStageFile(t, filepath.Join(toolsDir, "nuclei")); got != "backup-nuclei" {
		t.Fatalf("crashed swap was not recovered: %q", got)
	}
	if _, err := os.Stat(toolsDir + ".old"); !os.IsNotExist(err) {
		t.Fatalf("recovered backup still lying around, stat err=%v", err)
	}
	// A later valid update then proceeds normally from the recovered state.
	goodZip := makeBundleZip(t,
		map[string]string{"nuclei": "new-nuclei"},
		map[string]string{"nuclei": "v3"},
		nil)
	if err := extractBundledToolsAtomic(goodZip, toolsDir); err != nil {
		t.Fatal(err)
	}
	if got := readStageFile(t, filepath.Join(toolsDir, "nuclei")); got != "new-nuclei" {
		t.Fatalf("tools/nuclei = %q after recovery + update", got)
	}
	if got := readStageFile(t, filepath.Join(toolsDir+".old", "nuclei")); got != "backup-nuclei" {
		t.Fatalf("rollback generation = %q, want recovered bundle", got)
	}
}

func TestExtractBundledToolsAtomicSQLMapArchive(t *testing.T) {
	versions := map[string]string{"nuclei": "v3", "sqlmap": "1.10"}
	withZip := map[string]string{"nuclei": "new-nuclei", "sqlmap.zip": "fake-sqlmap-archive"}
	withoutZip := map[string]string{"nuclei": "new-nuclei"}

	// Complete bundle including sqlmap.zip swaps in whole.
	toolsDir := filepath.Join(t.TempDir(), "tools")
	writeStageFile(t, filepath.Join(toolsDir, "nuclei"), "old-nuclei")
	good := makeBundleZip(t, withZip, versions, nil)
	if err := extractBundledToolsAtomic(good, toolsDir); err != nil {
		t.Fatal(err)
	}
	if got := readStageFile(t, filepath.Join(toolsDir, "sqlmap.zip")); got != "fake-sqlmap-archive" {
		t.Fatalf("sqlmap.zip = %q, want staged archive", got)
	}

	// VERSIONS.txt lists sqlmap but the archive is missing: reject whole,
	// previous bundle untouched.
	toolsDir2 := filepath.Join(t.TempDir(), "tools")
	writeStageFile(t, filepath.Join(toolsDir2, "nuclei"), "old-nuclei")
	bad := makeBundleZip(t, withoutZip, versions, nil)
	if err := extractBundledToolsAtomic(bad, toolsDir2); err == nil {
		t.Fatal("bundle listing sqlmap without sqlmap.zip was accepted")
	}
	if got := readStageFile(t, filepath.Join(toolsDir2, "nuclei")); got != "old-nuclei" {
		t.Fatalf("old bundle touched by rejected update: %q", got)
	}
	if _, err := os.Stat(toolsDir2 + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staging dir left behind after rejection, stat err=%v", err)
	}
}
