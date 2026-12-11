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

// omitBundleFile is the makeBundleZip sentinel content that drops a file
// from the fixture archive entirely (simulating a stripped bundle).
const omitBundleFile = "\x00omit-from-test-bundle"

// makeBundleZip builds a release-style archive whose tools/ tree holds
// files (name -> content) and a VERSIONS.txt generated from versions
// (tool -> version) with correct SHA-256 lines, unless shaOverride
// supplies a different digest for a tool. The fixture always carries the
// full required inventory (six binaries + both archives) unless a file's
// content is omitBundleFile; require-by-default mirrors the real bundle
// contract verifyStagedBundle enforces.
func makeBundleZip(t *testing.T, files, versions, shaOverride map[string]string) string {
	t.Helper()
	full := map[string]string{
		"nuclei": "fake-nuclei-bin", "subfinder": "fake-subfinder-bin",
		"httpx": "fake-httpx-bin", "katana": "fake-katana-bin",
		"naabu": "fake-naabu-bin", "vulnx": "fake-vulnx-bin",
		"nuclei-templates.zip": "fake-templates-archive",
		"sqlmap.zip":           "fake-sqlmap-archive",
	}
	for name, content := range files {
		full[name] = content
	}
	omitted := func(base string) bool {
		return full[base] == omitBundleFile || full[base+".zip"] == omitBundleFile
	}
	vers := map[string]string{}
	for k, v := range versions {
		vers[k] = v
	}
	for _, tool := range stagedToolNames {
		if _, ok := vers[tool]; !ok && !omitted(tool) {
			vers[tool] = "v1"
		}
	}
	for _, arch := range requiredBundleArchives {
		if _, ok := vers[arch]; !ok && !omitted(arch) {
			vers[arch] = "v1"
		}
	}
	keys := make([]string, 0, len(vers))
	for k := range vers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var manifest strings.Builder
	for _, tool := range keys {
		fmt.Fprintf(&manifest, "%s=%s\n", tool, vers[tool])
		digest := shaOverride[tool]
		if digest == "" && !omitted(tool) {
			if content, ok := full[tool]; ok {
				sum := sha256.Sum256([]byte(content))
				digest = hex.EncodeToString(sum[:])
			} else if content, ok := full[tool+".zip"]; ok {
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
	for name, content := range full {
		if content == omitBundleFile {
			continue
		}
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

func readStageFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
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
		map[string]string{"nuclei": "new-nuclei", "subfinder": omitBundleFile},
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
		map[string]string{"nuclei": "new-nuclei", "subfinder": omitBundleFile},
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
	withoutZip := map[string]string{"nuclei": "new-nuclei", "sqlmap.zip": omitBundleFile}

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

func TestVerifyStagedBundleRejectsStrippedManifest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tools")
	files := map[string]string{}
	for _, tool := range stagedToolNames {
		if tool == "subfinder" {
			continue // missing file AND missing manifest entries below
		}
		files[tool] = "fake-" + tool + "-bin"
	}
	files["nuclei-templates.zip"] = "fake-templates-archive"
	files["sqlmap.zip"] = "fake-sqlmap-archive"
	var manifest strings.Builder
	for name, content := range files {
		writeStageFile(t, filepath.Join(dir, name), content)
		key := strings.TrimSuffix(name, ".zip")
		sum := sha256.Sum256([]byte(content))
		manifest.WriteString(key + "=v1\n" + key + ".sha256=" + hex.EncodeToString(sum[:]) + "\n")
	}
	writeStageFile(t, filepath.Join(dir, "VERSIONS.txt"), manifest.String())
	err := verifyStagedBundle(dir)
	if err == nil || !strings.Contains(err.Error(), "missing subfinder") {
		t.Fatalf("stripped-manifest bundle accepted or wrong error: %v", err)
	}
	// Restoring the file alone is NOT enough: its VERSIONS.txt entries
	// (version + required checksum) are part of the fixed inventory.
	writeStageFile(t, filepath.Join(dir, "subfinder"), "fake-subfinder-bin")
	if err := verifyStagedBundle(dir); err == nil {
		t.Fatal("bundle with restored file but missing manifest checksum accepted")
	}
	// Restoring the manifest entries completes the bundle again.
	sum := sha256.Sum256([]byte("fake-subfinder-bin"))
	manifestPath := filepath.Join(dir, "VERSIONS.txt")
	manifestText := string(readStageFileBytes(t, manifestPath))
	manifestText += "subfinder=v1\nsubfinder.sha256=" + hex.EncodeToString(sum[:]) + "\n"
	if err := os.WriteFile(manifestPath, []byte(manifestText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyStagedBundle(dir); err != nil {
		t.Fatalf("complete bundle rejected: %v", err)
	}
}

func TestRequireBundledTools(t *testing.T) {
	for _, tc := range []struct {
		tag  string
		want bool
	}{
		{"2.1.19", false},
		{"2.1.20", true},
		{"2.1.26", true},
		{"3.0.0", true},
		{"v2.1.26", true},
		{"dev", true},
	} {
		if got := requireBundledTools(tc.tag); got != tc.want {
			t.Fatalf("requireBundledTools(%q)=%v want %v", tc.tag, got, tc.want)
		}
	}
}

func TestStageBundledToolsToolsLessArchive(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "binonly.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("antifox-v9-linux/antifox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("binary")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	dir := filepath.Join(t.TempDir(), "tools.new")
	if staged, err := stageBundledTools(zipPath, dir, true); err == nil || staged {
		t.Fatalf("tools-less archive accepted when tools required (staged=%v err=%v)", staged, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("staging dir left behind after rejection, stat err=%v", err)
	}
	if staged, err := stageBundledTools(zipPath, dir, false); staged || err != nil {
		t.Fatalf("tools-less archive rejected on legacy path (staged=%v err=%v)", staged, err)
	}
}

func TestVerifyStagedBundleRequiresVersions(t *testing.T) {
	bases := append(append([]string{}, stagedToolNames...), requiredBundleArchives...)
	for _, base := range bases {
		dir := filepath.Join(t.TempDir(), "tools")
		writeFullBundleTree(t, dir, "some-nuclei")
		manifestPath := filepath.Join(dir, "VERSIONS.txt")
		lines := strings.Split(string(readStageFileBytes(t, manifestPath)), "\n")
		kept := lines[:0]
		for _, l := range lines {
			key, _, ok := strings.Cut(l, "=")
			if !ok || key != base {
				kept = append(kept, l)
			}
		}
		if err := os.WriteFile(manifestPath, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		err := verifyStagedBundle(dir)
		if err == nil || !strings.Contains(err.Error(), base) {
			t.Fatalf("bundle missing %s version entry accepted (err=%v)", base, err)
		}
	}
}

func TestWriteMarkerAtomicOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "antifox.upgrade.json")
	if err := writeMarker(path, marker{From: "1", To: "2", Phase: phaseStaged}); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(path, marker{From: "1", To: "2", Attempts: 2, Phase: phaseSwapped}); err != nil {
		t.Fatal(err)
	}
	m, ok := readMarker(path)
	if !ok || m.Attempts != 2 || m.Phase != phaseSwapped {
		t.Fatalf("marker after overwrite wrong: %+v ok=%v", m, ok)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "antifox.upgrade.json" {
			t.Fatalf("temp marker leftover: %s", e.Name())
		}
	}
}
