package selfupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func testToolPaths(t *testing.T) Paths {
	t.Helper()
	dir := t.TempDir()
	return Paths{
		Dir:      dir,
		Current:  filepath.Join(dir, "antifox"),
		New:      filepath.Join(dir, "antifox.new"),
		Sum:      filepath.Join(dir, "antifox.new.sha256"),
		Old:      filepath.Join(dir, "antifox.old"),
		Marker:   filepath.Join(dir, "antifox.upgrade.json"),
		Tools:    filepath.Join(dir, "tools"),
		ToolsNew: filepath.Join(dir, "tools.new"),
		ToolsOld: filepath.Join(dir, "tools.old"),
	}
}

// writeFullBundleTree writes a complete required-inventory bundle tree
// (all six binaries, both archives, VERSIONS.txt with correct hashes)
// into dir. nucleiContent distinguishes generations in assertions.
func writeFullBundleTree(t *testing.T, dir, nucleiContent string) {
	t.Helper()
	files := map[string]string{
		"nuclei": nucleiContent, "subfinder": "fake-subfinder-bin",
		"httpx": "fake-httpx-bin", "katana": "fake-katana-bin",
		"naabu": "fake-naabu-bin", "vulnx": "fake-vulnx-bin",
		"nuclei-templates.zip": "fake-templates-archive",
		"sqlmap.zip":           "fake-sqlmap-archive",
	}
	versions := map[string]string{}
	for _, tool := range stagedToolNames {
		versions[tool] = "v1"
	}
	for _, arch := range requiredBundleArchives {
		versions[arch] = "v1"
	}
	for name, content := range files {
		writeStageFile(t, filepath.Join(dir, name), content)
	}
	keys := make([]string, 0, len(versions))
	for k := range versions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var manifest strings.Builder
	for _, tool := range keys {
		content := files[tool]
		if content == "" {
			content = files[tool+".zip"]
		}
		sum := sha256.Sum256([]byte(content))
		manifest.WriteString(tool + "=" + versions[tool] + "\n")
		manifest.WriteString(tool + ".sha256=" + hex.EncodeToString(sum[:]) + "\n")
	}
	writeStageFile(t, filepath.Join(dir, "VERSIONS.txt"), manifest.String())
}

func stageFakeBinary(t *testing.T, p Paths, content string) {
	t.Helper()
	writeStageFile(t, p.New, content)
	if err := os.Chmod(p.New, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	if err := os.WriteFile(p.Sum, []byte(hex.EncodeToString(sum[:])), 0o644); err != nil {
		t.Fatal(err)
	}
}

const fakeOldBinary = "#!/bin/sh\necho old-antifox\n"
const fakeNewBinary = "#!/bin/sh\necho new-antifox\n"

func TestApplyStagedSwapsBinaryAndToolsTogether(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsNew, "new-nuclei")
	stageFakeBinary(t, p, fakeNewBinary)
	if err := writeMarker(p.Marker, marker{From: "2.1.22", To: "2.1.24", Tools: true}); err != nil {
		t.Fatal(err)
	}
	action, state := applyStaged(p)
	if action != Restart || !state.Pending {
		t.Fatalf("action=%v state=%+v, want Restart+Pending", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeNewBinary {
		t.Fatalf("current binary not swapped: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "new-nuclei" {
		t.Fatalf("tools not swapped with binary: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools.old rollback generation wrong: %q", got)
	}
	if _, err := os.Stat(p.ToolsNew); !os.IsNotExist(err) {
		t.Fatalf("tools.new staging left behind, stat err=%v", err)
	}
}

func TestApplyStagedDiscardsBothOnCorruptTools(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsNew, "new-nuclei")
	// Tamper after staging: hash no longer matches VERSIONS.txt.
	writeStageFile(t, filepath.Join(p.ToolsNew, "nuclei"), "tampered-nuclei")
	stageFakeBinary(t, p, fakeNewBinary)
	if err := writeMarker(p.Marker, marker{From: "2.1.22", To: "2.1.24", Tools: true}); err != nil {
		t.Fatal(err)
	}
	action, state := applyStaged(p)
	if action != Continue || !state.FailedStage {
		t.Fatalf("action=%v state=%+v, want Continue+FailedStage", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("binary changed despite corrupt tools: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools changed despite corrupt staging: %q", got)
	}
	if _, err := os.Stat(p.New); !os.IsNotExist(err) {
		t.Fatalf("staged binary not discarded, stat err=%v", err)
	}
	if _, err := os.Stat(p.ToolsNew); !os.IsNotExist(err) {
		t.Fatalf("tools staging not discarded, stat err=%v", err)
	}
	if _, err := os.Stat(p.ToolsOld); !os.IsNotExist(err) {
		t.Fatalf("tools.old created by discarded update, stat err=%v", err)
	}
}

func TestApplyStagedDiscardsBothOnBadBinary(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsNew, "new-nuclei")
	stageFakeBinary(t, p, fakeNewBinary)
	// Corrupt the staged checksum: binary verification must fail before
	// any tools swap happens.
	if err := os.WriteFile(p.Sum, []byte(strings.Repeat("0", 64)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(p.Marker, marker{From: "2.1.22", To: "2.1.24", Tools: true}); err != nil {
		t.Fatal(err)
	}
	action, state := applyStaged(p)
	if action != Continue || !state.FailedStage {
		t.Fatalf("action=%v state=%+v, want Continue+FailedStage", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("binary changed despite bad staged checksum: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools changed despite bad staged binary: %q", got)
	}
	if _, err := os.Stat(p.ToolsOld); !os.IsNotExist(err) {
		t.Fatalf("tools.old created by discarded update, stat err=%v", err)
	}
}

func TestApplyStagedResumeAfterCrashBetweenSwaps(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	// Previous attempt already swapped tools in, then died before the
	// binary swap: tools.new is gone, tools.old holds the old bundle.
	writeFullBundleTree(t, p.Tools, "new-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	stageFakeBinary(t, p, fakeNewBinary)
	if err := writeMarker(p.Marker, marker{From: "2.1.22", To: "2.1.24", Tools: true}); err != nil {
		t.Fatal(err)
	}
	action, state := applyStaged(p)
	if action != Restart || !state.Pending {
		t.Fatalf("action=%v state=%+v, want Restart+Pending on resume", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeNewBinary {
		t.Fatalf("current binary not swapped on resume: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "new-nuclei" {
		t.Fatalf("tools changed on resume: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools.old generation lost on resume: %q", got)
	}
}

func TestConfirmRollbackRestoresBinaryAndTools(t *testing.T) {
	p := testToolPaths(t)
	// Post-swap state of a failed new version.
	writeStageFile(t, p.Current, fakeNewBinary)
	writeStageFile(t, p.Old, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "new-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	m := marker{From: "2.1.22", To: "2.1.24", Attempts: maxAttempts, Tools: true}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := confirmOrRollback(p, m)
	if action != Restart || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Restart+RolledBack", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("binary not rolled back: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools not rolled back with binary: %q", got)
	}
	if _, err := os.Stat(p.ToolsOld); !os.IsNotExist(err) {
		t.Fatalf("tools.old generation not consumed by rollback, stat err=%v", err)
	}
}

func TestApplyStagedLegacyMarkerAdoptsJointRollback(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	// <=v2.1.23 staging already swapped the new tools in (tools.old
	// holds the previous bundle) and wrote no Tools flag. The tools
	// dir mtime sits at staging time, like the marker.
	writeFullBundleTree(t, p.Tools, "new-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	stageFakeBinary(t, p, fakeNewBinary)
	if err := writeMarker(p.Marker, marker{From: "2.1.23", To: "2.1.24", StagedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	action, state := applyStaged(p)
	if action != Restart || !state.Pending {
		t.Fatalf("action=%v state=%+v, want Restart+Pending", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeNewBinary {
		t.Fatalf("binary not swapped: %q", got)
	}
	m, ok := readMarker(p.Marker)
	if !ok || !m.Tools {
		t.Fatalf("marker did not adopt joint tools rollback: %+v ok=%v", m, ok)
	}
	// Failed boots: rollback must restore the previous tools too.
	m.Attempts = maxAttempts
	action, state = confirmOrRollback(p, m)
	if action != Restart || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Restart+RolledBack", action, state)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools not restored on legacy-marker rollback: %q", got)
	}
}
