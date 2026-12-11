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

func TestFinalizeStagedMarkerFailureCleansUp(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	binPath := filepath.Join(p.Dir, "antifox.new.part")
	writeStageFile(t, binPath, fakeNewBinary)
	if err := os.WriteFile(p.Sum, []byte("deadbeef"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeStageFile(t, filepath.Join(p.ToolsNew, "nuclei"), "staged-nuclei")
	// Marker path occupied by a directory: writeMarker must fail.
	if err := os.MkdirAll(p.Marker, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := finalizeStaged(p, binPath, "2.1.24", "2.1.25", true); err == nil {
		t.Fatal("finalizeStaged succeeded despite unwritable marker")
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current binary touched by failed finalize: %q", got)
	}
	if _, err := os.Stat(p.New); !os.IsNotExist(err) {
		t.Fatalf("staged binary left behind after marker failure, stat err=%v", err)
	}
	if _, err := os.Stat(p.Sum); !os.IsNotExist(err) {
		t.Fatalf("sum file left behind after marker failure, stat err=%v", err)
	}
	if _, err := os.Stat(p.ToolsNew); !os.IsNotExist(err) {
		t.Fatalf("tools staging left behind after marker failure, stat err=%v", err)
	}
}

func TestFinalizeStagedSuccess(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	binPath := filepath.Join(p.Dir, "antifox.new.part")
	writeStageFile(t, binPath, fakeNewBinary)
	if err := os.WriteFile(p.Sum, []byte("cafe"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeStageFile(t, filepath.Join(p.ToolsNew, "nuclei"), "staged-nuclei")
	if err := finalizeStaged(p, binPath, "2.1.24", "2.1.25", true); err != nil {
		t.Fatal(err)
	}
	if got := readStageFile(t, p.New); got != fakeNewBinary {
		t.Fatalf("staged binary wrong: %q", got)
	}
	m, ok := readMarker(p.Marker)
	if !ok || !m.Tools || m.To != "2.1.25" || m.From != "2.1.24" || m.Phase != phaseStaged {
		t.Fatalf("marker wrong: %+v ok=%v", m, ok)
	}
	if _, err := os.Stat(p.ToolsNew); err != nil {
		t.Fatalf("tools staging must remain for Bootstrap activation: %v", err)
	}
}

func TestSwapReplacesCurrentWithoutMissingWindow(t *testing.T) {
	if isWindows() {
		t.Skip("unix rename-replace semantics")
	}
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeStageFile(t, p.New, fakeNewBinary)
	writeStageFile(t, p.Old, "stale-backup")
	if err := os.WriteFile(p.Sum, []byte("cafe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := swap(p); err != nil {
		t.Fatal(err)
	}
	if got := readStageFile(t, p.Current); got != fakeNewBinary {
		t.Fatalf("current = %q, want staged", got)
	}
	if got := readStageFile(t, p.Old); got != fakeOldBinary {
		t.Fatalf("backup = %q, want previous current", got)
	}
	if _, err := os.Stat(p.Sum); !os.IsNotExist(err) {
		t.Fatalf("sum not cleared, stat err=%v", err)
	}
	// Missing staged binary: current and backup both stay intact.
	writeStageFile(t, p.Current, fakeOldBinary)
	if err := swap(p); err == nil {
		t.Fatal("swap with missing staged binary succeeded")
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current touched by failed swap: %q", got)
	}
}

func TestVerifyStagedBundleRequiresChecksums(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tools")
	writeFullBundleTree(t, dir, "some-nuclei")
	manifestPath := filepath.Join(dir, "VERSIONS.txt")
	lines := strings.Split(string(readStageFileBytes(t, manifestPath)), "\n")
	kept := lines[:0]
	for _, l := range lines {
		if !strings.HasPrefix(l, "httpx.sha256=") {
			kept = append(kept, l)
		}
	}
	if err := os.WriteFile(manifestPath, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	err := verifyStagedBundle(dir)
	if err == nil || !strings.Contains(err.Error(), "httpx") {
		t.Fatalf("bundle missing httpx checksum accepted (err=%v)", err)
	}
}

func TestApplyStagedWithoutMarkerDiscardsPair(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsNew, "new-nuclei")
	stageFakeBinary(t, p, fakeNewBinary)
	// No marker at all: Stage died between landing antifox.new and
	// recording the marker. The pair cannot activate jointly.
	action, state := applyStaged(p)
	if action != Continue || !state.FailedStage {
		t.Fatalf("action=%v state=%+v, want Continue+FailedStage", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current binary touched: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("installed tools touched: %q", got)
	}
	for _, gone := range []string{p.New, p.Sum, p.ToolsNew} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("staged leftover %s not discarded, stat err=%v", gone, err)
		}
	}
}

func TestApplyStagedCorruptMarkerDiscardsPair(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsNew, "new-nuclei")
	stageFakeBinary(t, p, fakeNewBinary)
	if err := os.WriteFile(p.Marker, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	action, state := applyStaged(p)
	if action != Continue || !state.FailedStage {
		t.Fatalf("action=%v state=%+v, want Continue+FailedStage", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current binary touched: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("installed tools touched: %q", got)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatalf("corrupt marker left behind, stat err=%v", err)
	}
	if _, err := os.Stat(p.ToolsNew); !os.IsNotExist(err) {
		t.Fatalf("tools.new left behind, stat err=%v", err)
	}
}

func TestDiscardIncompleteStaging(t *testing.T) {
	// phase=staged + tools.new present + no antifox.new: interrupted
	// staging, discard everything staged, keep current pair.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsNew, "new-nuclei")
	if err := os.WriteFile(p.Sum, []byte("cafe"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := marker{From: "2.1.25", To: "2.1.26", Tools: true, Phase: phaseStaged, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state, handled := discardIncompleteStaging(p, m)
	if !handled || action != Continue || !state.FailedStage {
		t.Fatalf("handled=%v action=%v state=%+v, want handled Continue+FailedStage", handled, action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current binary touched: %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("installed tools touched: %q", got)
	}
	for _, gone := range []string{p.Marker, p.Sum, p.ToolsNew} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("staged leftover %s not discarded, stat err=%v", gone, err)
		}
	}

	// Post-swap marker (phase=swapped) is NOT incomplete staging, even
	// if a stray tools.new exists: confirmOrRollback owns it.
	p2 := testToolPaths(t)
	writeStageFile(t, p2.Current, fakeNewBinary)
	writeFullBundleTree(t, p2.Tools, "new-nuclei")
	writeFullBundleTree(t, p2.ToolsNew, "stray-nuclei")
	m2 := marker{From: "2.1.25", To: "2.1.26", Tools: true, Phase: phaseSwapped, StagedAt: 123}
	if _, _, handled := discardIncompleteStaging(p2, m2); handled {
		t.Fatal("post-swap marker misclassified as incomplete staging")
	}
	if _, err := os.Stat(p2.ToolsNew); err != nil {
		t.Fatalf("stray tools.new touched by non-handled path: %v", err)
	}

	// phase=staged without tools.new (binary-only) is not handled here;
	// legacy/post-swap interpretation applies.
	p3 := testToolPaths(t)
	writeStageFile(t, p3.Current, fakeNewBinary)
	m3 := marker{From: "2.1.25", To: "2.1.26", Phase: phaseStaged, StagedAt: 123}
	if _, _, handled := discardIncompleteStaging(p3, m3); handled {
		t.Fatal("binary-only staged marker misclassified as incomplete staging")
	}
}

func TestRollbackResumesAfterSupervisorRestore(t *testing.T) {
	// Interrupted rollback: renames died midway, supervisor restored
	// antifox.old over antifox (Current=old binary), the failed new
	// binary sits in .failed, tools are still the new generation.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeStageFile(t, p.Current+".failed", fakeNewBinary)
	writeFullBundleTree(t, p.Tools, "new-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	if err := rollback(p, true); err != nil {
		t.Fatal(err)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools not rolled back on resume: %q", got)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current binary changed on resume: %q", got)
	}
	if _, err := os.Stat(p.Current + ".failed"); !os.IsNotExist(err) {
		t.Fatalf(".failed leftover not cleaned, stat err=%v", err)
	}
}

func TestRollbackRestoresToolsBeforeBinaryWhenBackupMissing(t *testing.T) {
	// Current missing too (no supervisor ran yet): rollback cannot
	// restore the binary, but the tools-first ordering still leaves
	// the previous tools generation in place so the pair is
	// consistent once the supervisor restores the old binary.
	p := testToolPaths(t)
	writeStageFile(t, p.Current+".failed", fakeNewBinary)
	writeFullBundleTree(t, p.Tools, "new-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	if err := rollback(p, true); err == nil {
		t.Fatal("rollback with neither current nor backup binary succeeded")
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools not restored before binary failure: %q", got)
	}
}

func TestManualRollbackCompletesAndRetainsMatchingPair(t *testing.T) {
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	writeStageFile(t, p.Old, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "new-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	m := marker{Tools: true, Phase: phaseRollback, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	renamed, err := completeManualRollback(p, m)
	if err != nil || !renamed {
		t.Fatalf("renamed=%v err=%v, want true/nil", renamed, err)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current after rollback = %q, want previous binary", got)
	}
	if got := readStageFile(t, p.Old); got != fakeNewBinary {
		t.Fatalf("retained backup = %q, want displaced binary", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools after rollback = %q, want previous generation", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "new-nuclei" {
		t.Fatalf("retained tools generation = %q, want matching displaced generation", got)
	}
	if got, ok := readMarker(p.Marker); !ok || got.Phase != phaseRollbackSwapped {
		t.Fatalf("marker phase after completion = %+v ok=%v, want %s", got, ok, phaseRollbackSwapped)
	}
	if _, err := os.Stat(p.Tools + rollbackWorkingSuffix); !os.IsNotExist(err) {
		t.Fatalf("working sentinel left behind, stat err=%v", err)
	}

	// Second rollback (roll forward): the retained pair must match
	// again in the other direction.
	m2 := marker{Tools: true, Phase: phaseRollback, StagedAt: 456}
	if err := writeMarker(p.Marker, m2); err != nil {
		t.Fatal(err)
	}
	if _, err := completeManualRollback(p, m2); err != nil {
		t.Fatal(err)
	}
	if got := readStageFile(t, p.Current); got != fakeNewBinary {
		t.Fatalf("current after roll-forward = %q, want new binary", got)
	}
	if got := readStageFile(t, p.Old); got != fakeOldBinary {
		t.Fatalf("retained backup after roll-forward = %q", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "new-nuclei" {
		t.Fatalf("tools after roll-forward = %q, want new generation", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "old-nuclei" {
		t.Fatalf("retained tools after roll-forward = %q, want old generation", got)
	}
}

func TestResumeManualRollbackAfterToolsBeforeBinary(t *testing.T) {
	// Interrupted after tools generations swapped, before the binary
	// swap: the state v2.1.26 served as a mixed pair on a settled
	// install. Resume must finish the binary swap, not boot mixed.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	writeStageFile(t, p.Old, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "new-nuclei")
	m := marker{Tools: true, Phase: phaseRollbackTools, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Restart || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Restart+RolledBack", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current after resume = %q, want previous binary", got)
	}
	if got := readStageFile(t, p.Old); got != fakeNewBinary {
		t.Fatalf("backup after resume = %q, want displaced binary", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools changed by resume = %q, want previous generation untouched", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "new-nuclei" {
		t.Fatalf("retained tools = %q, want new generation", got)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatalf("marker left after completed resume, stat err=%v", err)
	}
}

func TestResumeManualRollbackMidBinarySwap(t *testing.T) {
	// Died between Current->.swap and Old->Current; supervisor
	// restored Old over Current. Disk: previous binary running,
	// displaced binary in .swap, no Old. Resume retains .swap as the
	// roll-forward backup and continues without restarting.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeStageFile(t, p.Current+".swap", fakeNewBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "new-nuclei")
	m := marker{Tools: true, Phase: phaseRollbackTools, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Continue || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Continue+RolledBack", action, state)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current touched: %q", got)
	}
	if got := readStageFile(t, p.Old); got != fakeNewBinary {
		t.Fatalf("roll-forward backup = %q, want displaced binary retained from .swap", got)
	}
	if _, err := os.Stat(p.Current + ".swap"); !os.IsNotExist(err) {
		t.Fatalf(".swap left behind, stat err=%v", err)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatalf("marker left behind, stat err=%v", err)
	}
}

func TestResumeManualRollbackSwappedPhase(t *testing.T) {
	// Died after the binary swap (phase advanced), before the
	// roll-forward retain rename and marker removal.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeOldBinary)
	writeStageFile(t, p.Current+".swap", fakeNewBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "new-nuclei")
	m := marker{Tools: true, Phase: phaseRollbackSwapped, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Continue || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Continue+RolledBack", action, state)
	}
	if got := readStageFile(t, p.Old); got != fakeNewBinary {
		t.Fatalf("roll-forward backup = %q, want displaced binary", got)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools touched: %q", got)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatalf("marker left behind, stat err=%v", err)
	}
}

func TestResumeManualRollbackToolsSwapInterrupted(t *testing.T) {
	// Died mid tools-generation swap: current tree set aside in
	// .rollback-tmp, tools/ missing, sentinel present. Resume must
	// finish the swap (previous generation in tools/, displaced
	// generation retained in tools.old) and then swap the binary.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	writeStageFile(t, p.Old, fakeOldBinary)
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	writeFullBundleTree(t, p.Tools+rollbackTmpSuffix, "new-nuclei")
	writeStageFile(t, p.Tools+rollbackWorkingSuffix, "working\n")
	m := marker{Tools: true, Phase: phaseRollback, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Restart || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Restart+RolledBack", action, state)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools after resume = %q, want previous generation", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "new-nuclei" {
		t.Fatalf("retained tools = %q, want displaced generation", got)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current after resume = %q, want previous binary", got)
	}
	for _, gone := range []string{p.Tools + rollbackTmpSuffix, p.Tools + rollbackWorkingSuffix, p.Marker} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("leftover %s not cleaned, stat err=%v", gone, err)
		}
	}
}

func TestResumeManualRollbackKeepsMarkerOnRepeatedFailure(t *testing.T) {
	// Unfinishable state (tmp tree present but tools.old also
	// present): resume must NEVER clear the marker on failure — even
	// past maxAttempts — because forgetting the rollback intent could
	// leave a mixed pair serving as if healthy. The marker is kept
	// (attempts incremented) so every later boot retries completion.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	writeFullBundleTree(t, p.Tools+rollbackTmpSuffix, "new-nuclei")
	writeStageFile(t, p.Tools+rollbackWorkingSuffix, "working\n")
	m := marker{Tools: true, Phase: phaseRollback, Attempts: maxAttempts, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Halt || state.Detail == "" {
		t.Fatalf("action=%v state=%+v, want Halt with failure detail (never serve an unproven pair)", action, state)
	}
	cur, ok := readMarker(p.Marker)
	if !ok {
		t.Fatal("marker cleared on resume failure; rollback intent forgotten")
	}
	if cur.Attempts != maxAttempts+1 {
		t.Fatalf("attempts = %d, want %d (incremented, kept)", cur.Attempts, maxAttempts+1)
	}
}

func TestResumeManualRollbackAfterRenameBeforeSentinel(t *testing.T) {
	// Boundary: Tools->tmp rename done, sentinel not yet written
	// (crash between the two, in that order). tmp presence alone must
	// drive completion: previous generation into tools/, displaced
	// generation retained in tools.old, then the binary swap.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	writeStageFile(t, p.Old, fakeOldBinary)
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	writeFullBundleTree(t, p.Tools+rollbackTmpSuffix, "new-nuclei")
	m := marker{Tools: true, Phase: phaseRollback, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Restart || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Restart+RolledBack", action, state)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools after resume = %q, want previous generation", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "new-nuclei" {
		t.Fatalf("retained tools = %q, want displaced generation", got)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current after resume = %q, want previous binary", got)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatalf("marker left after completed resume, stat err=%v", err)
	}
}

func TestResumeManualRollbackSwapDoneSentinelPresent(t *testing.T) {
	// Boundary: tools swap fully done (both trees present, tmp
	// absent) but marker phase not yet advanced and sentinel still
	// present. Resume must NOT swap generations back; it advances
	// phases and completes the binary swap only.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	writeStageFile(t, p.Old, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "old-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "new-nuclei")
	writeStageFile(t, p.Tools+rollbackWorkingSuffix, "working\n")
	m := marker{Tools: true, Phase: phaseRollback, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Restart || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Restart+RolledBack", action, state)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools swapped back by resume = %q, want previous generation kept", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "new-nuclei" {
		t.Fatalf("retained tools = %q, want displaced generation kept", got)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current after resume = %q, want previous binary", got)
	}
	if _, err := os.Stat(p.Tools + rollbackWorkingSuffix); !os.IsNotExist(err) {
		t.Fatalf("sentinel left behind, stat err=%v", err)
	}
}

func TestResumeManualRollbackSentinelOnlyStateWithFingerprint(t *testing.T) {
	// Defensive depth: a sentinel present with both trees present
	// and tmp absent is the "done" shape under the rename-first
	// ordering invariant, but if the active tools still fingerprint
	// as the CURRENT generation (marker carries the previous
	// generation's VERSIONS.txt SHA-256), resume must perform the
	// swap rather than trust the shape.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	writeStageFile(t, p.Old, fakeOldBinary)
	writeFullBundleTree(t, p.Tools, "new-nuclei")
	writeFullBundleTree(t, p.ToolsOld, "old-nuclei")
	writeStageFile(t, p.Tools+rollbackWorkingSuffix, "working\n")
	prevSHA := fileSHA256Hex(filepath.Join(p.ToolsOld, "VERSIONS.txt"))
	if prevSHA == "" {
		t.Fatal("could not fingerprint previous tools VERSIONS.txt")
	}
	m := marker{Tools: true, Phase: phaseRollback, PrevToolsSHA: prevSHA, StagedAt: 123}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := resumeManualRollback(p, m)
	if action != Restart || !state.RolledBack {
		t.Fatalf("action=%v state=%+v, want Restart+RolledBack", action, state)
	}
	if got := readStageFile(t, filepath.Join(p.Tools, "nuclei")); got != "old-nuclei" {
		t.Fatalf("tools after resume = %q, want previous generation swapped in", got)
	}
	if got := readStageFile(t, filepath.Join(p.ToolsOld, "nuclei")); got != "new-nuclei" {
		t.Fatalf("retained tools = %q, want displaced generation", got)
	}
	if got := readStageFile(t, p.Current); got != fakeOldBinary {
		t.Fatalf("current after resume = %q, want previous binary", got)
	}
}

func TestConfirmOrRollbackHaltsAndKeepsMarkerOnFailure(t *testing.T) {
	// Automatic rollback fails (no backup binary exists): boot must
	// Halt (never serve the repeatedly failing new binary as healthy)
	// and keep the marker so the next boot retries the rollback.
	p := testToolPaths(t)
	writeStageFile(t, p.Current, fakeNewBinary)
	// No p.Old backup, no .failed leftover: rollback() must fail.
	m := marker{From: "2.1.28", To: "2.1.29", Attempts: maxAttempts, Phase: phaseSwapped}
	if err := writeMarker(p.Marker, m); err != nil {
		t.Fatal(err)
	}
	action, state := confirmOrRollback(p, m)
	if action != Halt || state.Detail == "" {
		t.Fatalf("action=%v state=%+v, want Halt with failure detail", action, state)
	}
	cur, ok := readMarker(p.Marker)
	if !ok {
		t.Fatal("marker cleared after failed rollback; intent forgotten")
	}
	if cur.Attempts != maxAttempts+1 {
		t.Fatalf("attempts = %d, want %d (incremented, kept)", cur.Attempts, maxAttempts+1)
	}
}
