package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"antifox/db"
)

func TestKaliToolCatalogIntegrity(t *testing.T) {
	cat := KaliToolCatalog()
	if len(cat) < 15 {
		t.Fatalf("expected at least 15 tools in KaliToolCatalog, got %d", len(cat))
	}
	seen := map[string]bool{}
	for _, sp := range cat {
		if sp.Key == "" || sp.Binary == "" || sp.Category == "" || sp.Description == "" || sp.InstallMethod == "" {
			t.Fatalf("incomplete KaliToolSpec: %+v", sp)
		}
		if !reToolKey.MatchString(sp.Key) {
			t.Fatalf("invalid tool key %q", sp.Key)
		}
		if seen[sp.Key] {
			t.Fatalf("duplicate tool key %q", sp.Key)
		}
		seen[sp.Key] = true
		if containsCJK(sp.Description) {
			t.Fatalf("tool %q description contains CJK characters: %q", sp.Key, sp.Description)
		}
		got, ok := LookupKaliSpec(sp.Key)
		if !ok || got.Key != sp.Key {
			t.Fatalf("LookupKaliSpec(%q) failed", sp.Key)
		}
	}
	// Check hyphenated binary lookup (interactsh-client -> interactsh_client).
	if sp, ok := LookupKaliSpec("interactsh-client"); !ok || sp.Key != "interactsh_client" {
		t.Fatalf("LookupKaliSpec(interactsh-client) = %+v, %v", sp, ok)
	}
}

func TestEnsureKaliBinDirAndFormatShellHint(t *testing.T) {
	tmp := t.TempDir()
	binDir := ensureKaliBinDir(tmp)

	cli := filepath.Join(binDir, "antifox-tool")
	st, err := os.Stat(cli)
	if err != nil {
		t.Fatalf("antifox-tool script not created: %v", err)
	}
	if st.Mode()&0o111 == 0 {
		t.Fatalf("antifox-tool is not executable: mode=%v", st.Mode())
	}

	// Create a fake binary in binDir and verify formatShellHint detects it as [installed].
	fakeBin := filepath.Join(binDir, "fake_kali_scanner")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\necho v1.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	execRaw, _ := json.Marshal(map[string]string{"binary": "fake_kali_scanner"})
	installedHint := formatShellHint(&db.Tool{
		Key:         "fake_kali_scanner",
		Description: "Fake scanner for unit test",
		Kind:        "shell",
		Exec:        execRaw,
	})
	if !strings.Contains(installedHint, "[installed]") {
		t.Fatalf("expected [installed] in hint, got %q", installedHint)
	}

	missingHint := formatShellHint(&db.Tool{
		Key:         "nonexistent_kali_xyz",
		Description: "Missing scanner",
		Kind:        "shell",
	})
	if !strings.Contains(missingHint, "[not installed") || !strings.Contains(missingHint, "ensure_kali_tool") {
		t.Fatalf("expected [not installed ... ensure_kali_tool] in hint, got %q", missingHint)
	}
}

func TestSelectReleaseAssetAndArchiveExtraction(t *testing.T) {
	assets := []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	}{
		{Name: "httpx_1.6.0_checksums.txt", BrowserDownloadURL: "https://example.com/checksums.txt"},
		{Name: "httpx_1.6.0_linux_amd64.deb", BrowserDownloadURL: "https://example.com/httpx.deb"},
		{Name: "httpx_1.6.0_linux_amd64.zip", BrowserDownloadURL: "https://example.com/httpx_linux_amd64.zip"},
		{Name: "httpx_1.6.0_linux_arm64.zip", BrowserDownloadURL: "https://example.com/httpx_linux_arm64.zip"},
		{Name: "httpx_1.6.0_macOS_arm64.zip", BrowserDownloadURL: "https://example.com/httpx_macos_arm64.zip"},
	}

	name, url := selectReleaseAsset(assets, "linux", "amd64")
	if name != "httpx_1.6.0_linux_amd64.zip" || url != "https://example.com/httpx_linux_amd64.zip" {
		t.Fatalf("selectReleaseAsset(linux/amd64) = (%q, %q)", name, url)
	}

	nameArm, _ := selectReleaseAsset(assets, "darwin", "arm64")
	if nameArm != "httpx_1.6.0_macOS_arm64.zip" {
		t.Fatalf("selectReleaseAsset(darwin/arm64) = %q", nameArm)
	}

	// Test zip extraction
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	zf, err := zw.Create("nested/httpx")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = zf.Write([]byte("#!/bin/sh\necho httpx-zip-ok\n"))
	_ = zw.Close()

	dstZip := filepath.Join(t.TempDir(), "httpx")
	if err := extractBinaryFromZip(zbuf.Bytes(), "httpx", dstZip); err != nil {
		t.Fatalf("extractBinaryFromZip: %v", err)
	}
	gotZip, err := os.ReadFile(dstZip)
	if err != nil || !strings.Contains(string(gotZip), "httpx-zip-ok") {
		t.Fatalf("extracted zip content mismatch: %q (%v)", string(gotZip), err)
	}

	// Test tar.gz extraction
	var tbuf bytes.Buffer
	gzw := gzip.NewWriter(&tbuf)
	tw := tar.NewWriter(gzw)
	payload := []byte("#!/bin/sh\necho ffuf-tar-ok\n")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "ffuf_2.1.0/ffuf",
		Mode:     0o755,
		Size:     int64(len(payload)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gzw.Close()

	dstTar := filepath.Join(t.TempDir(), "ffuf")
	if err := extractBinaryFromTarGz(tbuf.Bytes(), "ffuf", dstTar); err != nil {
		t.Fatalf("extractBinaryFromTarGz: %v", err)
	}
	gotTar, err := os.ReadFile(dstTar)
	if err != nil || !strings.Contains(string(gotTar), "ffuf-tar-ok") {
		t.Fatalf("extracted tar.gz content mismatch: %q (%v)", string(gotTar), err)
	}
}

func TestInstallBundledToolsFrom(t *testing.T) {
	exeDir := t.TempDir()
	toolsDir := filepath.Join(exeDir, "tools")
	binDir := t.TempDir()
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sha := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	write(toolsDir, "nuclei", "fake-nuclei-v1")
	write(toolsDir, "subfinder", "fake-subfinder-v1")
	write(toolsDir, "VERSIONS.txt", "nuclei=v1\nsubfinder=v1\nkatana=v1\n")
	write(toolsDir, "evil.sh", "must-not-install")
	if err := os.Symlink(filepath.Join(toolsDir, "nuclei"), filepath.Join(toolsDir, "httpx")); err != nil {
		t.Fatal(err)
	}
	// A pre-existing user tool with no bundle record (katana).
	write(binDir, "katana", "user-katana")
	installBundledToolsFrom(exeDir, binDir)
	for tool, want := range map[string]string{"nuclei": "fake-nuclei-v1", "subfinder": "fake-subfinder-v1"} {
		got, err := os.ReadFile(filepath.Join(binDir, tool))
		if err != nil || string(got) != want {
			t.Fatalf("bundled %s not installed: %q %v", tool, got, err)
		}
	}
	for _, skipped := range []string{"VERSIONS.txt", "evil.sh", "httpx"} {
		if _, err := os.Stat(filepath.Join(binDir, skipped)); !os.IsNotExist(err) {
			t.Fatalf("%s must not be installed as a tool", skipped)
		}
	}
	if got := string(readFileMust(t, filepath.Join(binDir, "katana"))); got != "user-katana" {
		t.Fatalf("user tool without bundle record was overwritten: %q", got)
	}
	// Hash baselines recorded for exactly the tools AntiFox installed.
	hashes := readRecordFile(filepath.Join(binDir, bundledHashesFile))
	if hashes["nuclei"] != sha("fake-nuclei-v1") || hashes["subfinder"] != sha("fake-subfinder-v1") {
		t.Fatalf("hash records wrong: %v", hashes)
	}
	if _, ok := hashes["katana"]; ok {
		t.Fatalf("user tool katana must not get a hash baseline: %v", hashes)
	}
	// Same bundled version: a user-modified binary is preserved.
	write(binDir, "nuclei", "user-updated-nuclei")
	installBundledToolsFrom(exeDir, binDir)
	if got := string(readFileMust(t, filepath.Join(binDir, "nuclei"))); got != "user-updated-nuclei" {
		t.Fatalf("user-updated tool was overwritten at same version: %q", got)
	}
	// Package upgrade: a locally modified tool is STILL preserved (its
	// hash no longer matches the installed baseline), while an untouched
	// managed tool updates to the new bundle.
	write(toolsDir, "nuclei", "fake-nuclei-v2")
	write(toolsDir, "subfinder", "fake-subfinder-v2")
	write(toolsDir, "VERSIONS.txt", "nuclei=v2\nsubfinder=v2\nkatana=v1\n")
	installBundledToolsFrom(exeDir, binDir)
	if got := string(readFileMust(t, filepath.Join(binDir, "nuclei"))); got != "user-updated-nuclei" {
		t.Fatalf("locally modified tool was overwritten by package upgrade: %q", got)
	}
	if got := string(readFileMust(t, filepath.Join(binDir, "subfinder"))); got != "fake-subfinder-v2" {
		t.Fatalf("untouched managed tool did not update with package: %q", got)
	}
	hashes = readRecordFile(filepath.Join(binDir, bundledHashesFile))
	if hashes["subfinder"] != sha("fake-subfinder-v2") || hashes["nuclei"] != sha("fake-nuclei-v1") {
		t.Fatalf("hash records after upgrade wrong: %v", hashes)
	}
	// Bundled katana appears later; the user's record-less copy still wins.
	write(toolsDir, "katana", "bundled-katana")
	installBundledToolsFrom(exeDir, binDir)
	if got := string(readFileMust(t, filepath.Join(binDir, "katana"))); got != "user-katana" {
		t.Fatalf("user tool without bundle record was overwritten: %q", got)
	}
	// No tools dir beside the executable (dev run) is a no-op, not an error.
	installBundledToolsFrom(t.TempDir(), binDir)
}

func readFileMust(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInstallBundledLegacyAdoption(t *testing.T) {
	exeDir := t.TempDir()
	toolsDir := filepath.Join(exeDir, "tools")
	binDir := t.TempDir()
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sha := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	write(toolsDir, "httpx", "bundled-httpx-v2")
	write(toolsDir, "katana", "bundled-katana-v2")
	write(toolsDir, "subfinder", "bundled-subfinder-v1")
	write(toolsDir, "naabu", "bundled-naabu-v2")
	write(toolsDir, "VERSIONS.txt",
		"httpx=v2\nhttpx.sha256="+sha("bundled-httpx-v2")+"\n"+
			"katana=v2\nkatana.sha256="+sha("bundled-katana-v2")+"\n"+
			"subfinder=v1\nsubfinder.sha256="+sha("bundled-subfinder-v1")+"\n"+
			"naabu=v2\nnaabu.sha256="+sha("bundled-naabu-v2")+"\n")
	// Previous bundle generation (tools.old) supplies trusted hashes:
	// httpx and subfinder installed copies match it byte-for-byte.
	prevDir := filepath.Join(exeDir, "tools.old")
	if err := os.MkdirAll(prevDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write(prevDir, "VERSIONS.txt",
		"httpx=v1.13.1\nhttpx.sha256="+sha("bundled-httpx-v1")+"\n"+
			"subfinder=v1\nsubfinder.sha256="+sha("bundled-subfinder-v1")+"\n")
	// Legacy state (v2.1.21/v2.1.22): version records, no hash baseline.
	// httpx is the untouched trusted copy; katana is a text sentinel;
	// subfinder is byte-identical to the current bundle; naabu is a
	// script that PRINTS the recorded version — version output alone
	// must not earn adoption (its bytes match no trusted hash).
	write(binDir, "httpx", "bundled-httpx-v1")
	write(binDir, "katana", "not-a-tool-sentinel")
	write(binDir, "subfinder", "bundled-subfinder-v1")
	write(binDir, "naabu", "#!/bin/sh\necho 'Current Version: 2.8.0'\n")
	if err := os.Chmod(filepath.Join(binDir, "naabu"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(binDir, bundledVersionsFile, "httpx=v1.13.1\nkatana=v1.9.0\nsubfinder=v1\nnaabu=2.8.0\n")
	installBundledToolsFrom(exeDir, binDir)
	if got := string(readFileMust(t, filepath.Join(binDir, "httpx"))); got != "bundled-httpx-v2" {
		t.Fatalf("trusted legacy httpx did not update on package upgrade: %q", got)
	}
	if got := string(readFileMust(t, filepath.Join(binDir, "katana"))); got != "not-a-tool-sentinel" {
		t.Fatalf("legacy sentinel katana was overwritten: %q", got)
	}
	if got := string(readFileMust(t, filepath.Join(binDir, "naabu"))); !strings.Contains(got, "Current Version") {
		t.Fatalf("version-printing naabu was overwritten without trusted bytes: %q", got)
	}
	hashes := readRecordFile(filepath.Join(binDir, bundledHashesFile))
	if hashes["httpx"] != sha("bundled-httpx-v2") {
		t.Fatalf("httpx hash baseline not adopted after legacy update: %v", hashes)
	}
	if hashes["subfinder"] != sha("bundled-subfinder-v1") {
		t.Fatalf("subfinder hash baseline not adopted at same version: %v", hashes)
	}
	for _, tool := range []string{"katana", "naabu"} {
		if _, ok := hashes[tool]; ok {
			t.Fatalf("%s must not get a hash baseline: %v", tool, hashes)
		}
	}
	// Once baselined, later local modification is preserved across upgrades.
	write(binDir, "httpx", "user-httpx-again")
	write(toolsDir, "httpx", "bundled-httpx-v3")
	write(toolsDir, "VERSIONS.txt",
		"httpx=v3\nhttpx.sha256="+sha("bundled-httpx-v3")+"\n"+
			"katana=v2\nkatana.sha256="+sha("bundled-katana-v2")+"\n"+
			"subfinder=v1\nsubfinder.sha256="+sha("bundled-subfinder-v1")+"\n"+
			"naabu=v2\nnaabu.sha256="+sha("bundled-naabu-v2")+"\n")
	installBundledToolsFrom(exeDir, binDir)
	if got := string(readFileMust(t, filepath.Join(binDir, "httpx"))); got != "user-httpx-again" {
		t.Fatalf("modified httpx overwritten after baseline adoption: %q", got)
	}
}

func TestLegacyBundledHashTableComplete(t *testing.T) {
	for _, platform := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"} {
		byTool, ok := legacyBundledHashes[platform]
		if !ok {
			t.Fatalf("missing embedded legacy hashes for %s", platform)
		}
		for _, tool := range []string{"nuclei", "subfinder", "httpx", "katana", "naabu", "vulnx"} {
			if len(byTool[tool]) != 64 {
				t.Fatalf("%s %s hash malformed: %q", platform, tool, byTool[tool])
			}
		}
	}
	// Spot-check against the published v2.1.22 linux/arm64 VERSIONS.txt.
	if got := legacyBundledHashes["linux/arm64"]["httpx"]; got != "f38e8bddbcd3cf4e60a583e3f045467049e53f503b2743cf7a0495912d5a14a9" {
		t.Fatalf("linux/arm64 httpx legacy hash wrong: %s", got)
	}
	if got := legacyTrustedHash("nuclei", nil); got == "" && runtime.GOOS+"/"+runtime.GOARCH == "linux/arm64" {
		t.Fatal("legacyTrustedHash empty for current platform with embedded baseline")
	}
}

func makeTemplatesZip(t *testing.T, files map[string]string) string {
	t.Helper()
	zipPath := filepath.Join(t.TempDir(), "nuclei-templates.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for rel, content := range files {
		w, err := zw.Create("nuclei-templates-9.9.9/" + rel)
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
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return zipPath
}

func TestInstallBundledTemplatesManaged(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, "nuclei-templates")
	binDir := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	zipSha := func(zp string) map[string]string {
		h, err := fileSHA256Hex(zp)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"nuclei-templates": h}
	}
	// Fresh install from a staged archive.
	zipV1 := makeTemplatesZip(t, map[string]string{
		"a/a.yaml":     "a-v1",
		"b/gone.yaml":  "gone-v1",
		"keep.yaml":    "keep-v1",
		"../evil.yaml": "escape",
	})
	installBundledTemplates(zipV1, target, binDir, zipSha(zipV1))
	if got := string(readFileMust(t, filepath.Join(target, "a", "a.yaml"))); got != "a-v1" {
		t.Fatalf("fresh template a.yaml wrong: %q", got)
	}
	if _, err := os.Stat(filepath.Join(home, "evil.yaml")); !os.IsNotExist(err) {
		t.Fatalf("path-traversal template was extracted, stat err=%v", err)
	}
	manifest := readRecordFile(filepath.Join(binDir, bundledTemplatesManifestFile))
	if len(manifest) != 3 {
		t.Fatalf("expected 3 managed templates, manifest=%v", manifest)
	}
	// Local changes: modify a managed template, add a custom file, and
	// pre-create a file the next bundle will add (custom collision).
	write(filepath.Join(target, "a", "a.yaml"), "a-user-edit")
	write(filepath.Join(target, "custom.yaml"), "custom")
	write(filepath.Join(target, "b", "new.yaml"), "user-b")
	// Package upgrade: a.yaml changes upstream, keep.yaml changes, b/new.yaml
	// is added upstream, b/gone.yaml is removed upstream.
	zipV2 := makeTemplatesZip(t, map[string]string{
		"a/a.yaml":   "a-v2",
		"b/new.yaml": "b-v2",
		"keep.yaml":  "keep-v2",
	})
	installBundledTemplates(zipV2, target, binDir, zipSha(zipV2))
	checks := map[string]string{
		filepath.Join(target, "a", "a.yaml"):   "a-user-edit", // modified managed: preserved
		filepath.Join(target, "keep.yaml"):     "keep-v2",     // untouched managed: updated
		filepath.Join(target, "b", "new.yaml"): "user-b",      // custom collision: preserved
		filepath.Join(target, "custom.yaml"):   "custom",      // custom file: untouched
	}
	for path, want := range checks {
		if got := string(readFileMust(t, path)); got != want {
			t.Fatalf("%s: got %q want %q", path, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(target, "b", "gone.yaml")); !os.IsNotExist(err) {
		t.Fatalf("upstream-removed managed template still present, stat err=%v", err)
	}
	// Steady state: re-running with the same archive changes nothing.
	installBundledTemplates(zipV2, target, binDir, zipSha(zipV2))
	if got := string(readFileMust(t, filepath.Join(target, "a", "a.yaml"))); got != "a-user-edit" {
		t.Fatalf("steady-state rerun touched modified template: %q", got)
	}
	// Legacy unmanaged tree (exists, no manifest): left entirely alone,
	// even though a different archive is offered.
	legacyHome := t.TempDir()
	legacyTarget := filepath.Join(legacyHome, "nuclei-templates")
	write(filepath.Join(legacyTarget, "mine.yaml"), "mine")
	installBundledTemplates(zipV2, legacyTarget, t.TempDir(), zipSha(zipV2))
	if got := string(readFileMust(t, filepath.Join(legacyTarget, "mine.yaml"))); got != "mine" {
		t.Fatalf("legacy unmanaged template was touched: %q", got)
	}
	if _, err := os.Stat(filepath.Join(legacyTarget, "keep.yaml")); !os.IsNotExist(err) {
		t.Fatalf("legacy unmanaged tree gained bundled files, stat err=%v", err)
	}
}

func makeTreeZip(t *testing.T, top string, files map[string]string) string {
	t.Helper()
	zipPath := filepath.Join(t.TempDir(), "tree.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for rel, content := range files {
		w, err := zw.Create(top + "/" + rel)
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
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return zipPath
}

func TestInstallBundledSQLMap(t *testing.T) {
	binDir := t.TempDir()
	zipSha := func(zp string) map[string]string {
		h, err := fileSHA256Hex(zp)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"sqlmap": h}
	}
	read := func(rel string) string {
		return string(readFileMust(t, filepath.Join(binDir, rel)))
	}
	zipV1 := makeTreeZip(t, "sqlmap-1.10", map[string]string{
		"sqlmap.py":   "#!/usr/bin/env python3\nprint('sqlmap-fake-1.10')\n",
		"lib/core.py": "core-v1",
		"LICENSE":     "fake-mit",
	})
	installBundledSQLMap(zipV1, binDir, zipSha(zipV1))
	if got := read("sqlmap-lib/lib/core.py"); got != "core-v1" {
		t.Fatalf("sqlmap tree lib/core.py = %q, want core-v1", got)
	}
	wrapperRel := sqlmapWrapperName
	if runtime.GOOS == "windows" {
		wrapperRel += ".bat"
	}
	wrapper := read(wrapperRel)
	if runtime.GOOS != "windows" {
		if !strings.HasPrefix(wrapper, "#!/bin/sh") {
			t.Fatalf("sqlmap launcher is not a shell script:\n%s", wrapper)
		}
		if _, err := exec.LookPath("python3"); err == nil {
			out, err := installerCommand(context.Background(), filepath.Join(binDir, wrapperRel), "--version").CombinedOutput()
			if err != nil || !strings.Contains(string(out), "sqlmap-fake-1.10") {
				t.Fatalf("sqlmap launcher did not run the tree entry point: out=%q err=%v", out, err)
			}
		}
	}
	// Local changes inside the managed tree + launcher deletion.
	if err := os.WriteFile(filepath.Join(binDir, "sqlmap-lib/lib/core.py"), []byte("core-user-edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "sqlmap-lib/custom.py"), []byte("custom"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(binDir, wrapperRel)); err != nil {
		t.Fatal(err)
	}
	zipV2 := makeTreeZip(t, "sqlmap-1.11", map[string]string{
		"sqlmap.py":   "#!/usr/bin/env python3\nprint('sqlmap-fake-2.0')\n",
		"lib/core.py": "core-v2",
		"lib/new.py":  "new-v2",
	})
	installBundledSQLMap(zipV2, binDir, zipSha(zipV2))
	if got := read("sqlmap-lib/lib/core.py"); got != "core-user-edit" {
		t.Fatalf("modified sqlmap tree file overwritten: %q", got)
	}
	if got := read("sqlmap-lib/custom.py"); got != "custom" {
		t.Fatalf("custom sqlmap tree file touched: %q", got)
	}
	if got := read("sqlmap-lib/lib/new.py"); got != "new-v2" {
		t.Fatalf("new managed sqlmap file not added: %q", got)
	}
	if got := read("sqlmap-lib/sqlmap.py"); !strings.Contains(got, "sqlmap-fake-2.0") {
		t.Fatalf("entry point did not update with package: %q", got)
	}
	// Launcher regenerated after deletion, then stable in steady state.
	before := read(wrapperRel)
	installBundledSQLMap(zipV2, binDir, zipSha(zipV2))
	if after := read(wrapperRel); after != before {
		t.Fatalf("sqlmap launcher changed on steady-state rerun")
	}
	// Pre-existing unmanaged tree: files untouched, launcher still provided.
	binDir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(binDir2, "sqlmap-lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir2, "sqlmap-lib/sqlmap.py"), []byte("#!/usr/bin/env python3\nprint('mine')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	installBundledSQLMap(zipV1, binDir2, zipSha(zipV1))
	if got := string(readFileMust(t, filepath.Join(binDir2, "sqlmap-lib/sqlmap.py"))); !strings.Contains(got, "mine") {
		t.Fatalf("unmanaged sqlmap tree was overwritten: %q", got)
	}
	if _, err := os.Stat(filepath.Join(binDir2, wrapperRel)); err != nil {
		t.Fatalf("launcher not provided for unmanaged tree: %v", err)
	}
}

// TestRuntimeInstallAllowedValue pins the policy that makes ensure_kali_tool
// status-only: an unset setting keeps legacy installs, an explicit false (or any
// non-true value) disables them.
func TestRuntimeInstallAllowedValue(t *testing.T) {
	cases := []struct {
		value string
		ok    bool
		want  bool
	}{
		{"", false, true}, // unset → legacy behaviour
		{"true", true, true},
		{"1", true, true},
		{"false", true, false},
		{"0", true, false},
		{"off", true, false},
	}
	for _, c := range cases {
		if got := runtimeInstallAllowedValue(c.value, c.ok); got != c.want {
			t.Errorf("runtimeInstallAllowedValue(%q, %t) = %t, want %t", c.value, c.ok, got, c.want)
		}
	}
}

// TestRefusedToolInstallIsAudited proves a blocked install is recorded in the
// audit log, not only returned as an error. Requires ANTIFOX_TEST_DSN.
func TestRefusedToolInstallIsAudited(t *testing.T) {
	dsn := os.Getenv("ANTIFOX_TEST_DSN")
	if dsn == "" {
		t.Skip("ANTIFOX_TEST_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	const probe = "__audit_probe__"
	if _, err := pg.Exec(`DELETE FROM audit_logs WHERE detail->>'tool' = $1`, probe); err != nil {
		t.Fatal(err)
	}
	err = refuseToolInstall(pg, probe, "install")
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("want refusal error, got %v", err)
	}
	var result string
	if err := pg.QueryRow(`SELECT result FROM audit_logs WHERE detail->>'tool' = $1 ORDER BY id DESC LIMIT 1`, probe).Scan(&result); err != nil {
		t.Fatalf("no audit row recorded: %v", err)
	}
	if result != "refused" {
		t.Fatalf("audit result = %q, want refused", result)
	}
	_, _ = pg.Exec(`DELETE FROM audit_logs WHERE detail->>'tool' = $1`, probe)
}

// TestKaliCatalogMatchesWorkerToolMap keeps the server tool catalog and the
// worker provisioning plan from drifting apart. deploy/worker/tools.map is the
// single source of truth for what a worker image provisions; every executable
// entry there must be registered in KaliToolCatalog (so it appears in Custom
// Tools), and the catalog must not contain phantom tools that no image plans.
// Python-library and data-bundle entries (py:, pyx:, dir:) are intentionally
// not shell-binary entries and are covered by the worker image build instead.
func TestKaliCatalogMatchesWorkerToolMap(t *testing.T) {
	root := filepath.Join("..", "deploy", "worker")
	data, err := os.ReadFile(filepath.Join(root, "tools.map"))
	if err != nil {
		t.Fatalf("read tools.map: %v", err)
	}
	mapped := map[string]string{} // tool key -> check expression
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 4 {
			t.Fatalf("malformed tools.map line %q", line)
		}
		if _, dup := mapped[parts[0]]; dup {
			t.Errorf("duplicate tools.map entry %q", parts[0])
		}
		mapped[parts[0]] = parts[3]
	}

	cat := KaliToolCatalog()
	catKeys := map[string]bool{}
	for _, sp := range cat {
		catKeys[sp.Key] = true
		check, ok := mapped[sp.Key]
		if !ok {
			t.Errorf("catalog tool %q is not in deploy/worker/tools.map", sp.Key)
			continue
		}
		if strings.HasPrefix(check, "bin:") {
			if bin := strings.TrimPrefix(check, "bin:"); bin != sp.Binary {
				t.Errorf("catalog %q binary %q does not match tools.map %q", sp.Key, sp.Binary, check)
			}
		}
	}
	for key, check := range mapped {
		if !strings.HasPrefix(check, "bin:") {
			continue
		}
		if !catKeys[key] {
			t.Errorf("tools.map executable %q (%s) is missing from KaliToolCatalog", key, check)
		}
	}

	for _, prof := range []string{"web", "recon", "windows", "re", "reporting"} {
		pdata, err := os.ReadFile(filepath.Join(root, "profiles", prof+".txt"))
		if err != nil {
			t.Fatalf("read profile %s: %v", prof, err)
		}
		for _, line := range strings.Split(string(pdata), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if _, ok := mapped[line]; !ok {
				t.Errorf("profile %s references %q which is not in tools.map", prof, line)
			}
		}
	}
}
