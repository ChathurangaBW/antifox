package selfupdate

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// sumsAsset is the checksum manifest the release pipeline attaches, covering every zip.
const sumsAsset = "SHA256SUMS"

// maxBinarySize caps the extracted binary so a malformed zip can't fill the disk.
const maxBinarySize = 512 << 20 // 512 MiB

// Phase is a stage of the upgrade, used directly as the SSE event's phase field.
type Phase string

const (
	PhaseIdle     Phase = "idle"
	PhaseDownload Phase = "downloading"
	PhaseVerify   Phase = "verifying"
	PhaseExtract  Phase = "extracting"
	PhaseStaged   Phase = "staged"
	PhaseFailed   Phase = "failed"
)

// Progress reports upgrade progress to the caller. pct is meaningful only while
// downloading (0-100); other phases pass -1.
type Progress func(ph Phase, pct int, msg string)

// Stage downloads this platform's release archive, verifies it against SHA256SUMS,
// smoke-tests the extracted binary, and stages it as antifox.new. We download the full
// zip (not a bare binary) so SHA256SUMS can cover it and the archive can carry skills/
// later. On return the caller shuts down and exits with ExitRestart.
func Stage(ctx context.Context, c *http.Client, rel *Release, currentVersion string, prog Progress) error {
	if prog == nil {
		prog = func(Phase, int, string) {}
	}
	p, err := ResolvePaths()
	if err != nil {
		return err
	}
	if err := checkWritable(p.Dir); err != nil {
		return err
	}

	name := AssetName(rel.TagName, runtime.GOOS, runtime.GOARCH)
	asset, ok := rel.FindAsset(name)
	if !ok {
		return fmt.Errorf("this release has no build for %s/%s (missing %s)", runtime.GOOS, runtime.GOARCH, name)
	}

	prog(PhaseDownload, 0, "fetching checksum manifest…")
	sums, err := fetchSums(ctx, c, rel)
	if err != nil {
		return err
	}
	want, ok := sums[name]
	if !ok {
		return fmt.Errorf("%s does not list %s; refusing to install an unverified binary", sumsAsset, name)
	}

	// Temp files all live in the target directory so the final rename is atomic within
	// one filesystem (a cross-device rename fails, and /tmp is often a separate mount).
	zipPath := p.New + ".zip.part"
	binPath := p.New + ".part"
	defer func() { _ = os.Remove(zipPath); _ = os.Remove(binPath) }()

	prog(PhaseDownload, 0, fmt.Sprintf("downloading %s (%s)…", name, humanSize(asset.Size)))
	got, err := download(ctx, c, asset, zipPath, prog)
	if err != nil {
		return err
	}

	prog(PhaseVerify, -1, "verifying SHA256…")
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("SHA256 mismatch: want %s, got %s (corrupt or tampered download)", short(want), short(got))
	}

	prog(PhaseExtract, -1, "extracting and smoke-testing…")
	if err := extractBinary(zipPath, binPath); err != nil {
		return err
	}
	if err := smokeTest(binPath); err != nil {
		return fmt.Errorf("new binary won't run on this system: %w", err)
	}
	// Refresh the bundled scanner tools beside the executable so a one-click
	// update also updates the bundle (the new binary's startup installer then
	// syncs <data>/bin from the refreshed versions). The refresh is atomic:
	// the archive's tools are staged, hash-verified and swapped in as a
	// whole, so a failed or interrupted refresh leaves the previous bundle
	// fully intact. A failure is a warning, not a blocker: the verified
	// binary upgrade should still proceed.
	if err := extractBundledToolsAtomic(zipPath, filepath.Join(p.Dir, "tools")); err != nil {
		prog(PhaseExtract, -1, fmt.Sprintf("warning: bundled tools refresh failed (%v); keeping previous tools", err))
	}

	// Persist the staged binary's own sha256: the next boot re-verifies before swapping,
	// guarding against the file changing between staging and restart.
	binSum, err := fileSHA256(binPath)
	if err != nil {
		return fmt.Errorf("checksum new binary: %w", err)
	}
	if err := os.WriteFile(p.Sum, []byte(binSum), 0o644); err != nil {
		return fmt.Errorf("write checksum: %w", err)
	}
	if err := os.Rename(binPath, p.New); err != nil {
		_ = os.Remove(p.Sum)
		return fmt.Errorf("stage new binary: %w", err)
	}

	if err := writeMarker(p.Marker, marker{
		From:     currentVersion,
		To:       strings.TrimPrefix(rel.TagName, "v"),
		StagedAt: time.Now().Unix(),
	}); err != nil {
		// The marker only affects auto-rollback; the staged file is in place, so don't abort.
		prog(PhaseStaged, -1, "warning: failed to write upgrade marker; auto-rollback will be unavailable")
	}

	prog(PhaseStaged, 100, "new version ready, restarting…")
	return nil
}

// fetchSums downloads and parses SHA256SUMS → map[filename]hex.
func fetchSums(ctx context.Context, c *http.Client, rel *Release) (map[string]string, error) {
	asset, ok := rel.FindAsset(sumsAsset)
	if !ok {
		return nil, fmt.Errorf("release has no %s; refusing to upgrade without integrity check", sumsAsset)
	}
	body, err := httpGet(ctx, c, asset.URL)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", sumsAsset, err)
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", sumsAsset, err)
	}
	out := parseSums(string(raw))
	if len(out) == 0 {
		return nil, fmt.Errorf("%s is empty or unrecognizable", sumsAsset)
	}
	return out, nil
}

// parseSums parses a sha256sum-style manifest. A line counts only when its first field
// is a 64-hex digest — otherwise any two-word line would poison the table.
func parseSums(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 2 || !isHexSHA256(fields[0]) {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*") // shasum binary mode prefixes a *
		if name != "" {
			out[name] = strings.ToLower(fields[0])
		}
	}
	return out
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// download writes the asset to dst while computing its SHA256 and reporting progress.
func download(ctx context.Context, c *http.Client, a Asset, dst string, prog Progress) (string, error) {
	body, err := httpGet(ctx, c, a.URL)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", a.Name, err)
	}
	defer body.Close()

	f, err := os.Create(dst)
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	pw := &progressWriter{total: a.Size, prog: prog, last: time.Now()}
	if _, err := io.Copy(io.MultiWriter(f, h, pw), body); err != nil {
		return "", fmt.Errorf("download interrupted: %w", err)
	}
	if err := f.Sync(); err != nil {
		return "", fmt.Errorf("flush to disk: %w", err)
	}
	if a.Size > 0 && pw.written != a.Size {
		return "", fmt.Errorf("incomplete download: want %d bytes, got %d", a.Size, pw.written)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// httpGet issues an allowlist-bound GET and returns the response body.
func httpGet(ctx context.Context, c *http.Client, rawURL string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if err := checkURL(req.URL); err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// extractBinary pulls the antifox executable out of the release archive. It matches by
// BASENAME (not a reconstructed path) so a version mismatch in the folder name can't
// break extraction.
func extractBinary(zipPath, dst string) error {
	want := binaryName()
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer zr.Close()

	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() || !strings.EqualFold(path.Base(entry.Name), want) {
			continue
		}
		rc, err := entry.Open()
		if err != nil {
			return fmt.Errorf("read %s: %w", entry.Name, err)
		}
		defer rc.Close()
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return fmt.Errorf("write new binary: %w", err)
		}
		defer f.Close()
		n, err := io.Copy(f, io.LimitReader(rc, maxBinarySize+1))
		if err != nil {
			return fmt.Errorf("unzip %s: %w", entry.Name, err)
		}
		if n > maxBinarySize {
			return fmt.Errorf("archived binary exceeds %s, refusing", humanSize(maxBinarySize))
		}
		if n == 0 {
			return fmt.Errorf("archived %s is empty", want)
		}
		return f.Sync()
	}
	return fmt.Errorf("%s not found in the release archive", want)
}

// bundledToolFiles is the allowlist of package tools refreshed on update
// (VERSIONS.txt and licenses/ are refreshed alongside the binaries).
var bundledToolFiles = map[string]bool{
	"nuclei": true, "subfinder": true, "httpx": true,
	"katana": true, "naabu": true, "vulnx": true,
	"VERSIONS.txt": true, "nuclei-templates.zip": true, "sqlmap.zip": true,
}

const maxToolsBytes = 2 << 30 // total cap for refreshed bundled tools

// extractBundledTools pulls the tools/ tree out of the release archive into
// destDir (beside the installed executable). Entries are matched by their
// path segment after "/tools/"; anything else in the archive is ignored and
// path-traversal entries are rejected.
func extractBundledTools(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer zr.Close()
	var total int64
	found := false
	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		idx := strings.Index(entry.Name, "/tools/")
		if idx < 0 {
			continue
		}
		rel := entry.Name[idx+len("/tools/"):]
		base := strings.TrimSuffix(path.Base(rel), ".exe")
		if !bundledToolFiles[base] && !bundledToolFiles[path.Base(rel)] && !strings.HasPrefix(rel, "licenses/") {
			continue
		}
		local, err := filepath.Localize(rel)
		if err != nil {
			continue
		}
		dest := filepath.Join(destDir, local)
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		rc, err := entry.Open()
		if err != nil {
			return fmt.Errorf("read %s: %w", entry.Name, err)
		}
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			rc.Close()
			return err
		}
		n, copyErr := io.Copy(f, io.LimitReader(rc, maxBinarySize+1))
		closeErr := f.Close()
		rc.Close()
		if copyErr != nil {
			return fmt.Errorf("unzip %s: %w", entry.Name, copyErr)
		}
		if closeErr != nil {
			return closeErr
		}
		if n > maxBinarySize {
			return fmt.Errorf("archived tool %s exceeds %s, refusing", rel, humanSize(maxBinarySize))
		}
		total += n
		if total > maxToolsBytes {
			return fmt.Errorf("bundled tools exceed %s total, refusing", humanSize(maxToolsBytes))
		}
		found = true
	}
	if !found {
		return fmt.Errorf("no bundled tools found in the release archive")
	}
	return nil
}

// stagedToolNames are the scanner binaries a complete bundle must carry
// (matched with or without the .exe suffix).
var stagedToolNames = []string{"nuclei", "subfinder", "httpx", "katana", "naabu", "vulnx"}

// extractBundledToolsAtomic refreshes the tools/ directory beside the
// executable all-or-nothing: the archive's bundle is extracted into a
// staging sibling (tools.new), verified complete and hash-correct
// against its own VERSIONS.txt, and only then swapped into place. The
// previous bundle is kept as tools.old — exactly one rollback generation,
// replaced by the next successful refresh — mirroring the binary's
// antifox.old. Any failure before the swap leaves the installed bundle
// untouched and removes the staging tree; a failure during the swap
// renames the previous bundle back. A leftover tools.old with no tools/
// (crash between the two renames) is restored before staging begins.
func extractBundledToolsAtomic(zipPath, toolsDir string) error {
	staging := toolsDir + ".new"
	backup := toolsDir + ".old"
	if _, err := os.Stat(toolsDir); os.IsNotExist(err) {
		if _, err := os.Stat(backup); err == nil {
			if rerr := os.Rename(backup, toolsDir); rerr != nil {
				return fmt.Errorf("recover previous bundled tools: %w", rerr)
			}
		}
	}
	_ = os.RemoveAll(staging)
	if err := extractBundledTools(zipPath, staging); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	if err := verifyStagedBundle(staging); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	_ = os.RemoveAll(backup)
	movedOld := false
	if _, err := os.Stat(toolsDir); err == nil {
		if err := os.Rename(toolsDir, backup); err != nil {
			_ = os.RemoveAll(staging)
			return fmt.Errorf("set previous bundled tools aside: %w", err)
		}
		movedOld = true
	}
	if err := os.Rename(staging, toolsDir); err != nil {
		if movedOld {
			_ = os.Rename(backup, toolsDir) // best-effort restore; old bundle intact under .old either way
		}
		_ = os.RemoveAll(staging)
		return fmt.Errorf("install refreshed bundled tools: %w", err)
	}
	return nil
}

// verifyStagedBundle checks a staged tools/ tree for completeness: its
// VERSIONS.txt must parse, every tool/version it lists must be present as
// a regular file, and every listed SHA-256 must match the staged bytes
// (including the nuclei-templates archive when listed). Licenses are not
// required — older packages did not ship them, and the previous bundle
// being replaced is kept whole on any failure here.
func verifyStagedBundle(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, "VERSIONS.txt"))
	if err != nil {
		return fmt.Errorf("staged bundle has no VERSIONS.txt: %w", err)
	}
	versions := map[string]string{}
	hashes := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if strings.HasSuffix(key, ".sha256") {
			hashes[strings.TrimSuffix(key, ".sha256")] = value
		} else {
			versions[key] = value
		}
	}
	isTool := func(name string) bool {
		for _, t := range stagedToolNames {
			if t == name {
				return true
			}
		}
		return false
	}
	locate := func(base string) (string, error) {
		for _, cand := range []string{base, base + ".exe"} {
			p := filepath.Join(dir, cand)
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
				return p, nil
			}
		}
		return "", fmt.Errorf("staged bundle is missing %s", base)
	}
	present := 0
	for _, tool := range stagedToolNames {
		_, listed := versions[tool]
		_, hashed := hashes[tool]
		if !listed && !hashed {
			continue
		}
		p, err := locate(tool)
		if err != nil {
			return err
		}
		present++
		if want := hashes[tool]; want != "" {
			got, err := fileSHA256(p)
			if err != nil {
				return fmt.Errorf("hash staged tool %s: %w", tool, err)
			}
			if !strings.EqualFold(got, want) {
				return fmt.Errorf("staged tool %s failed VERSIONS.txt hash check", tool)
			}
		}
	}
	// Archive-listed components (templates, sqlmap) ship as zips beside
	// the binaries; when VERSIONS.txt lists them the zip must be staged
	// and hash-correct too.
	for _, archive := range []string{"nuclei-templates", "sqlmap"} {
		if _, listed := versions[archive]; !listed {
			continue
		}
		p, err := locate(archive + ".zip")
		if err != nil {
			return err
		}
		if want := hashes[archive]; want != "" {
			got, err := fileSHA256(p)
			if err != nil {
				return fmt.Errorf("hash staged %s.zip: %w", archive, err)
			}
			if !strings.EqualFold(got, want) {
				return fmt.Errorf("staged %s.zip failed VERSIONS.txt hash check", archive)
			}
		}
	}
	for name := range hashes {
		if !isTool(name) && name != "nuclei-templates" && name != "sqlmap" {
			return fmt.Errorf("staged bundle VERSIONS.txt lists unknown tool %q", name)
		}
	}
	if present == 0 {
		return fmt.Errorf("staged bundle contains no scanner tools")
	}
	return nil
}

// checkWritable confirms the executable's directory is writable up front, so a non-root
// run or a system-dir install fails before downloading tens of MB rather than at swap.
func checkWritable(dir string) error {
	probe, err := os.CreateTemp(dir, ".antifox-update-probe-*")
	if err != nil {
		return fmt.Errorf("program dir %s is not writable; cannot self-update (check permissions or update manually): %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// progressWriter counts bytes and rate-limits reporting so not every 32 KiB chunk fires.
type progressWriter struct {
	total   int64
	written int64
	prog    Progress
	last    time.Time
}

func (w *progressWriter) Write(b []byte) (int, error) {
	w.written += int64(len(b))
	if time.Since(w.last) < 300*time.Millisecond {
		return len(b), nil
	}
	w.last = time.Now()
	pct := -1
	if w.total > 0 {
		pct = int(w.written * 100 / w.total)
	}
	w.prog(PhaseDownload, pct, fmt.Sprintf("downloading %s / %s", humanSize(w.written), humanSize(w.total)))
	return len(b), nil
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}

func short(sum string) string {
	if len(sum) > 12 {
		return sum[:12] + "…"
	}
	return sum
}
