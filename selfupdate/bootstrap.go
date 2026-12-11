package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Action is what Bootstrap tells main to do.
type Action int

const (
	Continue Action = iota // start the server normally
	Restart                // exit with ExitRestart so the supervisor relaunches us
)

// State describes the upgrade situation at this boot, so /api/update/check can tell the
// user how the last upgrade went.
type State struct {
	Pending     bool   // swapped, not yet confirmed stable
	RolledBack  bool   // this boot just auto-rolled back
	FailedStage bool   // a staged file failed verify/smoke and was discarded
	Detail      string // one-line, user-facing
}

// Bootstrap runs at the very top of main, before opening any port or database.
//
//	① antifox.new exists   → verify + smoke, swap and request restart; else discard and run old
//	② only the marker left → just swapped; count an attempt, roll back after too many failures
//	③ nothing              → normal start
func Bootstrap() (Action, State) {
	if os.Getenv(smokeEnv) != "" {
		return Continue, State{}
	}
	p, err := ResolvePaths()
	if err != nil {
		log.Printf("[update] skipping bootstrap: %v", err)
		return Continue, State{}
	}
	// Crash recovery for the tools swap: tools/ missing while a previous
	// generation survives in tools.old can only mean an interrupted swap
	// or rollback. Put the previous bundle back before anything else;
	// applyStaged re-verifies and re-swaps from this known state.
	if _, err := os.Stat(p.Tools); os.IsNotExist(err) && fileExists(p.ToolsOld) {
		if rerr := os.Rename(p.ToolsOld, p.Tools); rerr != nil {
			log.Printf("[update] recover bundled tools from tools.old failed: %v", rerr)
		} else {
			log.Printf("[update] recovered bundled tools from tools.old after interrupted swap")
		}
	}
	if _, err := os.Stat(p.New); err == nil {
		return applyStaged(p)
	}
	m, ok := readMarker(p.Marker)
	if !ok {
		return Continue, State{}
	}
	return confirmOrRollback(p, m)
}

// applyStaged verifies the staged binary and (when the marker says so)
// the staged bundled-tools tree, then swaps BOTH in — binary and tools
// activate together and roll back together, so the running pair is never
// mixed-version. Tools are swapped first (the binary swap can still fail
// atomically and restore its own backup); any failure after a tools swap
// restores the previous tools before discarding the staged update.
func applyStaged(p Paths) (Action, State) {
	m, _ := readMarker(p.Marker)
	swappedTools := false
	if !m.Tools {
		// Upgrades staged by <= v2.1.23 swapped the tools in during
		// Stage and carry no Tools flag. If the installed tools/ tree
		// was replaced moments before staging (its mtime is the staging
		// extraction time, preserved across the rename) and the previous
		// generation survives in tools.old, this upgrade's tools are
		// already in place: adopt joint activation/rollback for it and
		// persist the flag in the marker rewritten below.
		if info, err := os.Stat(p.Tools); err == nil && fileExists(p.ToolsOld) && m.StagedAt > 0 {
			if info.ModTime().Unix() >= m.StagedAt-120 {
				m.Tools = true
				swappedTools = true
			}
		}
	}
	discard := func(err error, what string) (Action, State) {
		if swappedTools {
			if rerr := restorePreviousTools(p); rerr != nil {
				log.Printf("[update] restore previous bundled tools after failed %s failed: %v", what, rerr)
			}
		}
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		log.Printf("[update] %s, discarded staged update, keeping current: %v", what, err)
		return Continue, State{FailedStage: true, Detail: what + ": " + err.Error()}
	}
	if err := verifyStaged(p); err != nil {
		return discard(err, "staged binary failed verification")
	}
	if m.Tools {
		// Crash recovery: a previous attempt died between the tools
		// renames, leaving no tools/ but a staged tools.new and the
		// previous bundle in tools.old. Put that bundle back first;
		// the swap below then proceeds from a known state.
		if _, err := os.Stat(p.Tools); os.IsNotExist(err) && fileExists(p.ToolsNew) && fileExists(p.ToolsOld) {
			if rerr := os.Rename(p.ToolsOld, p.Tools); rerr != nil {
				return discard(rerr, "recover previous bundled tools failed")
			}
		}
		if fileExists(p.ToolsNew) {
			if err := verifyStagedBundle(p.ToolsNew); err != nil {
				return discard(err, "staged bundled tools failed verification")
			}
			if err := swapStagedTools(p.ToolsNew, p.Tools, p.ToolsOld); err != nil {
				return discard(err, "install staged bundled tools failed")
			}
			swappedTools = true
		} else if err := verifyStagedBundle(p.Tools); err == nil {
			// Resume: a crashed previous attempt already swapped the
			// tools in; only the binary swap remains.
			swappedTools = true
		} else {
			return discard(err, "staged bundled tools missing")
		}
	}
	if err := swap(p); err != nil {
		return discard(err, "swap failed")
	}
	if !m.Tools {
		// Binary-only upgrade (or a tools-less archive): drop any
		// orphaned tools staging so it cannot half-apply later.
		_ = os.RemoveAll(p.ToolsNew)
	}
	m.Attempts = 0
	if m.StagedAt == 0 {
		m.StagedAt = time.Now().Unix()
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] write marker failed (no auto-rollback): %v", err)
	}
	log.Printf("[update] swapped in %s, exiting to restart (exit %d)", orUnknown(m.To), ExitRestart)
	return Restart, State{Pending: true}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// restorePreviousTools puts the previous tools generation (tools.old)
// back in place of the current tools dir. The displaced current tree is
// removed once the previous one is safely in place. With no tools.old
// generation recorded it is a no-op.
func restorePreviousTools(p Paths) error {
	if p.ToolsOld == "" || p.Tools == "" || !fileExists(p.ToolsOld) {
		return nil
	}
	failed := p.Tools + ".failed"
	_ = os.RemoveAll(failed)
	moved := false
	if fileExists(p.Tools) {
		if err := os.Rename(p.Tools, failed); err != nil {
			return fmt.Errorf("move current bundled tools aside: %w", err)
		}
		moved = true
	}
	if err := os.Rename(p.ToolsOld, p.Tools); err != nil {
		if moved {
			_ = os.Rename(failed, p.Tools)
		}
		return fmt.Errorf("restore previous bundled tools: %w", err)
	}
	_ = os.RemoveAll(failed)
	return nil
}

// confirmOrRollback runs on a post-swap boot: count the attempt, roll back if the new
// binary keeps failing to reach Settle. Covers "runs but crashes during init"; a binary
// that can't exec at all is caught earlier by the smoke test.
func confirmOrRollback(p Paths, m marker) (Action, State) {
	m.Attempts++
	if m.Attempts > maxAttempts {
		if err := rollback(p, m.Tools); err != nil {
			log.Printf("[update] new version failed %d times and rollback failed: %v", maxAttempts, err)
			_ = os.Remove(p.Marker)
			return Continue, State{Detail: "new version failed to start and rollback failed: " + err.Error()}
		}
		log.Printf("[update] new version failed %d times, rolled back to %s, exiting to restart (exit %d)", maxAttempts, orUnknown(m.From), ExitRestart)
		_ = os.Remove(p.Marker)
		return Restart, State{RolledBack: true, Detail: fmt.Sprintf("new version failed to start, rolled back to %s", orUnknown(m.From))}
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] update marker write failed: %v", err)
	}
	log.Printf("[update] new version starting (attempt %d/%d); will confirm once stable", m.Attempts, maxAttempts)
	return Continue, State{Pending: true}
}

// Settle, called by main after the HTTP listener is up and SettleDelay has passed,
// clears the upgrade marker — the new version has proven it can run.
func Settle() {
	p, err := ResolvePaths()
	if err != nil {
		return
	}
	if _, ok := readMarker(p.Marker); !ok {
		return // not a post-upgrade boot
	}
	if err := os.Remove(p.Marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[update] clear upgrade marker failed: %v", err)
		return
	}
	log.Printf("[update] new version stable, upgrade confirmed (previous kept as %s; previous bundled tools kept as tools.old)", p.Old)
}

// verifyStaged re-checks the staged file's SHA256, then actually runs it once.
func verifyStaged(p Paths) error {
	want, err := os.ReadFile(p.Sum)
	if err != nil {
		return fmt.Errorf("read checksum: %w", err)
	}
	got, err := fileSHA256(p.New)
	if err != nil {
		return fmt.Errorf("compute checksum: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(string(want)), got) {
		return errors.New("SHA256 mismatch (corrupt or tampered)")
	}
	return smokeTest(p.New)
}

// smokeTest launches the binary with -h to confirm it can execute on this system,
// catching truncated downloads, wrong arch (exec format error), missing deps, etc.
func smokeTest(bin string) error {
	if err := os.Chmod(bin, 0o755); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-h")
	cmd.Env = append(os.Environ(), smokeEnv+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return errors.New("smoke test timed out (new binary unresponsive)")
	}
	if err != nil {
		snippet := strings.TrimSpace(string(out))
		if len(snippet) > 300 {
			snippet = snippet[:300] + "…"
		}
		return fmt.Errorf("smoke test failed: %v: %s", err, snippet)
	}
	return nil
}

// swap replaces the current binary with the staged one.
//
// Unix: the current binary is COPIED to the backup slot (temp + atomic
// rename over Old) and the staged binary is then renamed OVER Current —
// rename-replace is atomic, so Current is never missing at any instant
// and a crash anywhere leaves a runnable binary plus an intact backup.
// (Renaming Current away first would open a window with no executable
// at all, which the supervisor cannot relaunch from.)
//
// Windows forbids rename-overwrite of a running executable (but allows
// renaming it), so there the existing two-rename dance is kept: Current
// moves aside to Old, New takes its place, and any failure renames Old
// back. The supervisor script mirrors this recovery for a crash between
// those renames.
func swap(p Paths) error {
	if isWindows() {
		return swapWindows(p)
	}
	if err := copyBinaryFile(p.Current, p.Old); err != nil {
		return fmt.Errorf("back up current: %w", err)
	}
	if err := os.Rename(p.New, p.Current); err != nil {
		return fmt.Errorf("install new: %w", err)
	}
	_ = os.Remove(p.Sum)
	return nil
}

func swapWindows(p Paths) error {
	if err := os.Remove(p.Old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear old backup %s: %w", p.Old, err)
	}
	if err := os.Rename(p.Current, p.Old); err != nil {
		return fmt.Errorf("back up current: %w", err)
	}
	if err := os.Rename(p.New, p.Current); err != nil {
		if rerr := os.Rename(p.Old, p.Current); rerr != nil {
			return fmt.Errorf("install new failed (%v) and restore failed: %w", err, rerr)
		}
		return fmt.Errorf("install new: %w", err)
	}
	_ = os.Remove(p.Sum)
	return nil
}

// copyBinaryFile copies src to dest via a temp file in dest's directory
// plus an atomic rename over dest.
func copyBinaryFile(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".backup-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	_ = tmp.Chmod(0o755)
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dest)
}

// rollback puts the swap's backup back (automatic path, on repeated boot
// failure). With withTools it also restores the previous bundled-tools
// generation, so binary and tools roll back as one pair.
func rollback(p Paths, withTools bool) error {
	if _, err := os.Stat(p.Old); err != nil {
		return fmt.Errorf("no backup to roll back to %s: %w", p.Old, err)
	}
	failed := p.Current + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(p.Current, failed); err != nil {
		return fmt.Errorf("move failed version aside: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		return fmt.Errorf("restore old version: %w", err)
	}
	if withTools {
		if err := restorePreviousTools(p); err != nil {
			return fmt.Errorf("restore previous bundled tools: %w", err)
		}
	}
	return nil
}

// Rollback is /api/update/rollback: deliberately go back to the previous version. It
// only swaps; the restart is left to the supervisor (caller exits with ExitRestart).
func Rollback() error {
	p, err := ResolvePaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.Old); err != nil {
		return errors.New("no previous version to roll back to (" + p.Old + " missing)")
	}
	cleanStaged(p)
	if err := smokeTest(p.Old); err != nil {
		return fmt.Errorf("previous version won't execute, refusing to roll back: %w", err)
	}
	tmp := p.Current + ".swap"
	_ = os.Remove(tmp)
	if err := os.Rename(p.Current, tmp); err != nil {
		return fmt.Errorf("move current aside: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		_ = os.Rename(tmp, p.Current)
		return fmt.Errorf("install previous version: %w", err)
	}
	if err := os.Rename(tmp, p.Old); err != nil { // keep it so we can roll forward again
		log.Printf("[update] post-rollback backup tidy failed (harmless): %v", err)
	}
	// Roll the bundled tools back with the binary: the previous tools
	// generation (tools.old) only matches the rolled-back binary.
	if err := restorePreviousTools(p); err != nil {
		_ = os.Remove(p.Marker)
		return fmt.Errorf("binary rolled back, but restoring previous bundled tools failed: %w", err)
	}
	_ = os.Remove(p.Marker)
	return nil
}

// HasBackup reports whether a previous version is available to roll back to.
func HasBackup() bool {
	p, err := ResolvePaths()
	if err != nil {
		return false
	}
	_, err = os.Stat(p.Old)
	return err == nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
