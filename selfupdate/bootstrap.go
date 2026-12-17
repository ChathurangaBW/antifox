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
	"runtime"
	"strings"
	"time"
)

// Action is what Bootstrap tells main to do.
type Action int

const (
	Continue Action = iota // start the server normally
	Restart                // exit with ExitRestart so the supervisor relaunches us
	// Halt: a rollback could not be completed this boot. The process
	// exits non-zero (NOT a normal start): supervisors relaunch with
	// backoff (start.sh crash path / systemd Restart=on-failure), and
	// Bootstrap re-drives the rollback before anything is served.
	// Used only when the on-disk binary/tools pair cannot be proven
	// consistent — serving it would present a mixed pair as healthy.
	Halt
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
		// No staged binary and no readable marker: any staged tools
		// or checksum left behind are orphans of an interrupted
		// Stage that nothing can activate safely. Drop them (and
		// stale rollback leftovers) so they can never half-apply
		// later; the current binary and tools are untouched.
		cleanStaged(p)
		_ = os.Remove(p.Current + ".failed")
		_ = os.Remove(p.Current + ".swap")
		return Continue, State{}
	}
	if isManualRollbackPhase(m.Phase) {
		// A manual rollback interrupted at any step: finish it before
		// serving anything, so the boot never runs a mixed pair.
		return resumeManualRollback(p, m)
	}
	if action, state, handled := discardIncompleteStaging(p, m); handled {
		return action, state
	}
	return confirmOrRollback(p, m)
}

func isManualRollbackPhase(phase string) bool {
	return phase == phaseRollback || phase == phaseRollbackTools || phase == phaseRollbackSwapped
}

// discardIncompleteStaging recognises a Stage interrupted after the
// upgrade marker was written (phase "staged") but before the staged
// binary landed beside it (no antifox.new at this boot) while the
// staged tools tree is still present. That pair must never be mistaken
// for a post-swap confirmation — the swap never happened. The staged
// pieces are discarded and the current binary/tools keep running
// exactly as they were. Legacy markers (no phase) and post-swap
// markers (phase "swapped", tools.new already consumed) are not
// handled here and fall through to confirmOrRollback.
func discardIncompleteStaging(p Paths, m marker) (Action, State, bool) {
	if m.Phase != phaseStaged || !fileExists(p.ToolsNew) {
		return Continue, State{}, false
	}
	cleanStaged(p)
	_ = os.Remove(p.Marker)
	log.Printf("[update] staged update interrupted before activation (marker phase=staged, tools.new present, no staged binary); discarded, keeping current")
	return Continue, State{FailedStage: true, Detail: "staged update interrupted before activation; discarded"}, true
}

// applyStaged verifies the staged binary and (when the marker says so)
// the staged bundled-tools tree, then swaps BOTH in — binary and tools
// activate together and roll back together, so the running pair is never
// mixed-version. Tools are swapped first (the binary swap can still fail
// atomically and restore its own backup); any failure after a tools swap
// restores the previous tools before discarding the staged update.
func applyStaged(p Paths) (Action, State) {
	m, ok := readMarker(p.Marker)
	if !ok {
		// A staged binary with no readable marker can only come
		// from a Stage interrupted after the binary landed but
		// before the marker was recorded (or a pre-v2.1.26 Stage
		// whose marker write failed). Without the marker this boot
		// cannot agree on joint activation or roll the pair back
		// together, so discard the whole staged update — binary and
		// tools — and keep the current pair exactly as it is.
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		log.Printf("[update] staged binary without readable upgrade marker; discarded staged update, keeping current")
		return Continue, State{FailedStage: true, Detail: "staged update missing upgrade marker; discarded"}
	}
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
	m.Phase = phaseSwapped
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
			// Rollback could not be completed: keep the marker (with
			// the incremented attempt count) and Halt instead of
			// serving. The supervisor relaunches with backoff and
			// the next boot retries the rollback before serving —
			// the failed new binary is never presented as healthy,
			// and the rollback intent is never forgotten.
			log.Printf("[update] new version failed %d times and rollback failed: %v; halting before serving, will retry rollback on next restart", maxAttempts, err)
			if werr := writeMarker(p.Marker, m); werr != nil {
				log.Printf("[update] persist rollback attempt count failed: %v", werr)
			}
			return Halt, State{Detail: "new version failed to start and rollback failed: " + err.Error()}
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
	m, ok := readMarker(p.Marker)
	if !ok {
		return // not a post-upgrade boot
	}
	if isManualRollbackPhase(m.Phase) {
		return // a rollback resume owns this marker; Settle must not clear it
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

// smokeTest launches the staged binary with -h inside a Linux namespace so it
// cannot read controller files. Environment filtering is not a filesystem
// boundary. Missing bubblewrap fails closed instead of running unsandboxed.
func smokeTest(bin string) error {
	if runtime.GOOS != "linux" {
		return errors.New("update smoke test requires a Linux filesystem-isolated launcher")
	}
	if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
		return fmt.Errorf("update smoke test requires bubblewrap: %w", err)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	workspace, err := os.MkdirTemp("", "antifox-smoke-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workspace)
	if err := os.Chmod(workspace, 0o700); err != nil {
		return err
	}
	staged := filepath.Join(workspace, "staged")
	data, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	if err := os.WriteFile(staged, data, 0o755); err != nil {
		return err
	}
	args := []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
		"--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib"}
	if lib64, err := filepath.EvalSymlinks("/lib64"); err == nil {
		args = append(args, "--symlink", lib64, "/lib64")
	}
	args = append(args, "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
		"--ro-bind", staged, "/staged", "--chdir", "/tmp", "--", "/staged", "-h")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp", smokeEnv + "=1"}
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
//
// Tools are restored FIRST: restorePreviousTools is idempotent, so an
// interrupted rollback can simply be driven again on the next boot and
// picks up where it left off instead of stranding a mixed pair.
func rollback(p Paths, withTools bool) error {
	if withTools {
		if err := restorePreviousTools(p); err != nil {
			return fmt.Errorf("restore previous bundled tools: %w", err)
		}
	}
	failed := p.Current + ".failed"
	if _, err := os.Stat(p.Old); err != nil {
		// No backup binary. Either the swap never happened
		// (nothing to do — report the missing backup), or a
		// previous rollback attempt died between its renames and
		// the supervisor restored Old over Current (binary already
		// back, discarded new binary in .failed). In the latter
		// case Current on disk is the old binary — consistent with
		// the tools just restored — so the rollback is complete:
		// clean the leftover and succeed so the caller clears the
		// marker instead of looping on a finished rollback.
		if fileExists(p.Current) && fileExists(failed) {
			_ = os.Remove(failed)
			return nil
		}
		return fmt.Errorf("no backup to roll back to %s: %w", p.Old, err)
	}
	_ = os.Remove(failed)
	if err := os.Rename(p.Current, failed); err != nil {
		return fmt.Errorf("move failed version aside: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		return fmt.Errorf("restore old version: %w", err)
	}
	return nil
}

// Rollback is /api/update/rollback: deliberately go back to the previous version. It
// only swaps; the restart is left to the supervisor (caller exits with ExitRestart).
//
// The rollback is recorded in the upgrade marker BEFORE anything is
// swapped, and completeManualRollback advances the marker phase after
// each step (tools generations swapped → binary swapped → roll-forward
// retain). A process killed at any point therefore leaves a resumable
// state that the next boot's Bootstrap finishes (resumeManualRollback)
// instead of serving a mixed pair — including on a settled install
// that had no upgrade marker at all. Tools swap generations rather
// than restore-and-delete, so the retained backup binary always has
// its matching tools generation beside it and a second rollback
// (roll forward) swaps a consistent pair back.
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
	m := marker{Tools: true, Phase: phaseRollback, StagedAt: time.Now().Unix()}
	if p.ToolsOld != "" {
		m.PrevToolsSHA = fileSHA256Hex(filepath.Join(p.ToolsOld, "VERSIONS.txt"))
	}
	if err := writeMarker(p.Marker, m); err != nil {
		return fmt.Errorf("write rollback marker: %w", err)
	}
	if _, err := completeManualRollback(p, m); err != nil {
		return fmt.Errorf("manual rollback interrupted; it will resume on next restart: %w", err)
	}
	_ = os.Remove(p.Marker)
	return nil
}

// resumeManualRollback drives an interrupted manual rollback to
// completion at boot. It reports Restart when this call replaced the
// binary on disk (the running process is now stale and the supervisor
// must relaunch the rolled-back binary), Continue when the binary on
// disk already is the rolled-back one. On failure it reports Halt:
// the marker is kept (attempt count incremented) and the process must
// NOT serve — the on-disk pair cannot be proven consistent, and
// serving it would present a mixed pair as healthy. The supervisor
// relaunches with backoff and Bootstrap re-drives completion before
// anything is served, on this and every later boot, until the
// rollback completes (or an operator removes the fault / marker).
// (Settle likewise refuses to clear rollback markers. Rollback()
// itself can also be re-invoked via the API, which overwrites the
// marker with a fresh attempt.)
func resumeManualRollback(p Paths, m marker) (Action, State) {
	renamed, err := completeManualRollback(p, m)
	if err != nil {
		log.Printf("[update] resume manual rollback failed: %v", err)
		if cur, ok := readMarker(p.Marker); ok {
			cur.Attempts++
			if werr := writeMarker(p.Marker, cur); werr != nil {
				log.Printf("[update] persist rollback attempt count failed: %v", werr)
			}
			log.Printf("[update] manual rollback incomplete (attempt %d); marker kept, halting before serving, will resume on next restart", cur.Attempts)
		}
		return Halt, State{Detail: "manual rollback resume failed: " + err.Error()}
	}
	_ = os.Remove(p.Marker)
	if renamed {
		log.Printf("[update] manual rollback completed on resume, exiting to restart (exit %d)", ExitRestart)
		return Restart, State{RolledBack: true, Detail: "manual rollback completed"}
	}
	log.Printf("[update] manual rollback already completed; continuing with rolled-back version")
	return Continue, State{RolledBack: true, Detail: "manual rollback completed"}
}

// completeManualRollback performs the remaining steps of a manual
// rollback for marker phase m.Phase, advancing the on-disk marker
// after each step. It is idempotent across interruptions: every
// filesystem state reachable by dying between its renames is
// recognised and finished. renamed reports whether this call replaced
// the binary at p.Current.
func completeManualRollback(p Paths, m marker) (bool, error) {
	renamed := false
	sentinel := p.Tools + rollbackWorkingSuffix
	if m.Phase == phaseRollback {
		if err := swapToolsForRollback(p, m.PrevToolsSHA); err != nil {
			return renamed, fmt.Errorf("swap bundled tools generations: %w", err)
		}
		m.Phase = phaseRollbackTools
		if err := writeMarker(p.Marker, m); err != nil {
			return renamed, fmt.Errorf("advance rollback marker: %w", err)
		}
		_ = os.Remove(sentinel)
	} else {
		_ = os.Remove(sentinel)
	}
	if m.Phase == phaseRollbackTools {
		r, err := swapBinaryForRollback(p)
		renamed = r
		if err != nil {
			return renamed, err
		}
		m.Phase = phaseRollbackSwapped
		if err := writeMarker(p.Marker, m); err != nil {
			return renamed, fmt.Errorf("advance rollback marker: %w", err)
		}
	}
	// Retain the displaced binary as the roll-forward backup.
	swap := p.Current + ".swap"
	if fileExists(swap) && !fileExists(p.Old) {
		if err := os.Rename(swap, p.Old); err != nil {
			return renamed, fmt.Errorf("retain rolled-back binary as backup: %w", err)
		}
	}
	return renamed, nil
}

// Filesystem records for an in-progress tools-generation swap during
// manual rollback: the displaced current tree waits in
// Tools+".rollback-tmp" and Tools+".rollback-working" marks the swap
// as started, so completion can tell "not started" from "done" even
// though both end states have the same shape (two trees present).
// The sentinel is written only AFTER the first rename (see the
// ordering invariant in swapToolsForRollback), so its presence means
// "swap in progress or done", never "swap not yet started".
const (
	rollbackTmpSuffix     = ".rollback-tmp"
	rollbackWorkingSuffix = ".rollback-working"
)

// swapToolsForRollback swaps the installed tools tree with the
// previous generation (tools/), keeping both: after a manual rollback
// tools.old is the generation that matches the retained backup binary,
// so rolling forward again also restores a matching pair. The swap is
// rename-only and resumable: dying between renames leaves the
// sentinel + tmp tree behind, and re-entry finishes whichever renames
// remain (Bootstrap's tools recovery may already have restored tools/
// from tools.old — also handled). Callers gate re-entry on the marker
// phase; this function alone must not be called on a completed swap.
func fileSHA256Hex(path string) string {
	sum, err := fileSHA256(path)
	if err != nil {
		return ""
	}
	return sum
}

func swapToolsForRollback(p Paths, prevToolsSHA string) error {
	if p.Tools == "" || p.ToolsOld == "" {
		return nil
	}
	tmp := p.Tools + rollbackTmpSuffix
	sentinel := p.Tools + rollbackWorkingSuffix
	if !fileExists(tmp) {
		// Not mid-swap. Nothing to swap when either generation is
		// absent (binary-only installs have no tools trees).
		if !fileExists(p.Tools) || !fileExists(p.ToolsOld) {
			return nil
		}
		if fileExists(sentinel) {
			// Swap started (ordering invariant). Prove whether it
			// finished by content when the previous generation's
			// fingerprint was recorded: if the active tools still
			// fingerprint as the CURRENT generation (i.e. not as
			// prevToolsSHA), the swap has not happened yet and we
			// fall through to perform it. Without a fingerprint,
			// the ordering invariant alone says "done".
			if prevToolsSHA == "" ||
				fileSHA256Hex(filepath.Join(p.Tools, "VERSIONS.txt")) == prevToolsSHA {
				return nil
			}
		}
		// ORDERING INVARIANT: rename FIRST, sentinel SECOND. The
		// sentinel's presence must imply the first rename already
		// happened — otherwise a crash between sentinel-write and
		// rename leaves a state indistinguishable from "swap done"
		// (both trees present, tmp absent) and resume would skip
		// the tools swap, stranding the previous binary beside the
		// new tools. With rename-first, every reachable boundary
		// state is classified correctly by the finish block below:
		// crash after rename (tmp present, sentinel absent) still
		// finishes via tmp detection, sentinel or not.
		if err := os.Rename(p.Tools, tmp); err != nil {
			return fmt.Errorf("set current bundled tools aside: %w", err)
		}
		if err := os.WriteFile(sentinel, []byte("rollback tools swap in progress\n"), 0o644); err != nil {
			return err
		}
	}
	// Finish whichever renames remain.
	if !fileExists(p.Tools) && fileExists(p.ToolsOld) {
		if err := os.Rename(p.ToolsOld, p.Tools); err != nil {
			return fmt.Errorf("install previous bundled tools: %w", err)
		}
	}
	if fileExists(tmp) {
		if fileExists(p.ToolsOld) {
			return errors.New("tools.old unexpectedly present during rollback tools swap")
		}
		if err := os.Rename(tmp, p.ToolsOld); err != nil {
			return fmt.Errorf("retain current bundled tools as previous generation: %w", err)
		}
	}
	return nil
}

// swapBinaryForRollback replaces Current with the backup binary,
// retaining the displaced current binary in Current+".swap" for the
// roll-forward retain step. A present .swap file means the swap
// already happened (Current on disk is the previous binary — possibly
// restored by the supervisor after a crash) and is a no-op, as is a
// missing backup when no .swap exists (already rolled back).
func swapBinaryForRollback(p Paths) (bool, error) {
	swap := p.Current + ".swap"
	if fileExists(swap) || !fileExists(p.Old) {
		return false, nil
	}
	if err := os.Rename(p.Current, swap); err != nil {
		return false, fmt.Errorf("move current aside: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		_ = os.Rename(swap, p.Current)
		return false, fmt.Errorf("install previous version: %w", err)
	}
	return true, nil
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
