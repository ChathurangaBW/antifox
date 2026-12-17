//go:build linux

package tool

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Landlock provides an unprivileged filesystem boundary that works where a
// nested mount namespace cannot (for example inside a rootless container whose
// procfs is a locked mount). It is an additional launcher, not a replacement
// for bubblewrap where bubblewrap can run.

const (
	landlockCreateRulesetVersion = 1
	landlockRulePathBeneath      = 1
)

// Filesystem access rights from the Landlock UAPI. Bits beyond the running
// kernel's ABI are masked out before use.
const (
	llExecute uint64 = 1 << iota
	llWriteFile
	llReadFile
	llReadDir
	llRemoveDir
	llRemoveFile
	llMakeChar
	llMakeDir
	llMakeReg
	llMakeSock
	llMakeFifo
	llMakeBlock
	llMakeSym
	llRefer
	llTruncate
	llIoctlDev
)

// landlockABI returns the kernel's Landlock ABI version.
func landlockABI() (int, error) {
	version, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0, errno
	}
	return int(version), nil
}

// LandlockAvailable reports whether this kernel exposes the Landlock syscalls.
func LandlockAvailable() bool {
	_, err := landlockABI()
	return err == nil
}

func landlockHandled(abi int) uint64 {
	rights := llExecute | llWriteFile | llReadFile | llReadDir | llRemoveDir | llRemoveFile |
		llMakeChar | llMakeDir | llMakeReg | llMakeSock | llMakeFifo | llMakeBlock | llMakeSym
	if abi >= 2 {
		rights |= llRefer
	}
	if abi >= 3 {
		rights |= llTruncate
	}
	if abi >= 5 {
		rights |= llIoctlDev
	}
	return rights
}

func landlockCreateRuleset(handled uint64) (int, error) {
	var attr [8]byte
	binary.NativeEndian.PutUint64(attr[:], handled)
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptrOf(attr[:]), uintptr(len(attr)), 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func landlockAddPathRule(rulesetFD int, path string, allowed uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// struct landlock_path_beneath_attr is packed: __u64 allowed_access, __s32 parent_fd.
	var attr [12]byte
	binary.NativeEndian.PutUint64(attr[:8], allowed)
	binary.NativeEndian.PutUint32(attr[8:], uint32(fd))
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rulesetFD), landlockRulePathBeneath, uintptrOf(attr[:])); errno != 0 {
		return fmt.Errorf("landlock rule for %s: %w", path, errno)
	}
	return nil
}

// ApplyLandlock restricts the calling process and everything it execs to the
// system runtime (read/execute), the engagement workspace (full access) and the
// basic device nodes. It cannot be undone, so callers apply it immediately
// before exec in a dedicated child process.
func ApplyLandlock(workspace string) error {
	abi, err := landlockABI()
	if err != nil {
		return fmt.Errorf("landlock unavailable: %w", err)
	}
	handled := landlockHandled(abi)
	rulesetFD, err := landlockCreateRuleset(handled)
	if err != nil {
		return fmt.Errorf("landlock ruleset: %w", err)
	}
	defer unix.Close(rulesetFD)
	if err := landlockAddPathRule(rulesetFD, "/usr", llExecute|llReadFile|llReadDir); err != nil {
		return err
	}
	if err := landlockAddPathRule(rulesetFD, workspace, handled); err != nil {
		return err
	}
	// Read-only runtime configuration a child commonly needs (OpenSSL resolves
	// /usr/lib/ssl into /etc/ssl; Node and Python read the identity files).
	// DAC still applies, so root-only material stays unreadable.
	for _, path := range []string{
		"/etc/ssl", "/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf",
		"/etc/passwd", "/etc/group", "/etc/localtime",
	} {
		info, statErr := os.Stat(path)
		if statErr != nil {
			continue
		}
		allowed := llReadFile
		if info.IsDir() {
			allowed |= llReadDir
		}
		if err := landlockAddPathRule(rulesetFD, path, allowed); err != nil {
			return err
		}
	}
	for _, device := range []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"} {
		if err := landlockAddPathRule(rulesetFD, device, llReadFile|llWriteFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0); errno != 0 {
		return fmt.Errorf("landlock restrict self: %w", errno)
	}
	return nil
}

// RunLandlockChild is the re-exec entry point: apply the boundary, then exec
// the requested command with the already-filtered environment.
func RunLandlockChild(args []string) int {
	if len(args) < 3 || args[1] != "--" {
		fmt.Fprintln(os.Stderr, "isolation helper: invalid arguments")
		return 2
	}
	workspace, executable := args[0], args[2]
	if err := ApplyLandlock(workspace); err != nil {
		fmt.Fprintln(os.Stderr, "isolation helper:", err)
		return 1
	}
	if err := unix.Exec(executable, append([]string{executable}, args[3:]...), os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, "isolation helper:", err)
		return 1
	}
	return 0
}
