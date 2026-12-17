//go:build linux

package tool

import (
	"os"
	"os/exec"
	"sync"
)

var (
	bwrapProbeOnce sync.Once
	bwrapUsable    bool
)

// BubblewrapUsable probes the real launcher once. Presence of the binary is not
// enough: inside a rootless container a nested procfs mount can be refused.
func BubblewrapUsable() bool {
	bwrapProbeOnce.Do(func() {
		if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
			return
		}
		dir, err := os.MkdirTemp("", "antifox-bwrap-probe-")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		if err := os.Chmod(dir, 0o700); err != nil {
			return
		}
		cmd := exec.Command("/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
			"--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
			"--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
			"--bind", dir, dir, "--chdir", dir, "--", "/usr/bin/true")
		bwrapUsable = cmd.Run() == nil
	})
	return bwrapUsable
}

// NewFilesystemIsolation returns the strongest available unprivileged
// filesystem boundary for workspace: bubblewrap when it can actually run,
// otherwise Landlock. It never returns an unrestricted launcher.
func NewFilesystemIsolation(workspace string) (*ProcessIsolation, error) {
	if BubblewrapUsable() {
		return NewProcessIsolation(workspace)
	}
	return NewLandlockProcessIsolation(workspace)
}
