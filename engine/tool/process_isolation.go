package tool

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrProcessIsolationRequired is returned when a child would otherwise run as
// the controller. Environment filtering is not a filesystem boundary.
var ErrProcessIsolationRequired = errors.New("child process requires a filesystem isolation boundary")

// ProcessIsolation restricts subprocesses to an engagement workspace and a
// read-only system runtime. It does not constrain Go code in the controller.
type ProcessIsolation struct {
	workspace string
	launcher  string
	landlock  bool // re-exec this binary and apply Landlock before exec'ing the child
}

type processIsolationKey struct{}

func resolveIsolationWorkspace(workspace string) (string, error) {
	workspace, err := filepath.Abs(workspace)
	if err != nil {
		return "", err
	}
	workspace, err = filepath.EvalSymlinks(workspace)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(workspace)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 || workspace == "/" || workspace == "/tmp" {
		return "", errors.New("worker isolation requires a dedicated workspace directory")
	}
	for _, reserved := range []string{"/dev", "/proc", "/usr", "/lib", "/lib64", "/bin"} {
		if pathWithin(reserved, workspace) || pathWithin(workspace, reserved) {
			return "", errors.New("worker workspace overlaps the isolated runtime")
		}
	}
	return workspace, nil
}

func NewProcessIsolation(workspace string) (*ProcessIsolation, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("worker process isolation is only supported on Linux")
	}
	if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
		return nil, fmt.Errorf("worker isolation launcher unavailable: %w", err)
	}
	workspace, err := resolveIsolationWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	return &ProcessIsolation{workspace: workspace, launcher: "/usr/bin/bwrap"}, nil
}

// NewLandlockProcessIsolation returns a boundary that re-execs this binary and
// applies a Landlock ruleset before exec'ing the child. It needs no CAP_SYS_ADMIN
// and no mount namespace, so it also works inside a rootless container whose
// procfs is a locked mount.
func NewLandlockProcessIsolation(workspace string) (*ProcessIsolation, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("worker process isolation is only supported on Linux")
	}
	if !LandlockAvailable() {
		return nil, errors.New("worker isolation launcher unavailable: landlock is not supported by this kernel")
	}
	workspace, err := resolveIsolationWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	return &ProcessIsolation{workspace: workspace, landlock: true}, nil
}

func WithProcessIsolation(ctx context.Context, isolation *ProcessIsolation) context.Context {
	if isolation == nil {
		return ctx
	}
	return context.WithValue(ctx, processIsolationKey{}, isolation)
}

func ProcessIsolationFrom(ctx context.Context) *ProcessIsolation {
	isolation, _ := ctx.Value(processIsolationKey{}).(*ProcessIsolation)
	return isolation
}

// Workspace returns the boundary root, or "" when uninitialized.
func (isolation *ProcessIsolation) Workspace() string {
	if isolation == nil {
		return ""
	}
	return isolation.workspace
}

// ValidateWorkspace checks that a worker is configured for this boundary's
// exact workspace, not the application data directory or another engagement.
func (isolation *ProcessIsolation) ValidateWorkspace(workspace string) error {
	if isolation == nil || isolation.workspace == "" || (isolation.launcher == "" && !isolation.landlock) {
		return errors.New("worker process isolation is required but not initialized")
	}
	resolved, err := filepath.Abs(workspace)
	if err != nil {
		return err
	}
	resolved, err = filepath.EvalSymlinks(resolved)
	if err != nil || resolved != isolation.workspace {
		return errors.New("worker workspace does not match its process isolation boundary")
	}
	if isolation.landlock {
		if !LandlockAvailable() {
			return errors.New("worker isolation launcher unavailable: landlock is not supported by this kernel")
		}
		return nil
	}
	if _, err := os.Stat(isolation.launcher); err != nil {
		return fmt.Errorf("worker isolation launcher unavailable: %w", err)
	}
	return nil
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// PrepareProcess rewrites a not-yet-started child. A requested boundary never
// falls back to executing the original command. The supplied parameters are
// constructed by the tool for this call, not copied from the host environment.
func (isolation *ProcessIsolation) PrepareProcess(cmd *exec.Cmd, parameters ...string) error {
	if isolation == nil {
		return ErrProcessIsolationRequired
	}
	if (isolation.launcher == "" && !isolation.landlock) || isolation.workspace == "" {
		return errors.New("worker isolation was not initialized")
	}
	if cmd.Err != nil {
		return cmd.Err
	}
	executable, err := filepath.EvalSymlinks(cmd.Path)
	if err != nil || !pathWithin("/usr", executable) {
		return errors.New("isolated executable must be installed in the system runtime")
	}
	workingDir := cmd.Dir
	if workingDir == "" {
		workingDir = isolation.workspace
	}
	workingDir, err = filepath.EvalSymlinks(workingDir)
	if err != nil || !pathWithin(isolation.workspace, workingDir) {
		return errors.New("isolated command working directory is outside the engagement workspace")
	}
	for _, entry := range cmd.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		switch strings.ToLower(key) {
		case "http_proxy", "https_proxy", "all_proxy":
			if value != "" {
				return errors.New("worker isolation cannot reach the configured recorder/proxy; command was not started")
			}
		}
	}
	if isolation.landlock {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		tmp := filepath.Join(isolation.workspace, "tmp")
		if err := os.MkdirAll(tmp, 0o700); err != nil {
			return err
		}
		cmd.Path = self
		cmd.Args = append([]string{self, "__landlock_child", isolation.workspace, "--", executable}, cmd.Args[1:]...)
		cmd.Dir = isolation.workspace
		cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + isolation.workspace, "TMPDIR=" + tmp}, parameters...)
		return nil
	}
	args := []string{isolation.launcher, "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
		"--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib"}
	if lib64, err := filepath.EvalSymlinks("/lib64"); err == nil {
		args = append(args, "--symlink", lib64, "/lib64")
	}
	args = append(args, "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
		"--bind", isolation.workspace, isolation.workspace, "--chdir", workingDir, "--", executable)
	cmd.Path = isolation.launcher
	cmd.Args = append(args, cmd.Args[1:]...)
	cmd.Dir = isolation.workspace
	cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + isolation.workspace, "TMPDIR=/tmp"}, parameters...)
	return nil
}
