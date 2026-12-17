//go:build windows

package tool

import (
	"os"
	"os/exec"
	"syscall"
)

// createNewProcessGroup isolates the child from our console so it survives the
// per-turn context.
const createNewProcessGroup = 0x00000200 // CREATE_NEW_PROCESS_GROUP

func setDetached(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNewProcessGroup
}

// treeKill does not spawn taskkill. That helper would run as the controller
// without a filesystem boundary. Descendants may survive; only this process is
// signalled.
func treeKill(p *os.Process) {
	if p != nil {
		_ = p.Kill()
	}
}
