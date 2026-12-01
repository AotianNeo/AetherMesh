//go:build windows && !cloudflare

package executor

import (
	"os/exec"
	"syscall"
)

const (
	winCreateNewProcessGroup  = 0x00000200
	winDetachedProcess        = 0x00000008
	winCreateBreakawayFromJob = 0x01000000
)

func configureDetachedPTYCmd(cmd *exec.Cmd, allowBreakaway bool) {
	flags := uint32(winCreateNewProcessGroup | winDetachedProcess)
	if allowBreakaway {
		flags |= winCreateBreakawayFromJob
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: flags,
	}
}

func ignorePTYDaemonSignals() {}
