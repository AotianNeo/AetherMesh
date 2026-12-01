//go:build !windows && !cloudflare

package executor

import (
	"os/exec"
	"os/signal"
	"syscall"
)

func configureDetachedPTYCmd(cmd *exec.Cmd, _ bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}

func ignorePTYDaemonSignals() {
	signal.Ignore(syscall.SIGHUP)
}
