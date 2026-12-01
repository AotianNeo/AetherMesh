//go:build !windows && !cloudflare

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

type unixPTYHandle struct {
	cmd  *exec.Cmd
	ptmx *os.File
}

func (u *unixPTYHandle) Read(p []byte) (int, error)  { return u.ptmx.Read(p) }
func (u *unixPTYHandle) Write(p []byte) (int, error) { return u.ptmx.Write(p) }
func (u *unixPTYHandle) Resize(cols, rows int) error {
	return pty.Setsize(u.ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}
func (u *unixPTYHandle) Close() error {
	if u.cmd.Process != nil {
		_ = syscall.Kill(-u.cmd.Process.Pid, syscall.SIGKILL)
	}
	return u.ptmx.Close()
}
func (u *unixPTYHandle) Wait(_ context.Context) (int, error) {
	err := u.cmd.Wait()
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return -1, err
}

func startPlatformPTY(requestedShell, cwd string, cols, rows int) (PTYHandle, string, string, error) {
	shell := resolveShell(requestedShell)
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			cwd = "/"
		}
	}

	cmd := exec.Command(shell)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(cols),
		Rows: uint16(rows),
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("start unix pty (%s): %w", shell, err)
	}
	return &unixPTYHandle{cmd: cmd, ptmx: ptmx}, shell, cwd, nil
}
