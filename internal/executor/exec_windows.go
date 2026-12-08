//go:build windows

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"aethermesh/internal/protocol"
	"golang.org/x/sys/windows"
)

// IsAdmin checks whether the current Windows process token is elevated.
func IsAdmin() bool {
	token := windows.GetCurrentProcessToken()
	return token.IsElevated()
}

func availableShells() []string {
	var shells []string
	if _, err := exec.LookPath("pwsh.exe"); err == nil {
		shells = append(shells, "pwsh")
	}
	if _, err := exec.LookPath("powershell.exe"); err == nil {
		shells = append(shells, "powershell")
	}
	if _, err := exec.LookPath("cmd.exe"); err == nil {
		shells = append(shells, "cmd")
	}
	if len(shells) == 0 {
		shells = []string{"cmd"}
	}
	return shells
}

func resolveShell(requested string) string {
	req := strings.ToLower(strings.TrimSpace(requested))
	switch req {
	case "pwsh":
		if _, err := exec.LookPath("pwsh.exe"); err == nil {
			return "pwsh"
		}
		return "powershell"
	case "powershell", "ps":
		return "powershell"
	case "cmd":
		return "cmd"
	default:
		if _, err := exec.LookPath("pwsh.exe"); err == nil {
			return "pwsh"
		}
		return "powershell"
	}
}

func execPlatform(ctx context.Context, req protocol.ExecRequest, maxBytes int) protocol.ExecResponse {
	shell := resolveShell(req.Shell)
	cwd := req.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	var cmd *exec.Cmd
	switch shell {
	case "pwsh":
		cmd = exec.Command("pwsh.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePowerShellCommand(req.Command))
	case "powershell":
		cmd = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePowerShellCommand(req.Command))
	default:
		shell = "cmd"
		cmd = exec.Command("cmd.exe", "/C", req.Command)
	}

	cmd.Dir = cwd
	cmd.Env = buildEnv(req.Env)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}

	stdoutBuf := newLimitedBuffer(maxBytes)
	stderrBuf := newLimitedBuffer(maxBytes)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return protocol.ExecResponse{
			Stderr:    fmt.Sprintf("failed to start %s: %v", shell, err),
			ExitCode:  -1,
			ShellUsed: shell,
			Cwd:       cwd,
		}
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-waitDone:
	case <-ctx.Done():
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		if cmd.Process != nil {
			stopProcessTreeWindows(cmd.Process)
		}
		select {
		case waitErr = <-waitDone:
		case <-time.After(2 * time.Second):
			waitErr = ctx.Err()
		}
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	return protocol.ExecResponse{
		Stdout:    decodeOutput(stdoutBuf.Bytes()),
		Stderr:    decodeOutput(stderrBuf.Bytes()),
		ExitCode:  exitCode,
		TimedOut:  timedOut,
		Truncated: stdoutBuf.Truncated() || stderrBuf.Truncated(),
		ShellUsed: shell,
		Cwd:       cwd,
	}
}

func stopProcessTreeWindows(proc *os.Process) {
	if proc == nil || proc.Pid <= 0 {
		return
	}
	tctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := exec.CommandContext(tctx, "taskkill.exe", "/F", "/T", "/PID", fmt.Sprintf("%d", proc.Pid))
	c.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	_ = c.Run()
	_ = proc.Kill()
}
