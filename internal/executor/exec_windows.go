//go:build windows && !cloudflare

package executor

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"aethermesh/internal/protocol"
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

func encodePowerShellCommand(script string) string {
	// Force UTF-8 on stdin/stdout/stderr and pipeline output so AI Agents never hit GBK mojibake.
	preamble := "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); " +
		"[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); " +
		"$OutputEncoding = [System.Text.UTF8Encoding]::new($false);\n"
	full := preamble + script
	u16 := utf16.Encode([]rune(full))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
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
		HideWindow: true,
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
		killProcessTreeWindows(cmd.Process.Pid)
		waitErr = <-waitDone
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

func killProcessTreeWindows(pid int) {
	kill := exec.Command("taskkill.exe", "/F", "/T", "/PID", fmt.Sprintf("%d", pid))
	kill.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = kill.Run()
}
