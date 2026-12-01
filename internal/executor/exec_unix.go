//go:build !windows && !cloudflare

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"aethermesh/internal/protocol"
)

// IsAdmin checks whether the current Unix process is running as root.
func IsAdmin() bool {
	return os.Geteuid() == 0
}

func availableShells() []string {
	var shells []string
	for _, s := range []string{"zsh", "bash", "sh"} {
		if _, err := exec.LookPath(s); err == nil {
			shells = append(shells, s)
		}
	}
	if len(shells) == 0 {
		shells = []string{"sh"}
	}
	return shells
}

func resolveShell(requested string) string {
	req := strings.ToLower(strings.TrimSpace(requested))
	switch req {
	case "bash", "zsh", "sh":
		if _, err := exec.LookPath(req); err == nil {
			return req
		}
	}
	if _, err := exec.LookPath("bash"); err == nil {
		return "bash"
	}
	return "sh"
}

func execPlatform(ctx context.Context, req protocol.ExecRequest, maxBytes int) protocol.ExecResponse {
	shell := resolveShell(req.Shell)
	cwd := req.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	cmd := exec.Command(shell, "-c", req.Command)
	cmd.Dir = cwd
	cmd.Env = buildEnv(req.Env)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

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
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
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
