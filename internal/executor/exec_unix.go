//go:build !windows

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

func ensureAndroidEnv(env []string) []string {
	hasPath := false
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			hasPath = true
			val := strings.TrimPrefix(kv, "PATH=")
			if !strings.Contains(val, "/system/bin") {
				if val == "" {
					val = "/system/bin:/system/xbin"
				} else {
					val = val + ":/system/bin:/system/xbin"
				}
			}
			out = append(out, "PATH="+val)
			continue
		}
		out = append(out, kv)
	}
	if !hasPath {
		out = append(out, "PATH=/system/bin:/system/xbin")
	}
	return out
}

func availableShells() []string {
	var shells []string
	if isAndroidRuntime() {
		shells = append(shells, "termux")
	}
	for _, s := range []string{"zsh", "bash", "sh"} {
		if _, err := exec.LookPath(s); err == nil {
			shells = append(shells, s)
		}
	}
	if isAndroidRuntime() && fileExists("/system/bin/sh") {
		found := false
		for _, s := range shells {
			if s == "sh" || s == "/system/bin/sh" {
				found = true
				break
			}
		}
		if !found {
			shells = append(shells, "/system/bin/sh")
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
		if p, err := exec.LookPath(req); err == nil {
			return p
		}
	case "/system/bin/sh":
		if fileExists("/system/bin/sh") {
			return "/system/bin/sh"
		}
	}
	if p, err := exec.LookPath("bash"); err == nil {
		return p
	}
	if p, err := exec.LookPath("sh"); err == nil {
		return p
	}
	if fileExists("/system/bin/sh") {
		return "/system/bin/sh"
	}
	return "sh"
}

func execPlatform(ctx context.Context, req protocol.ExecRequest, maxBytes int) protocol.ExecResponse {
	android := isAndroidRuntime()
	reqLower := strings.ToLower(strings.TrimSpace(req.Shell))
	if reqLower == "termux" || (android && reqLower != "sh" && reqLower != "/system/bin/sh") {
		if resp, ok := execViaTermuxSSH(ctx, TermuxStateDir(), req, maxBytes); ok {
			return resp
		}
	}

	shell := resolveShell(req.Shell)
	cwd := req.Cwd
	if cwd == "" {
		if android {
			cwd, _ = os.UserHomeDir()
		}
		if cwd == "" {
			cwd, _ = os.Getwd()
		}
	}

	cmd := exec.Command(shell, "-c", req.Command)
	cmd.Dir = cwd
	env := buildEnv(req.Env)
	if android {
		env = ensureAndroidEnv(env)
	}
	cmd.Env = env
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
