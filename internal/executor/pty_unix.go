//go:build !windows

package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

type unixPTYHandle struct {
	cmd      *exec.Cmd
	ptmx     *os.File
	once     sync.Once
	closeErr error
	mu       sync.Mutex
	reaped   bool
}

func (u *unixPTYHandle) Read(p []byte) (int, error)  { return u.ptmx.Read(p) }
func (u *unixPTYHandle) Write(p []byte) (int, error) { return u.ptmx.Write(p) }
func (u *unixPTYHandle) Resize(cols, rows int) error {
	return pty.Setsize(u.ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}
func (u *unixPTYHandle) Close() error {
	u.once.Do(func() {
		u.mu.Lock()
		alreadyReaped := u.reaped
		u.mu.Unlock()
		if !alreadyReaped && u.cmd != nil && u.cmd.Process != nil {
			_ = syscall.Kill(-u.cmd.Process.Pid, syscall.SIGKILL)
		}
		u.closeErr = u.ptmx.Close()
	})
	return u.closeErr
}
func (u *unixPTYHandle) Wait(_ context.Context) (int, error) {
	err := u.cmd.Wait()
	u.mu.Lock()
	u.reaped = true
	u.mu.Unlock()
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return -1, err
}

type pipePTYHandle struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	pr    *io.PipeReader
	pw    *io.PipeWriter
	once  sync.Once
}

func (h *pipePTYHandle) Read(p []byte) (int, error)  { return h.pr.Read(p) }
func (h *pipePTYHandle) Write(p []byte) (int, error) { return h.stdin.Write(p) }
func (h *pipePTYHandle) Resize(_, _ int) error       { return nil }
func (h *pipePTYHandle) Close() error {
	h.once.Do(func() {
		_ = h.stdin.Close()
		if h.cmd.Process != nil {
			_ = syscall.Kill(-h.cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = h.pw.Close()
	})
	return nil
}
func (h *pipePTYHandle) Wait(_ context.Context) (int, error) {
	err := h.cmd.Wait()
	_ = h.pw.Close()
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return -1, err
}

func startPipeShell(shell, cwd string, env []string) (PTYHandle, error) {
	cmd := exec.Command(shell, "-i")
	cmd.Dir = cwd
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(pw, stdout)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(pw, stderr)
	}()
	go func() {
		wg.Wait()
		_ = pw.Close()
	}()
	return &pipePTYHandle{
		cmd:   cmd,
		stdin: stdin,
		pr:    pr,
		pw:    pw,
	}, nil
}

func startTermuxRootSuPTY(cols, rows int) (PTYHandle, string, string, error) {
	uid, ok := probeRootTermuxUID(600 * time.Millisecond)
	if !ok {
		return nil, "", "", errors.New("root termux unavailable")
	}
	suBin := findSuBinary()
	if suBin == "" {
		return nil, "", "", errors.New("su binary not found")
	}
	script := "export HOME=/data/data/com.termux/files/home PREFIX=/data/data/com.termux/files/usr TMPDIR=/data/data/com.termux/files/usr/tmp PATH=/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin TERM=xterm-256color LANG=en_US.UTF-8; [ -f /data/data/com.termux/files/usr/lib/libtermux-exec.so ] && export LD_PRELOAD=/data/data/com.termux/files/usr/lib/libtermux-exec.so; cd /data/data/com.termux/files/home 2>/dev/null || true; if [ -x /data/data/com.termux/files/usr/bin/bash ]; then exec /data/data/com.termux/files/usr/bin/bash -l; else exec /data/data/com.termux/files/usr/bin/sh -l; fi"
	cmd := exec.Command(suBin, uid, "/system/bin/sh", "-c", script)
	cmd.Env = ensureAndroidEnv(os.Environ())
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(cols),
		Rows: uint16(rows),
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("start termux su pty: %w", err)
	}
	return &unixPTYHandle{cmd: cmd, ptmx: ptmx}, "termux-su", defaultTermuxHome, nil
}

func startPlatformPTY(requestedShell, cwd string, cols, rows int) (PTYHandle, string, string, error) {
	reqLower := strings.ToLower(strings.TrimSpace(requestedShell))
	android := isAndroidRuntime()
	wantTermux := reqLower == "termux" || (android && (reqLower == "" || reqLower == "auto" || reqLower == "bash" || reqLower == "zsh"))
	termuxFallback := false

	if wantTermux {
		stateDir := TermuxStateDir()
		if h, shUsed, cwdUsed, err := startTermuxSSHPTY(stateDir, cwd, cols, rows); err == nil {
			return h, shUsed, cwdUsed, nil
		} else if reqLower == "termux" {
			if android {
				if h2, sh2, cwd2, err2 := startTermuxRootSuPTY(cols, rows); err2 == nil {
					return h2, sh2, cwd2, nil
				}
			}
			cfg := LoadTermuxConfig(stateDir)
			return nil, "", "", fmt.Errorf("未能连接本机 Termux sshd (%s)：%v（请在手机端「设备 -> Termux 直连配置」复制一键命令并运行）", cfg.HostPort, err)
		}
		if android {
			if h2, sh2, cwd2, err2 := startTermuxRootSuPTY(cols, rows); err2 == nil {
				return h2, sh2, cwd2, nil
			}
			cfg := LoadTermuxConfig(stateDir)
			if !cfg.Disabled {
				termuxFallback = true
			}
		}
	}

	shell := resolveShell(requestedShell)
	if cwd == "" {
		if android {
			if home, err := os.UserHomeDir(); err == nil && home != "" {
				cwd = home
			}
		}
		if cwd == "" {
			var err error
			cwd, err = os.Getwd()
			if err != nil {
				cwd = "/"
			}
		}
	}

	env := append(os.Environ(), "TERM=xterm-256color")
	if android {
		env = ensureAndroidEnv(env)
	}

	cmd := exec.Command(shell)
	cmd.Dir = cwd
	cmd.Env = env

	var handle PTYHandle
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(cols),
		Rows: uint16(rows),
	})
	if err != nil {
		if android {
			ph, perr := startPipeShell(shell, cwd, env)
			if perr != nil {
				return nil, "", "", fmt.Errorf("start unix pty (%s): %w (pipe fallback failed: %v)", shell, err, perr)
			}
			handle = ph
		} else {
			return nil, "", "", fmt.Errorf("start unix pty (%s): %w", shell, err)
		}
	} else {
		handle = &unixPTYHandle{cmd: cmd, ptmx: ptmx}
	}

	if termuxFallback {
		cfg := LoadTermuxConfig(TermuxStateDir())
		banner := fmt.Sprintf("\x1b[38;5;48m[AetherMesh]\x1b[0m 未检测到本机 Termux sshd (%s)，已回退至系统 %s；可在手机端「设备 -> Termux 直连配置」一键接入 Termux。\r\n", cfg.HostPort, shell)
		handle = &prefixedPTYHandle{
			inner:  handle,
			prefix: []byte(banner),
		}
	}
	return handle, shell, cwd, nil
}
