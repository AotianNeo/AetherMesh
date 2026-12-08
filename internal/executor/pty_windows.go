//go:build windows

package executor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sync"

	"github.com/UserExistsError/conpty"
)

type winPTYHandle struct {
	cpty     *conpty.ConPty
	once     sync.Once
	closeErr error
}

func (w *winPTYHandle) Read(p []byte) (int, error)  { return w.cpty.Read(p) }
func (w *winPTYHandle) Write(p []byte) (int, error) { return w.cpty.Write(p) }
func (w *winPTYHandle) Resize(cols, rows int) error { return w.cpty.Resize(cols, rows) }
func (w *winPTYHandle) Close() error {
	w.once.Do(func() {
		w.closeErr = w.cpty.Close()
	})
	return w.closeErr
}
func (w *winPTYHandle) Wait(ctx context.Context) (int, error) {
	code, err := w.cpty.Wait(ctx)
	return int(code), err
}

func startPlatformPTY(requestedShell, cwd string, cols, rows int) (PTYHandle, string, string, error) {
	shell := resolveShell(requestedShell)
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			cwd = `C:\`
		}
	}

	var cmdLine string
	switch shell {
	case "pwsh":
		if p, err := exec.LookPath("pwsh.exe"); err == nil {
			cmdLine = fmt.Sprintf(`"%s" -NoLogo`, p)
		} else {
			shell = "powershell"
			cmdLine = `powershell.exe -NoLogo`
		}
	case "powershell":
		cmdLine = `powershell.exe -NoLogo`
	default:
		shell = "cmd"
		cmdLine = `cmd.exe`
	}

	env := append(os.Environ(), "TERM=xterm-256color")
	cpty, err := conpty.Start(
		cmdLine,
		conpty.ConPtyDimensions(cols, rows),
		conpty.ConPtyWorkDir(cwd),
		conpty.ConPtyEnv(env),
	)
	if err != nil {
		return nil, "", "", fmt.Errorf("start Windows ConPTY (%s): %w", cmdLine, err)
	}
	return &winPTYHandle{cpty: cpty}, shell, cwd, nil
}
