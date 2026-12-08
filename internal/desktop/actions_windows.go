//go:build windows && !router

package desktop

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"aethermesh/internal/protocol"
)

var procLockWorkStation = modUser32.NewProc("LockWorkStation")

func runPlatformAction(req protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error) {
	switch req.Action {
	case "lock":
		if r, _, err := procLockWorkStation.Call(); r == 0 {
			return protocol.DesktopActionResponse{}, fmt.Errorf("LockWorkStation failed: %v", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "workstation locked"}, nil

	case "show_desktop":
		if err := injectPlatformInput(protocol.DesktopInputEvent{Kind: "combo", Combo: "Meta+D"}); err != nil {
			return protocol.DesktopActionResponse{}, err
		}
		return protocol.DesktopActionResponse{OK: true, Message: "show desktop triggered"}, nil

	case "task_manager":
		cmd := exec.Command("taskmgr.exe")
		if err := cmd.Start(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("start taskmgr failed: %w", err)
		}
		go func() { _ = cmd.Wait() }()
		return protocol.DesktopActionResponse{OK: true, Message: "Task Manager opened"}, nil

	case "reboot":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, errors.New("confirmation required for reboot")
		}
		cmd := exec.Command("shutdown.exe", "/r", "/t", "0")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		if err := cmd.Run(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("reboot failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "rebooting"}, nil

	case "shutdown":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, errors.New("confirmation required for shutdown")
		}
		cmd := exec.Command("shutdown.exe", "/s", "/t", "0")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		if err := cmd.Run(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("shutdown failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "shutting down"}, nil

	default:
		return protocol.DesktopActionResponse{OK: false, Message: "unsupported action"}, fmt.Errorf("unsupported desktop action: %q", req.Action)
	}
}
