//go:build windows && !router

package desktop

import (
	"errors"
	"fmt"
	"os/exec"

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
		if err := exec.Command("taskmgr.exe").Start(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("start taskmgr failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "Task Manager opened"}, nil

	case "reboot":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, errors.New("confirmation required for reboot")
		}
		if err := exec.Command("shutdown.exe", "/r", "/t", "0").Run(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("reboot failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "rebooting"}, nil

	case "shutdown":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, errors.New("confirmation required for shutdown")
		}
		if err := exec.Command("shutdown.exe", "/s", "/t", "0").Run(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("shutdown failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "shutting down"}, nil

	default:
		return protocol.DesktopActionResponse{OK: false, Message: "unsupported action"}, fmt.Errorf("unsupported desktop action: %q", req.Action)
	}
}
