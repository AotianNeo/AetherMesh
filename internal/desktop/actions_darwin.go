//go:build darwin && !router && !ios

package desktop

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"aethermesh/internal/protocol"
)

func runPlatformAction(req protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error) {
	switch req.Action {
	case "lock":
		cgSession := "/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession"
		if _, err := os.Stat(cgSession); err == nil {
			cmd := consoleCmd(cgSession, "-suspend")
			if out, runErr := cmd.CombinedOutput(); runErr == nil {
				return protocol.DesktopActionResponse{OK: true, Message: "screen locked"}, nil
			} else if msg := strings.TrimSpace(string(out)); msg != "" {
				return protocol.DesktopActionResponse{}, fmt.Errorf("lock failed: %w: %s", runErr, msg)
			}
		}
		cmd := consoleCmd("pmset", "displaysleepnow")
		if out, err := cmd.CombinedOutput(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("lock failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return protocol.DesktopActionResponse{OK: true, Message: "display sleep triggered"}, nil

	case "show_desktop":
		if err := injectPlatformInput(protocol.DesktopInputEvent{Kind: "key", Key: "F11", Code: "F11", Pressed: true}); err != nil {
			return protocol.DesktopActionResponse{}, err
		}
		_ = injectPlatformInput(protocol.DesktopInputEvent{Kind: "key", Key: "F11", Code: "F11", Pressed: false})
		return protocol.DesktopActionResponse{OK: true, Message: "show desktop triggered"}, nil

	case "task_manager":
		cmd := consoleCmd("open", "-a", "Activity Monitor")
		if out, err := cmd.CombinedOutput(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("open Activity Monitor failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return protocol.DesktopActionResponse{OK: true, Message: "Activity Monitor opened"}, nil

	case "reboot":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, fmt.Errorf("confirmation required for reboot")
		}
		if os.Geteuid() == 0 {
			if out, err := exec.Command(resolveDarwinBin("shutdown"), "-r", "now").CombinedOutput(); err != nil {
				return protocol.DesktopActionResponse{}, fmt.Errorf("reboot failed: %w: %s", err, strings.TrimSpace(string(out)))
			}
			return protocol.DesktopActionResponse{OK: true, Message: "rebooting"}, nil
		}
		cmd := consoleCmd("osascript", "-e", `tell application "System Events" to restart`)
		if out, err := cmd.CombinedOutput(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("reboot failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return protocol.DesktopActionResponse{OK: true, Message: "rebooting"}, nil

	case "shutdown":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, fmt.Errorf("confirmation required for shutdown")
		}
		if os.Geteuid() == 0 {
			if out, err := exec.Command(resolveDarwinBin("shutdown"), "-h", "now").CombinedOutput(); err != nil {
				return protocol.DesktopActionResponse{}, fmt.Errorf("shutdown failed: %w: %s", err, strings.TrimSpace(string(out)))
			}
			return protocol.DesktopActionResponse{OK: true, Message: "shutting down"}, nil
		}
		cmd := consoleCmd("osascript", "-e", `tell application "System Events" to shut down`)
		if out, err := cmd.CombinedOutput(); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("shutdown failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return protocol.DesktopActionResponse{OK: true, Message: "shutting down"}, nil

	default:
		return protocol.DesktopActionResponse{OK: false, Message: "unsupported action"}, fmt.Errorf("unsupported desktop action: %q", req.Action)
	}
}
