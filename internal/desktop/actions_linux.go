//go:build linux && !router && !android

package desktop

import (
	"errors"
	"fmt"
	"os/exec"

	"aethermesh/internal/protocol"
)

func runFirstAvailable(cmds [][]string) error {
	for _, c := range cmds {
		if _, err := exec.LookPath(c[0]); err == nil {
			if err := exec.Command(c[0], c[1:]...).Run(); err == nil {
				return nil
			}
		}
	}
	return errors.New("no compatible system command succeeded")
}

func runPlatformAction(req protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error) {
	switch req.Action {
	case "lock":
		if err := runFirstAvailable([][]string{
			{"loginctl", "lock-session"},
			{"xdg-screensaver", "lock"},
			{"dm-tool", "lock"},
		}); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("lock failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "session locked"}, nil

	case "show_desktop":
		if _, err := exec.LookPath("wmctrl"); err == nil {
			if err := exec.Command("wmctrl", "-k", "on").Run(); err == nil {
				return protocol.DesktopActionResponse{OK: true, Message: "show desktop triggered"}, nil
			}
		}
		if err := injectPlatformInput(protocol.DesktopInputEvent{Kind: "combo", Combo: "Meta+D"}); err != nil {
			return protocol.DesktopActionResponse{}, err
		}
		return protocol.DesktopActionResponse{OK: true, Message: "show desktop triggered"}, nil

	case "task_manager":
		for _, bin := range []string{"gnome-system-monitor", "plasma-systemmonitor", "xfce4-taskmanager", "ksysguard", "lxtask"} {
			if _, err := exec.LookPath(bin); err == nil {
				cmd := exec.Command(bin)
				if err := cmd.Start(); err == nil {
					go func() { _ = cmd.Wait() }()
					return protocol.DesktopActionResponse{OK: true, Message: bin + " opened"}, nil
				}
			}
		}
		return protocol.DesktopActionResponse{}, errors.New("no system monitor application found")

	case "reboot":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, errors.New("confirmation required for reboot")
		}
		if err := runFirstAvailable([][]string{
			{"systemctl", "reboot"},
			{"reboot"},
		}); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("reboot failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "rebooting"}, nil

	case "shutdown":
		if !req.Confirm {
			return protocol.DesktopActionResponse{OK: false, Message: "confirmation required"}, errors.New("confirmation required for shutdown")
		}
		if err := runFirstAvailable([][]string{
			{"systemctl", "poweroff"},
			{"shutdown", "-h", "now"},
		}); err != nil {
			return protocol.DesktopActionResponse{}, fmt.Errorf("shutdown failed: %w", err)
		}
		return protocol.DesktopActionResponse{OK: true, Message: "shutting down"}, nil

	default:
		return protocol.DesktopActionResponse{OK: false, Message: "unsupported action"}, fmt.Errorf("unsupported desktop action: %q", req.Action)
	}
}
