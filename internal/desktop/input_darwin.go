//go:build darwin && !router && !cloudflare

package desktop

import (
	"fmt"
	"os/exec"
	"strings"

	"aethermesh/internal/protocol"
)

func injectPlatformInput(ev protocol.DesktopInputEvent) error {
	switch ev.Kind {
	case "move", "down", "up", "wheel":
		jxa := fmt.Sprintf(`ObjC.import("CoreGraphics");
ObjC.import("AppKit");
const f = $.NSScreen.mainScreen.frame;
const x = %.4f * f.size.width;
const y = %.4f * f.size.height;
const p = {x: x, y: y};
`, ev.X, ev.Y)
		switch ev.Kind {
		case "move":
			jxa += `$.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent(null, $.kCGEventMouseMoved, p, 0));`
		case "down":
			typ := "$.kCGEventLeftMouseDown"
			btn := "$.kCGMouseButtonLeft"
			if ev.Button == 2 {
				typ = "$.kCGEventRightMouseDown"
				btn = "$.kCGMouseButtonRight"
			} else if ev.Button == 1 {
				typ = "$.kCGEventOtherMouseDown"
				btn = "$.kCGMouseButtonCenter"
			}
			jxa += fmt.Sprintf(`$.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent(null, %s, p, %s));`, typ, btn)
		case "up":
			typ := "$.kCGEventLeftMouseUp"
			btn := "$.kCGMouseButtonLeft"
			if ev.Button == 2 {
				typ = "$.kCGEventRightMouseUp"
				btn = "$.kCGMouseButtonRight"
			} else if ev.Button == 1 {
				typ = "$.kCGEventOtherMouseUp"
				btn = "$.kCGMouseButtonCenter"
			}
			jxa += fmt.Sprintf(`$.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent(null, %s, p, %s));`, typ, btn)
		case "wheel":
			dy := -ev.DeltaY / 30
			if dy == 0 && ev.DeltaY != 0 {
				if ev.DeltaY > 0 {
					dy = -1
				} else {
					dy = 1
				}
			}
			jxa += fmt.Sprintf(`$.CGEventPost($.kCGHIDEventTap, $.CGEventCreateScrollWheelEvent(null, $.kCGScrollEventUnitLine, 1, %d));`, dy)
		}
		return exec.Command("osascript", "-l", "JavaScript", "-e", jxa).Run()

	case "key":
		if !ev.Pressed {
			return nil
		}
		switch ev.Key {
		case "Enter":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 36`).Run()
		case "Backspace":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 51`).Run()
		case "Escape":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 53`).Run()
		case "Tab":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 48`).Run()
		case "ArrowLeft":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 123`).Run()
		case "ArrowRight":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 124`).Run()
		case "ArrowDown":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 125`).Run()
		case "ArrowUp":
			return exec.Command("osascript", "-e", `tell application "System Events" to key code 126`).Run()
		default:
			if len(ev.Key) == 1 {
				esc := strings.ReplaceAll(ev.Key, `\`, `\\`)
				esc = strings.ReplaceAll(esc, `"`, `\"`)
				return exec.Command("osascript", "-e", fmt.Sprintf(`tell application "System Events" to keystroke "%s"`, esc)).Run()
			}
		}
	}
	return nil
}
