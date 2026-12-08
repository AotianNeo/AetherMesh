//go:build linux && !router && !android

package desktop

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"aethermesh/internal/protocol"
)

var linuxInputState = struct {
	mu          sync.Mutex
	heldButtons uint32
	heldKeys    map[string]bool
	lastWasRel  bool
}{
	heldKeys: make(map[string]bool),
}

func linuxMouseBtn(button int) string {
	switch button {
	case 1:
		return "2"
	case 2:
		return "3"
	default:
		return "1"
	}
}

func linuxGeometry() (int, int, error) {
	out, err := exec.Command("xdotool", "getdisplaygeometry").Output()
	if err != nil {
		return 0, 0, err
	}
	parts := strings.Fields(string(out))
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("unexpected geometry: %s", string(out))
	}
	w, _ := strconv.Atoi(parts[0])
	h, _ := strconv.Atoi(parts[1])
	if w <= 0 || h <= 0 {
		return 0, 0, fmt.Errorf("invalid display geometry %dx%d", w, h)
	}
	return w, h, nil
}

func linuxScrollCount(delta int) int {
	if delta < 0 {
		delta = -delta
	}
	n := delta / 40
	if n < 1 {
		n = 1
	}
	if n > 10 {
		n = 10
	}
	return n
}

func linuxModToX11(m string) string {
	switch normalizeModifierName(m) {
	case "ctrl":
		return "Control_L"
	case "alt":
		return "Alt_L"
	case "shift":
		return "Shift_L"
	case "meta":
		return "Super_L"
	default:
		return ""
	}
}

func linuxModToComboPrefix(m string) string {
	switch normalizeModifierName(m) {
	case "ctrl":
		return "ctrl"
	case "alt":
		return "alt"
	case "shift":
		return "shift"
	case "meta":
		return "super"
	default:
		return ""
	}
}

var linuxCodeToKeysym = map[string]string{
	"Space": "space", "Enter": "Return", "NumpadEnter": "KP_Enter",
	"Tab": "Tab", "Backspace": "BackSpace", "Escape": "Escape",
	"Delete": "Delete", "Insert": "Insert", "Home": "Home", "End": "End",
	"PageUp": "Page_Up", "PageDown": "Page_Down",
	"ArrowLeft": "Left", "ArrowRight": "Right", "ArrowUp": "Up", "ArrowDown": "Down",
	"ShiftLeft": "Shift_L", "ShiftRight": "Shift_R",
	"ControlLeft": "Control_L", "ControlRight": "Control_R",
	"AltLeft": "Alt_L", "AltRight": "Alt_R",
	"MetaLeft": "Super_L", "MetaRight": "Super_R",
	"OSLeft": "Super_L", "OSRight": "Super_R",
	"CapsLock": "Caps_Lock",
	"Minus":    "minus", "Equal": "equal", "BracketLeft": "bracketleft",
	"BracketRight": "bracketright", "Backslash": "backslash",
	"Semicolon": "semicolon", "Quote": "apostrophe", "Comma": "comma",
	"Period": "period", "Slash": "slash", "Backquote": "grave",
}

func linuxKeysym(key, code string) string {
	if code != "" {
		if ks, ok := linuxCodeToKeysym[code]; ok {
			return ks
		}
		if strings.HasPrefix(code, "Key") && len(code) == 4 {
			return strings.ToLower(code[3:])
		}
		if strings.HasPrefix(code, "Digit") && len(code) == 6 {
			return code[5:]
		}
		if strings.HasPrefix(code, "F") && len(code) <= 3 {
			return code
		}
	}
	switch strings.ToLower(key) {
	case "enter", "return":
		return "Return"
	case "backspace":
		return "BackSpace"
	case "escape", "esc":
		return "Escape"
	case "tab":
		return "Tab"
	case " ", "space":
		return "space"
	case "delete", "del":
		return "Delete"
	case "insert":
		return "Insert"
	case "home":
		return "Home"
	case "end":
		return "End"
	case "pageup":
		return "Page_Up"
	case "pagedown":
		return "Page_Down"
	case "arrowleft", "left":
		return "Left"
	case "arrowright", "right":
		return "Right"
	case "arrowup", "up":
		return "Up"
	case "arrowdown", "down":
		return "Down"
	case "shift":
		return "Shift_L"
	case "control", "ctrl":
		return "Control_L"
	case "alt", "option", "opt":
		return "Alt_L"
	case "meta", "super", "command", "cmd", "win":
		return "Super_L"
	case "capslock":
		return "Caps_Lock"
	case "-":
		return "minus"
	case "=":
		return "equal"
	case "[":
		return "bracketleft"
	case "]":
		return "bracketright"
	case "\\":
		return "backslash"
	case ";":
		return "semicolon"
	case "'":
		return "apostrophe"
	case ",":
		return "comma"
	case ".":
		return "period"
	case "/":
		return "slash"
	case "`":
		return "grave"
	}
	if len(key) == 2 && (key[0] == 'f' || key[0] == 'F') && key[1] >= '1' && key[1] <= '9' {
		return "F" + key[1:]
	}
	if len(key) == 3 && (key[0] == 'f' || key[0] == 'F') && key[1] == '1' && key[2] >= '0' && key[2] <= '2' {
		return "F" + key[1:]
	}
	return key
}

func injectLinuxText(text string) error {
	if text == "" {
		return nil
	}
	if _, err := exec.LookPath("xdotool"); err == nil {
		cmd := exec.Command("xdotool", "type", "--clearmodifiers", "--delay", "1", "--file", "-")
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		if _, err := exec.LookPath("wtype"); err == nil {
			cmd := exec.Command("wtype", "-")
			cmd.Stdin = strings.NewReader(text)
			return cmd.Run()
		}
	}
	return nil
}

func injectPlatformInput(ev protocol.DesktopInputEvent) error {
	if ev.Kind == "text" {
		return injectLinuxText(ev.Text)
	}
	if _, err := exec.LookPath("xdotool"); err != nil {
		return nil
	}

	switch ev.Kind {
	case "move":
		w, h, err := linuxGeometry()
		if err != nil {
			return err
		}
		x := int(math.Round(ev.X * float64(w)))
		y := int(math.Round(ev.Y * float64(h)))
		linuxInputState.mu.Lock()
		linuxInputState.lastWasRel = false
		linuxInputState.mu.Unlock()
		return exec.Command("xdotool", "mousemove", strconv.Itoa(x), strconv.Itoa(y)).Run()

	case "rel_move":
		w, h, err := linuxGeometry()
		if err != nil {
			return err
		}
		dx := int(math.Round(ev.DX * float64(w)))
		dy := int(math.Round(ev.DY * float64(h)))
		linuxInputState.mu.Lock()
		linuxInputState.lastWasRel = true
		linuxInputState.mu.Unlock()
		return exec.Command("xdotool", "mousemove_relative", "--", strconv.Itoa(dx), strconv.Itoa(dy)).Run()

	case "down":
		btn := linuxMouseBtn(ev.Button)
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		linuxInputState.mu.Lock()
		hasXY := (ev.X != 0 || ev.Y != 0) || !linuxInputState.lastWasRel
		linuxInputState.heldButtons |= 1 << uint(bIdx)
		linuxInputState.mu.Unlock()
		if !hasXY {
			return exec.Command("xdotool", "mousedown", btn).Run()
		}
		w, h, err := linuxGeometry()
		if err != nil {
			return err
		}
		x := int(math.Round(ev.X * float64(w)))
		y := int(math.Round(ev.Y * float64(h)))
		return exec.Command("xdotool", "mousemove", strconv.Itoa(x), strconv.Itoa(y), "mousedown", btn).Run()

	case "up":
		btn := linuxMouseBtn(ev.Button)
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		linuxInputState.mu.Lock()
		hasXY := (ev.X != 0 || ev.Y != 0) || !linuxInputState.lastWasRel
		linuxInputState.heldButtons &^= 1 << uint(bIdx)
		linuxInputState.mu.Unlock()
		if !hasXY {
			return exec.Command("xdotool", "mouseup", btn).Run()
		}
		w, h, err := linuxGeometry()
		if err != nil {
			return err
		}
		x := int(math.Round(ev.X * float64(w)))
		y := int(math.Round(ev.Y * float64(h)))
		return exec.Command("xdotool", "mousemove", strconv.Itoa(x), strconv.Itoa(y), "mouseup", btn).Run()

	case "dblclick":
		btn := linuxMouseBtn(ev.Button)
		linuxInputState.mu.Lock()
		hasXY := (ev.X != 0 || ev.Y != 0) || !linuxInputState.lastWasRel
		linuxInputState.mu.Unlock()
		if !hasXY {
			return exec.Command("xdotool", "click", "--repeat", "2", "--delay", "40", btn).Run()
		}
		w, h, err := linuxGeometry()
		if err != nil {
			return err
		}
		x := int(math.Round(ev.X * float64(w)))
		y := int(math.Round(ev.Y * float64(h)))
		return exec.Command("xdotool", "mousemove", strconv.Itoa(x), strconv.Itoa(y), "click", "--repeat", "2", "--delay", "40", btn).Run()

	case "wheel":
		if ev.DeltaY > 0 {
			n := linuxScrollCount(ev.DeltaY)
			if err := exec.Command("xdotool", "click", "--repeat", strconv.Itoa(n), "--delay", "5", "5").Run(); err != nil {
				return err
			}
		} else if ev.DeltaY < 0 {
			n := linuxScrollCount(ev.DeltaY)
			if err := exec.Command("xdotool", "click", "--repeat", strconv.Itoa(n), "--delay", "5", "4").Run(); err != nil {
				return err
			}
		}
		if ev.DeltaX > 0 {
			n := linuxScrollCount(ev.DeltaX)
			if err := exec.Command("xdotool", "click", "--repeat", strconv.Itoa(n), "--delay", "5", "7").Run(); err != nil {
				return err
			}
		} else if ev.DeltaX < 0 {
			n := linuxScrollCount(ev.DeltaX)
			if err := exec.Command("xdotool", "click", "--repeat", strconv.Itoa(n), "--delay", "5", "6").Run(); err != nil {
				return err
			}
		}
		return nil

	case "key":
		ks := linuxKeysym(ev.Key, ev.Code)
		if ks == "" {
			return nil
		}
		if len(ev.Modifiers) > 0 && ev.Pressed {
			parts := make([]string, 0, len(ev.Modifiers)+1)
			for _, m := range ev.Modifiers {
				if mp := linuxModToComboPrefix(m); mp != "" {
					parts = append(parts, mp)
				}
			}
			parts = append(parts, ks)
			return exec.Command("xdotool", "key", "--clearmodifiers", strings.Join(parts, "+")).Run()
		}
		linuxInputState.mu.Lock()
		if ev.Pressed {
			linuxInputState.heldKeys[ks] = true
		} else {
			delete(linuxInputState.heldKeys, ks)
		}
		linuxInputState.mu.Unlock()
		if ev.Pressed {
			return exec.Command("xdotool", "keydown", ks).Run()
		}
		return exec.Command("xdotool", "keyup", ks).Run()

	case "combo":
		mods, key := parseCombo(ev.Combo)
		parts := make([]string, 0, len(mods)+1)
		for _, m := range mods {
			if mp := linuxModToComboPrefix(m); mp != "" {
				parts = append(parts, mp)
			}
		}
		if key != "" {
			if ks := linuxKeysym(key, ""); ks != "" {
				parts = append(parts, ks)
			}
		}
		if len(parts) == 0 {
			return nil
		}
		return exec.Command("xdotool", "key", "--clearmodifiers", strings.Join(parts, "+")).Run()

	case "release_all":
		linuxInputState.mu.Lock()
		btns := linuxInputState.heldButtons
		linuxInputState.heldButtons = 0
		keys := make([]string, 0, len(linuxInputState.heldKeys))
		for k := range linuxInputState.heldKeys {
			keys = append(keys, k)
		}
		linuxInputState.heldKeys = make(map[string]bool)
		linuxInputState.mu.Unlock()

		for b := 0; b <= 2; b++ {
			if btns&(1<<uint(b)) != 0 {
				_ = exec.Command("xdotool", "mouseup", linuxMouseBtn(b)).Run()
			}
		}
		for _, k := range keys {
			_ = exec.Command("xdotool", "keyup", k).Run()
		}
		for _, m := range []string{"Control_L", "Control_R", "Alt_L", "Alt_R", "Shift_L", "Shift_R", "Super_L", "Super_R"} {
			_ = exec.Command("xdotool", "keyup", m).Run()
		}
		return nil
	}
	return nil
}
