//go:build !router && !ios && !android

package desktop

import "strings"

func normalizeModifierName(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "cmd", "command", "meta", "super", "win", "windows", "gui":
		return "meta"
	case "ctrl", "control":
		return "ctrl"
	case "alt", "opt", "option":
		return "alt"
	case "shift":
		return "shift"
	default:
		return ""
	}
}

func parseCombo(combo string) (mods []string, key string) {
	trimmed := strings.TrimSpace(combo)
	if trimmed == "" {
		return nil, ""
	}
	// Preserve trailing "+" when combo is e.g. "Cmd++" or "Ctrl+Shift++".
	trailingPlus := false
	if strings.HasSuffix(trimmed, "++") {
		trailingPlus = true
		trimmed = strings.TrimSuffix(trimmed, "+")
	}
	parts := strings.Split(trimmed, "+")
	seen := make(map[string]bool, 4)
	for i, raw := range parts {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		isLast := i == len(parts)-1 && !trailingPlus
		if !isLast {
			if mod := normalizeModifierName(tok); mod != "" {
				if !seen[mod] {
					seen[mod] = true
					mods = append(mods, mod)
				}
				continue
			}
		}
		if isLast {
			if mod := normalizeModifierName(tok); mod != "" && len(parts) == 1 {
				return []string{mod}, ""
			}
			key = canonicalKeyToken(tok)
		} else {
			key = canonicalKeyToken(tok)
		}
	}
	if trailingPlus {
		key = "+"
	}
	return mods, key
}

func canonicalKeyToken(tok string) string {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "esc", "escape":
		return "Escape"
	case "ret", "return", "enter":
		return "Enter"
	case "del", "delete":
		return "Delete"
	case "bs", "backspace":
		return "Backspace"
	case "tab":
		return "Tab"
	case "space", "spacebar":
		return " "
	case "up", "arrowup":
		return "ArrowUp"
	case "down", "arrowdown":
		return "ArrowDown"
	case "left", "arrowleft":
		return "ArrowLeft"
	case "right", "arrowright":
		return "ArrowRight"
	case "home":
		return "Home"
	case "end":
		return "End"
	case "pgup", "pageup":
		return "PageUp"
	case "pgdn", "pagedown":
		return "PageDown"
	case "ins", "insert":
		return "Insert"
	case "plus":
		return "+"
	case "minus":
		return "-"
	default:
		if len(tok) == 2 && (tok[0] == 'f' || tok[0] == 'F') && tok[1] >= '1' && tok[1] <= '9' {
			return "F" + tok[1:]
		}
		if len(tok) == 3 && (tok[0] == 'f' || tok[0] == 'F') && tok[1] == '1' && tok[2] >= '0' && tok[2] <= '2' {
			return "F" + tok[1:]
		}
		return tok
	}
}

var winShiftedSymbolTable = map[string]uint16{
	"!": '1', "@": '2', "#": '3', "$": '4', "%": '5',
	"^": '6', "&": '7', "*": '8', "(": '9', ")": '0',
	"_": 0xBD, "+": 0xBB, "{": 0xDB, "}": 0xDD, "|": 0xDC,
	":": 0xBA, "\"": 0xDE, "<": 0xBC, ">": 0xBE, "?": 0xBF,
	"~": 0xC0,
}

func winResolveKey(k, code string) (vk uint16, needsShift bool, ok bool) {
	if code != "" {
		if strings.HasPrefix(code, "Key") && len(code) == 4 {
			c := strings.ToUpper(code[3:])[0]
			if c >= 'A' && c <= 'Z' {
				return uint16(c), false, true
			}
		}
		if strings.HasPrefix(code, "Digit") && len(code) == 6 {
			c := code[5]
			if c >= '0' && c <= '9' {
				return uint16(c), false, true
			}
		}
		switch code {
		case "Enter", "NumpadEnter":
			return 0x0D, false, true
		case "Backspace":
			return 0x08, false, true
		case "Tab":
			return 0x09, false, true
		case "Escape":
			return 0x1B, false, true
		case "Space":
			return 0x20, false, true
		case "ShiftLeft", "ShiftRight":
			return 0x10, false, true
		case "ControlLeft", "ControlRight":
			return 0x11, false, true
		case "AltLeft", "AltRight":
			return 0x12, false, true
		case "MetaLeft", "OSLeft":
			return 0x5B, false, true
		case "MetaRight", "OSRight":
			return 0x5C, false, true
		case "ArrowLeft":
			return 0x25, false, true
		case "ArrowUp":
			return 0x26, false, true
		case "ArrowRight":
			return 0x27, false, true
		case "ArrowDown":
			return 0x28, false, true
		case "Delete":
			return 0x2E, false, true
		case "Insert":
			return 0x2D, false, true
		case "Home":
			return 0x24, false, true
		case "End":
			return 0x23, false, true
		case "PageUp":
			return 0x21, false, true
		case "PageDown":
			return 0x22, false, true
		case "CapsLock":
			return 0x14, false, true
		case "Minus":
			return 0xBD, false, true
		case "Equal":
			return 0xBB, false, true
		case "BracketLeft":
			return 0xDB, false, true
		case "BracketRight":
			return 0xDD, false, true
		case "Backslash":
			return 0xDC, false, true
		case "Semicolon":
			return 0xBA, false, true
		case "Quote":
			return 0xDE, false, true
		case "Comma":
			return 0xBC, false, true
		case "Period":
			return 0xBE, false, true
		case "Slash":
			return 0xBF, false, true
		case "Backquote":
			return 0xC0, false, true
		}
	}
	if len(k) == 1 {
		c := k[0]
		if c >= 'A' && c <= 'Z' {
			return uint16(c), false, true
		}
		if c >= 'a' && c <= 'z' {
			return uint16(c - ('a' - 'A')), false, true
		}
		if c >= '0' && c <= '9' {
			return uint16(c), false, true
		}
		if svk, exists := winShiftedSymbolTable[k]; exists {
			return svk, true, true
		}
	}
	if len(k) == 2 && (k[0] == 'f' || k[0] == 'F') && k[1] >= '1' && k[1] <= '9' {
		return uint16(0x70 + (k[1] - '1')), false, true
	}
	if len(k) == 3 && (k[0] == 'f' || k[0] == 'F') && k[1] == '1' && k[2] >= '0' && k[2] <= '2' {
		return uint16(0x79 + (k[2] - '0')), false, true
	}
	switch strings.ToLower(k) {
	case "enter", "return":
		return 0x0D, false, true
	case "backspace":
		return 0x08, false, true
	case "tab":
		return 0x09, false, true
	case "escape", "esc":
		return 0x1B, false, true
	case " ", "space":
		return 0x20, false, true
	case "shift":
		return 0x10, false, true
	case "control", "ctrl":
		return 0x11, false, true
	case "alt", "option", "opt":
		return 0x12, false, true
	case "meta", "command", "cmd", "win":
		return 0x5B, false, true
	case "arrowleft", "left":
		return 0x25, false, true
	case "arrowup", "up":
		return 0x26, false, true
	case "arrowright", "right":
		return 0x27, false, true
	case "arrowdown", "down":
		return 0x28, false, true
	case "delete", "del":
		return 0x2E, false, true
	case "insert":
		return 0x2D, false, true
	case "home":
		return 0x24, false, true
	case "end":
		return 0x23, false, true
	case "pageup":
		return 0x21, false, true
	case "pagedown":
		return 0x22, false, true
	case "capslock":
		return 0x14, false, true
	case "-":
		return 0xBD, false, true
	case "=":
		return 0xBB, false, true
	case "[":
		return 0xDB, false, true
	case "]":
		return 0xDD, false, true
	case "\\":
		return 0xDC, false, true
	case ";":
		return 0xBA, false, true
	case "'":
		return 0xDE, false, true
	case ",":
		return 0xBC, false, true
	case ".":
		return 0xBE, false, true
	case "/":
		return 0xBF, false, true
	case "`":
		return 0xC0, false, true
	}
	return 0, false, false
}

func jsKeyToVK(k, code string) (uint16, bool) {
	vk, _, ok := winResolveKey(k, code)
	return vk, ok
}
