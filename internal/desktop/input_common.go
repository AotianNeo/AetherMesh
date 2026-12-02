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
