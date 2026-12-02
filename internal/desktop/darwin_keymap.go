//go:build darwin && !router && !ios

package desktop

import "strings"

const (
	cgFlagAlphaShift uint64 = 0x00010000
	cgFlagShift      uint64 = 0x00020000
	cgFlagControl    uint64 = 0x00040000
	cgFlagAlternate  uint64 = 0x00080000
	cgFlagCommand    uint64 = 0x00100000
	cgFlagAllMods           = cgFlagShift | cgFlagControl | cgFlagAlternate | cgFlagCommand
)

var darwinCodeTable = map[string]uint16{
	"KeyA": 0x00, "KeyS": 0x01, "KeyD": 0x02, "KeyF": 0x03,
	"KeyH": 0x04, "KeyG": 0x05, "KeyZ": 0x06, "KeyX": 0x07,
	"KeyC": 0x08, "KeyV": 0x09, "KeyB": 0x0B, "KeyQ": 0x0C,
	"KeyW": 0x0D, "KeyE": 0x0E, "KeyR": 0x0F, "KeyY": 0x10,
	"KeyT": 0x11, "Digit1": 0x12, "Digit2": 0x13, "Digit3": 0x14,
	"Digit4": 0x15, "Digit6": 0x16, "Digit5": 0x17, "Equal": 0x18,
	"Digit9": 0x19, "Digit7": 0x1A, "Minus": 0x1B, "Digit8": 0x1C,
	"Digit0": 0x1D, "BracketRight": 0x1E, "KeyO": 0x1F, "KeyU": 0x20,
	"BracketLeft": 0x21, "KeyI": 0x22, "KeyP": 0x23, "Enter": 0x24,
	"KeyL": 0x25, "KeyJ": 0x26, "Quote": 0x27, "KeyK": 0x28,
	"Semicolon": 0x29, "Backslash": 0x2A, "Comma": 0x2B, "Slash": 0x2C,
	"KeyN": 0x2D, "KeyM": 0x2E, "Period": 0x2F, "Tab": 0x30,
	"Space": 0x31, "Backquote": 0x32, "Backspace": 0x33, "Escape": 0x35,
	"MetaRight": 0x36, "OSRight": 0x36, "MetaLeft": 0x37, "OSLeft": 0x37,
	"ShiftLeft": 0x38, "CapsLock": 0x39, "AltLeft": 0x3A, "ControlLeft": 0x3B,
	"ShiftRight": 0x3C, "AltRight": 0x3D, "ControlRight": 0x3E,
	"NumpadEnter": 0x4C,
	"F1":          0x7A, "F2": 0x78, "F3": 0x63, "F4": 0x76,
	"F5":          0x60, "F6": 0x61, "F7": 0x62, "F8": 0x64,
	"F9":          0x65, "F10": 0x6D, "F11": 0x67, "F12": 0x6F,
	"Home":        0x73, "PageUp": 0x74, "Delete": 0x75, "End": 0x77,
	"PageDown":    0x79, "ArrowLeft": 0x7B, "ArrowRight": 0x7C,
	"ArrowDown":   0x7D, "ArrowUp": 0x7E,
}

type darwinShiftedKey struct {
	code  uint16
	shift bool
}

var darwinLogicalKeyTable = map[string]darwinShiftedKey{
	"a": {0x00, false}, "b": {0x0B, false}, "c": {0x08, false}, "d": {0x02, false},
	"e": {0x0E, false}, "f": {0x03, false}, "g": {0x05, false}, "h": {0x04, false},
	"i": {0x22, false}, "j": {0x26, false}, "k": {0x28, false}, "l": {0x25, false},
	"m": {0x2E, false}, "n": {0x2D, false}, "o": {0x1F, false}, "p": {0x23, false},
	"q": {0x0C, false}, "r": {0x0F, false}, "s": {0x01, false}, "t": {0x11, false},
	"u": {0x20, false}, "v": {0x09, false}, "w": {0x0D, false}, "x": {0x07, false},
	"y": {0x10, false}, "z": {0x06, false},
	"0": {0x1D, false}, "1": {0x12, false}, "2": {0x13, false}, "3": {0x14, false},
	"4": {0x15, false}, "5": {0x17, false}, "6": {0x16, false}, "7": {0x1A, false},
	"8": {0x1C, false}, "9": {0x19, false},
	"-": {0x1B, false}, "=": {0x18, false}, "[": {0x21, false}, "]": {0x1E, false},
	"\\": {0x2A, false}, ";": {0x29, false}, "'": {0x27, false}, ",": {0x2B, false},
	".": {0x2F, false}, "/": {0x2C, false}, "`": {0x32, false}, " ": {0x31, false},
	"!": {0x12, true}, "@": {0x13, true}, "#": {0x14, true}, "$": {0x15, true},
	"%": {0x17, true}, "^": {0x16, true}, "&": {0x1A, true}, "*": {0x1C, true},
	"(": {0x19, true}, ")": {0x1D, true}, "_": {0x1B, true}, "+": {0x18, true},
	"{": {0x21, true}, "}": {0x1E, true}, "|": {0x2A, true}, ":": {0x29, true},
	"\"": {0x27, true}, "<": {0x2B, true}, ">": {0x2F, true}, "?": {0x2C, true},
	"~":     {0x32, true},
	"enter": {0x24, false}, "return": {0x24, false},
	"tab": {0x30, false}, "space": {0x31, false}, "spacebar": {0x31, false},
	"backspace": {0x33, false}, "escape": {0x35, false}, "esc": {0x35, false},
	"delete": {0x75, false}, "del": {0x75, false},
	"home": {0x73, false}, "end": {0x77, false},
	"pageup": {0x74, false}, "pagedown": {0x79, false},
	"arrowleft": {0x7B, false}, "arrowright": {0x7C, false},
	"arrowdown": {0x7D, false}, "arrowup": {0x7E, false},
	"left": {0x7B, false}, "right": {0x7C, false}, "down": {0x7D, false}, "up": {0x7E, false},
	"capslock": {0x39, false},
	"shift":    {0x38, false}, "control": {0x3B, false}, "ctrl": {0x3B, false},
	"alt": {0x3A, false}, "option": {0x3A, false}, "opt": {0x3A, false},
	"meta": {0x37, false}, "command": {0x37, false}, "cmd": {0x37, false},
	"super": {0x37, false}, "win": {0x37, false},
	"f1": {0x7A, false}, "f2": {0x78, false}, "f3": {0x63, false}, "f4": {0x76, false},
	"f5": {0x60, false}, "f6": {0x61, false}, "f7": {0x62, false}, "f8": {0x64, false},
	"f9": {0x65, false}, "f10": {0x6D, false}, "f11": {0x67, false}, "f12": {0x6F, false},
}

func darwinResolveKey(key, code string) (vk uint16, needsShift bool, ok bool) {
	if code != "" {
		if c, exists := darwinCodeTable[code]; exists {
			return c, false, true
		}
	}
	if key == "" {
		return 0, false, false
	}
	if len(key) == 1 && key[0] >= 'A' && key[0] <= 'Z' {
		if info, exists := darwinLogicalKeyTable[strings.ToLower(key)]; exists {
			return info.code, code == "", true
		}
	}
	if info, exists := darwinLogicalKeyTable[strings.ToLower(key)]; exists {
		return info.code, info.shift, true
	}
	return 0, false, false
}

func darwinModifierKeyAndFlag(mod string) (vk uint16, flag uint64, ok bool) {
	switch normalizeModifierName(mod) {
	case "meta":
		return 0x37, cgFlagCommand, true
	case "ctrl":
		return 0x3B, cgFlagControl, true
	case "alt":
		return 0x3A, cgFlagAlternate, true
	case "shift":
		return 0x38, cgFlagShift, true
	default:
		return 0, 0, false
	}
}

func darwinModifierFlagForKeyCode(vk uint16) uint64 {
	switch vk {
	case 0x37, 0x36:
		return cgFlagCommand
	case 0x3B, 0x3E:
		return cgFlagControl
	case 0x3A, 0x3D:
		return cgFlagAlternate
	case 0x38, 0x3C:
		return cgFlagShift
	case 0x39:
		return cgFlagAlphaShift
	default:
		return 0
	}
}

func darwinFlagsFromSlice(mods []string) uint64 {
	var flags uint64
	for _, m := range mods {
		if _, f, ok := darwinModifierKeyAndFlag(m); ok {
			flags |= f
		}
	}
	return flags
}
