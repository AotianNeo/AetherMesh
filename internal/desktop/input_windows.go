//go:build windows && !router

package desktop

import (
	"math"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"aethermesh/internal/protocol"
)

var (
	procSendInput    = modUser32.NewProc("SendInput")
	procGetCursorPos = modUser32.NewProc("GetCursorPos")
)

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseEventMove     = 0x0001
	mouseEventLeftDown = 0x0002
	mouseEventLeftUp   = 0x0004
	mouseEventRightDn  = 0x0008
	mouseEventRightUp  = 0x0010
	mouseEventMidDown  = 0x0020
	mouseEventMidUp    = 0x0040
	mouseEventWheel    = 0x0800
	mouseEventHWheel   = 0x1000
	mouseEventAbsolute = 0x8000

	keyEventKeyUp   = 0x0002
	keyEventUnicode = 0x0004
)

type mouseInput struct {
	Dx          int32
	Dy          int32
	MouseData   uint32
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
}

type keybdInput struct {
	WVk         uint16
	WScan       uint16
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
}

// On 64-bit Windows sizeof(INPUT) == 40: 4B Type + 4B align + 32B union.
type winInput struct {
	Type uint32
	_    uint32
	mi   mouseInput
}

type winKeyInput struct {
	Type uint32
	_    uint32
	ki   keybdInput
	_    [8]byte // pad 24B keybdInput to 32B union size
}

var winInputState = struct {
	mu          sync.Mutex
	heldButtons uint32
	heldVKeys   map[uint16]bool
	lastWasRel  bool
}{
	heldVKeys: make(map[uint16]bool),
}

func winButtonFlags(button int, down bool) uint32 {
	if down {
		switch button {
		case 1:
			return mouseEventMidDown
		case 2:
			return mouseEventRightDn
		default:
			return mouseEventLeftDown
		}
	}
	switch button {
	case 1:
		return mouseEventMidUp
	case 2:
		return mouseEventRightUp
	default:
		return mouseEventLeftUp
	}
}

func sendWinKey(vk uint16, scan uint16, flags uint32) {
	in := winKeyInput{
		Type: inputKeyboard,
		ki: keybdInput{
			WVk:     vk,
			WScan:   scan,
			DwFlags: flags,
		},
	}
	procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
}

func sendWinText(text string) {
	for _, r := range text {
		if r == '\r' {
			continue
		}
		if r == '\n' {
			sendWinKey(0x0D, 0, 0)
			sendWinKey(0x0D, 0, keyEventKeyUp)
			continue
		}
		if r == '\t' {
			sendWinKey(0x09, 0, 0)
			sendWinKey(0x09, 0, keyEventKeyUp)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			sendWinKey(0, u, keyEventUnicode)
			sendWinKey(0, u, keyEventUnicode|keyEventKeyUp)
		}
	}
}

func winModVK(m string) uint16 {
	switch normalizeModifierName(m) {
	case "shift":
		return 0x10
	case "ctrl":
		return 0x11
	case "alt":
		return 0x12
	case "meta":
		return 0x5B
	default:
		return 0
	}
}

func injectPlatformInput(ev protocol.DesktopInputEvent) error {
	absX := int32(math.Round(ev.X * 65535))
	absY := int32(math.Round(ev.Y * 65535))

	switch ev.Kind {
	case "move":
		winInputState.mu.Lock()
		winInputState.lastWasRel = false
		winInputState.mu.Unlock()
		return sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute)

	case "rel_move":
		winInputState.mu.Lock()
		winInputState.lastWasRel = true
		winInputState.mu.Unlock()
		wRet, _, _ := procGetSystemMetrics.Call(smCxScreen)
		hRet, _, _ := procGetSystemMetrics.Call(smCyScreen)
		w, h := float64(wRet), float64(hRet)
		if w > 1 && h > 1 {
			var pt winPoint
			if r, _, _ := procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt))); r != 0 {
				nx := float64(pt.X) + ev.DX*w
				ny := float64(pt.Y) + ev.DY*h
				if nx < 0 {
					nx = 0
				} else if nx > w-1 {
					nx = w - 1
				}
				if ny < 0 {
					ny = 0
				} else if ny > h-1 {
					ny = h - 1
				}
				return sendMouse(int32(math.Round(nx*65535/(w-1))), int32(math.Round(ny*65535/(h-1))), 0, mouseEventMove|mouseEventAbsolute)
			}
		}
		return sendMouse(int32(math.Round(ev.DX*1920)), int32(math.Round(ev.DY*1080)), 0, mouseEventMove)

	case "down":
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		winInputState.mu.Lock()
		hasXY := (ev.X != 0 || ev.Y != 0) || !winInputState.lastWasRel
		winInputState.heldButtons |= 1 << uint(bIdx)
		winInputState.mu.Unlock()
		flag := winButtonFlags(bIdx, true)
		if !hasXY {
			return sendMouse(0, 0, 0, flag)
		}
		return sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|flag)

	case "up":
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		winInputState.mu.Lock()
		hasXY := (ev.X != 0 || ev.Y != 0) || !winInputState.lastWasRel
		winInputState.heldButtons &^= 1 << uint(bIdx)
		winInputState.mu.Unlock()
		flag := winButtonFlags(bIdx, false)
		if !hasXY {
			return sendMouse(0, 0, 0, flag)
		}
		return sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|flag)

	case "dblclick":
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		winInputState.mu.Lock()
		hasXY := (ev.X != 0 || ev.Y != 0) || !winInputState.lastWasRel
		winInputState.heldButtons &^= 1 << uint(bIdx)
		winInputState.mu.Unlock()
		dn := winButtonFlags(bIdx, true)
		up := winButtonFlags(bIdx, false)
		if hasXY {
			_ = sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|dn)
			_ = sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|up)
			_ = sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|dn)
			return sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|up)
		}
		_ = sendMouse(0, 0, 0, dn)
		_ = sendMouse(0, 0, 0, up)
		_ = sendMouse(0, 0, 0, dn)
		return sendMouse(0, 0, 0, up)

	case "wheel":
		if ev.DeltaY != 0 {
			delta := int32(-ev.DeltaY)
			if ev.X != 0 || ev.Y != 0 {
				_ = sendMouse(absX, absY, uint32(delta), mouseEventMove|mouseEventAbsolute|mouseEventWheel)
			} else {
				_ = sendMouse(0, 0, uint32(delta), mouseEventWheel)
			}
		}
		if ev.DeltaX != 0 {
			delta := int32(ev.DeltaX)
			if ev.X != 0 || ev.Y != 0 {
				_ = sendMouse(absX, absY, uint32(delta), mouseEventMove|mouseEventAbsolute|mouseEventHWheel)
			} else {
				_ = sendMouse(0, 0, uint32(delta), mouseEventHWheel)
			}
		}
		return nil

	case "key":
		vk, ok := jsKeyToVK(ev.Key, ev.Code)
		if !ok {
			if ev.Pressed && ev.Key != "" {
				sendWinText(ev.Key)
			}
			return nil
		}
		if len(ev.Modifiers) > 0 && ev.Pressed {
			var modVKs []uint16
			for _, m := range ev.Modifiers {
				if mv := winModVK(m); mv != 0 {
					modVKs = append(modVKs, mv)
					sendWinKey(mv, 0, 0)
				}
			}
			sendWinKey(vk, 0, 0)
			sendWinKey(vk, 0, keyEventKeyUp)
			for i := len(modVKs) - 1; i >= 0; i-- {
				sendWinKey(modVKs[i], 0, keyEventKeyUp)
			}
			return nil
		}
		winInputState.mu.Lock()
		if ev.Pressed {
			winInputState.heldVKeys[vk] = true
		} else {
			delete(winInputState.heldVKeys, vk)
		}
		winInputState.mu.Unlock()
		var flags uint32
		if !ev.Pressed {
			flags = keyEventKeyUp
		}
		sendWinKey(vk, 0, flags)

	case "text":
		if ev.Text != "" {
			sendWinText(ev.Text)
		}

	case "combo":
		mods, key := parseCombo(ev.Combo)
		var modVKs []uint16
		for _, m := range mods {
			if mv := winModVK(m); mv != 0 {
				modVKs = append(modVKs, mv)
				sendWinKey(mv, 0, 0)
			}
		}
		if key != "" {
			if vk, ok := jsKeyToVK(key, ""); ok {
				sendWinKey(vk, 0, 0)
				sendWinKey(vk, 0, keyEventKeyUp)
			}
		}
		for i := len(modVKs) - 1; i >= 0; i-- {
			sendWinKey(modVKs[i], 0, keyEventKeyUp)
		}

	case "release_all":
		winInputState.mu.Lock()
		btns := winInputState.heldButtons
		winInputState.heldButtons = 0
		vks := make([]uint16, 0, len(winInputState.heldVKeys))
		for vk := range winInputState.heldVKeys {
			vks = append(vks, vk)
		}
		winInputState.heldVKeys = make(map[uint16]bool)
		winInputState.mu.Unlock()

		for b := 0; b <= 2; b++ {
			if btns&(1<<uint(b)) != 0 {
				_ = sendMouse(0, 0, 0, winButtonFlags(b, false))
			}
		}
		for _, vk := range vks {
			sendWinKey(vk, 0, keyEventKeyUp)
		}
		for _, mv := range []uint16{0x10, 0x11, 0x12, 0x5B, 0x5C} {
			sendWinKey(mv, 0, keyEventKeyUp)
		}
	}
	return nil
}

func sendMouse(dx, dy int32, data, flags uint32) error {
	in := winInput{
		Type: inputMouse,
		mi: mouseInput{
			Dx:        dx,
			Dy:        dy,
			MouseData: data,
			DwFlags:   flags,
		},
	}
	procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
	return nil
}

func jsKeyToVK(k, code string) (uint16, bool) {
	if code != "" {
		if strings.HasPrefix(code, "Key") && len(code) == 4 {
			c := strings.ToUpper(code[3:])[0]
			if c >= 'A' && c <= 'Z' {
				return uint16(c), true
			}
		}
		if strings.HasPrefix(code, "Digit") && len(code) == 6 {
			c := code[5]
			if c >= '0' && c <= '9' {
				return uint16(c), true
			}
		}
		switch code {
		case "Enter", "NumpadEnter":
			return 0x0D, true
		case "Backspace":
			return 0x08, true
		case "Tab":
			return 0x09, true
		case "Escape":
			return 0x1B, true
		case "Space":
			return 0x20, true
		case "ShiftLeft", "ShiftRight":
			return 0x10, true
		case "ControlLeft", "ControlRight":
			return 0x11, true
		case "AltLeft", "AltRight":
			return 0x12, true
		case "MetaLeft", "OSLeft":
			return 0x5B, true
		case "MetaRight", "OSRight":
			return 0x5C, true
		case "ArrowLeft":
			return 0x25, true
		case "ArrowUp":
			return 0x26, true
		case "ArrowRight":
			return 0x27, true
		case "ArrowDown":
			return 0x28, true
		case "Delete":
			return 0x2E, true
		case "Insert":
			return 0x2D, true
		case "Home":
			return 0x24, true
		case "End":
			return 0x23, true
		case "PageUp":
			return 0x21, true
		case "PageDown":
			return 0x22, true
		case "CapsLock":
			return 0x14, true
		case "Minus":
			return 0xBD, true
		case "Equal":
			return 0xBB, true
		case "BracketLeft":
			return 0xDB, true
		case "BracketRight":
			return 0xDD, true
		case "Backslash":
			return 0xDC, true
		case "Semicolon":
			return 0xBA, true
		case "Quote":
			return 0xDE, true
		case "Comma":
			return 0xBC, true
		case "Period":
			return 0xBE, true
		case "Slash":
			return 0xBF, true
		case "Backquote":
			return 0xC0, true
		}
	}
	if len(k) == 1 {
		c := strings.ToUpper(k)[0]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			return uint16(c), true
		}
	}
	if len(k) == 2 && (k[0] == 'f' || k[0] == 'F') && k[1] >= '1' && k[1] <= '9' {
		return uint16(0x70 + (k[1] - '1')), true
	}
	if len(k) == 3 && (k[0] == 'f' || k[0] == 'F') && k[1] == '1' && k[2] >= '0' && k[2] <= '2' {
		return uint16(0x79 + (k[2] - '0')), true
	}
	switch strings.ToLower(k) {
	case "enter", "return":
		return 0x0D, true
	case "backspace":
		return 0x08, true
	case "tab":
		return 0x09, true
	case "escape", "esc":
		return 0x1B, true
	case " ", "space":
		return 0x20, true
	case "shift":
		return 0x10, true
	case "control", "ctrl":
		return 0x11, true
	case "alt", "option", "opt":
		return 0x12, true
	case "meta", "command", "cmd", "win":
		return 0x5B, true
	case "arrowleft", "left":
		return 0x25, true
	case "arrowup", "up":
		return 0x26, true
	case "arrowright", "right":
		return 0x27, true
	case "arrowdown", "down":
		return 0x28, true
	case "delete", "del":
		return 0x2E, true
	case "insert":
		return 0x2D, true
	case "home":
		return 0x24, true
	case "end":
		return 0x23, true
	case "pageup":
		return 0x21, true
	case "pagedown":
		return 0x22, true
	case "capslock":
		return 0x14, true
	case "-":
		return 0xBD, true
	case "=":
		return 0xBB, true
	case "[":
		return 0xDB, true
	case "]":
		return 0xDD, true
	case "\\":
		return 0xDC, true
	case ";":
		return 0xBA, true
	case "'":
		return 0xDE, true
	case ",":
		return 0xBC, true
	case ".":
		return 0xBE, true
	case "/":
		return 0xBF, true
	case "`":
		return 0xC0, true
	}
	return 0, false
}
