//go:build windows && !router

package desktop

import (
	"math"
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
	ev.X = clampCoord(ev.X)
	ev.Y = clampCoord(ev.Y)
	ev.DX = clampDelta(ev.DX)
	ev.DY = clampDelta(ev.DY)
	ev.DeltaX = clampWheelDelta(ev.DeltaX)
	ev.DeltaY = clampWheelDelta(ev.DeltaY)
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
		hasShiftMod := false
		for _, m := range mods {
			if mv := winModVK(m); mv != 0 {
				if mv == 0x10 {
					hasShiftMod = true
				}
				modVKs = append(modVKs, mv)
				sendWinKey(mv, 0, 0)
			}
		}
		if key != "" {
			if vk, needsShift, ok := winResolveKey(key, ""); ok {
				if needsShift && !hasShiftMod {
					modVKs = append(modVKs, 0x10)
					sendWinKey(0x10, 0, 0)
				}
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
