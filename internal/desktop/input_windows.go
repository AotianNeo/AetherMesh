//go:build windows && !router && !cloudflare

package desktop

import (
	"math"
	"strings"
	"unsafe"

	"aethermesh/internal/protocol"
)

var procSendInput = modUser32.NewProc("SendInput")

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
	mouseEventAbsolute = 0x8000

	keyEventKeyUp = 0x0002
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

type winInput struct {
	Type uint32
	_    uint32 // padding on 64-bit Windows
	mi   mouseInput
	_    [8]byte // union size alignment (40 bytes total)
}

type winKeyInput struct {
	Type uint32
	_    uint32
	ki   keybdInput
	_    [16]byte // union size alignment (40 bytes total)
}

func injectPlatformInput(ev protocol.DesktopInputEvent) error {
	absX := int32(math.Round(ev.X * 65535))
	absY := int32(math.Round(ev.Y * 65535))

	switch ev.Kind {
	case "move":
		return sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute)
	case "down":
		flag := uint32(mouseEventLeftDown)
		if ev.Button == 1 {
			flag = mouseEventMidDown
		} else if ev.Button == 2 {
			flag = mouseEventRightDn
		}
		return sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|flag)
	case "up":
		flag := uint32(mouseEventLeftUp)
		if ev.Button == 1 {
			flag = mouseEventMidUp
		} else if ev.Button == 2 {
			flag = mouseEventRightUp
		}
		return sendMouse(absX, absY, 0, mouseEventMove|mouseEventAbsolute|flag)
	case "wheel":
		delta := int32(-ev.DeltaY)
		if delta == 0 {
			return nil
		}
		return sendMouse(absX, absY, uint32(delta), mouseEventMove|mouseEventAbsolute|mouseEventWheel)
	case "key":
		vk, ok := jsKeyToVK(ev.Key)
		if !ok {
			return nil
		}
		var flags uint32
		if !ev.Pressed {
			flags = keyEventKeyUp
		}
		in := winKeyInput{
			Type: inputKeyboard,
			ki: keybdInput{
				WVk:     vk,
				DwFlags: flags,
			},
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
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

func jsKeyToVK(k string) (uint16, bool) {
	if len(k) == 1 {
		c := strings.ToUpper(k)[0]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			return uint16(c), true
		}
	}
	switch k {
	case "Enter":
		return 0x0D, true
	case "Backspace":
		return 0x08, true
	case "Tab":
		return 0x09, true
	case "Escape":
		return 0x1B, true
	case " ":
		return 0x20, true
	case "Shift":
		return 0x10, true
	case "Control":
		return 0x11, true
	case "Alt":
		return 0x12, true
	case "Meta":
		return 0x5B, true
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
	case "Home":
		return 0x24, true
	case "End":
		return 0x23, true
	case "PageUp":
		return 0x21, true
	case "PageDown":
		return 0x22, true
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
