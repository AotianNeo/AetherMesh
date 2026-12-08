//go:build darwin && cgo && !router && !ios

package desktop

/*
#cgo darwin,!ios LDFLAGS: -framework CoreGraphics -framework CoreFoundation -framework ApplicationServices
#include <CoreGraphics/CoreGraphics.h>
#include <CoreFoundation/CoreFoundation.h>
#include <ApplicationServices/ApplicationServices.h>

static int cgDirectProbe(void) {
	CGDirectDisplayID did = CGMainDisplayID();
	if (did == 0) return 0;
	CGRect b = CGDisplayBounds(did);
	if (b.size.width <= 0 || b.size.height <= 0) return 0;
	if (!CGPreflightPostEventAccess()) return 0;
	if (!AXIsProcessTrusted()) return 0;
	CGEventRef cur = CGEventCreate(NULL);
	if (!cur) return 0;
	CFRelease(cur);
	return 1;
}

static int cgMainBounds(double *ox, double *oy, double *w, double *h) {
	CGDirectDisplayID did = CGMainDisplayID();
	CGRect b = CGDisplayBounds(did);
	if (b.size.width <= 0 || b.size.height <= 0) return 0;
	*ox = b.origin.x;
	*oy = b.origin.y;
	*w = b.size.width;
	*h = b.size.height;
	return 1;
}

static int cgCursorLocation(double *x, double *y) {
	CGEventRef cur = CGEventCreate(NULL);
	if (!cur) return 0;
	CGPoint pt = CGEventGetLocation(cur);
	CFRelease(cur);
	*x = pt.x;
	*y = pt.y;
	return 1;
}

static int cgPostMouse(CGEventType typ, double x, double y, CGMouseButton btn, int64_t clickState, uint64_t flags) {
	CGEventRef ev = CGEventCreateMouseEvent(NULL, typ, CGPointMake(x, y), btn);
	if (!ev) return 0;
	if (clickState > 0) {
		CGEventSetIntegerValueField(ev, kCGMouseEventClickState, clickState);
	}
	if (flags != 0) {
		CGEventSetFlags(ev, (CGEventFlags)flags);
	}
	CGEventPost(kCGHIDEventTap, ev);
	CFRelease(ev);
	return 1;
}

static int cgPostScroll(int32_t dy, int32_t dx, uint64_t flags) {
	CGEventRef ev = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitLine, 2, dy, dx);
	if (!ev) return 0;
	if (flags != 0) {
		CGEventSetFlags(ev, (CGEventFlags)flags);
	}
	CGEventPost(kCGHIDEventTap, ev);
	CFRelease(ev);
	return 1;
}

static int cgPostKey(uint16_t vk, int pressed, uint64_t modFlags, int applyModFlags) {
	CGEventRef ev = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)vk, pressed ? true : false);
	if (!ev) return 0;
	if (applyModFlags) {
		CGEventFlags cur = CGEventGetFlags(ev);
		CGEventFlags mask = (CGEventFlags)(0x00010000 | 0x00020000 | 0x00040000 | 0x00080000 | 0x00100000);
		CGEventSetFlags(ev, (cur & ~mask) | (CGEventFlags)modFlags);
	}
	CGEventPost(kCGHIDEventTap, ev);
	CFRelease(ev);
	return 1;
}

static int cgPostUnicode(const uint16_t *chars, size_t len) {
	if (!chars || len == 0) return 1;
	CGEventRef down = CGEventCreateKeyboardEvent(NULL, 0, true);
	CGEventRef up = CGEventCreateKeyboardEvent(NULL, 0, false);
	if (!down || !up) {
		if (down) CFRelease(down);
		if (up) CFRelease(up);
		return 0;
	}
	CGEventSetFlags(down, 0);
	CGEventSetFlags(up, 0);
	CGEventKeyboardSetUnicodeString(down, (UniCharCount)len, (const UniChar *)chars);
	CGEventKeyboardSetUnicodeString(up, (UniCharCount)len, (const UniChar *)chars);
	CGEventPost(kCGHIDEventTap, down);
	CGEventPost(kCGHIDEventTap, up);
	CFRelease(down);
	CFRelease(up);
	return 1;
}
*/
import "C"

import (
	"errors"
	"os"
	"unsafe"

	"aethermesh/internal/protocol"
)

func cgMouseType(kind string, button int, drag int) (C.CGEventType, C.CGMouseButton) {
	if kind == "move" {
		switch drag {
		case 1:
			return C.kCGEventLeftMouseDragged, C.kCGMouseButtonLeft
		case 3:
			return C.kCGEventRightMouseDragged, C.kCGMouseButtonRight
		case 2:
			return C.kCGEventOtherMouseDragged, C.kCGMouseButtonCenter
		default:
			return C.kCGEventMouseMoved, C.kCGMouseButtonLeft
		}
	}
	if kind == "down" {
		switch button {
		case 2:
			return C.kCGEventRightMouseDown, C.kCGMouseButtonRight
		case 1:
			return C.kCGEventOtherMouseDown, C.kCGMouseButtonCenter
		default:
			return C.kCGEventLeftMouseDown, C.kCGMouseButtonLeft
		}
	}
	switch button {
	case 2:
		return C.kCGEventRightMouseUp, C.kCGMouseButtonRight
	case 1:
		return C.kCGEventOtherMouseUp, C.kCGMouseButtonCenter
	default:
		return C.kCGEventLeftMouseUp, C.kCGMouseButtonLeft
	}
}

func clampCGPoint(x, y, ox, oy, w, h float64) (float64, float64) {
	maxX := ox + w - 1
	maxY := oy + h - 1
	if maxX < ox {
		maxX = ox
	}
	if maxY < oy {
		maxY = oy
	}
	if x < ox {
		x = ox
	} else if x > maxX {
		x = maxX
	}
	if y < oy {
		y = oy
	} else if y > maxY {
		y = maxY
	}
	return x, y
}

func postTextCG(text string) error {
	for _, piece := range splitDarwinText(text) {
		if piece.isSpecial {
			if C.cgPostKey(C.uint16_t(piece.specialVK), 1, 0, 1) == 0 ||
				C.cgPostKey(C.uint16_t(piece.specialVK), 0, 0, 1) == 0 {
				return errors.New("CGEventPost special key failed")
			}
			continue
		}
		if len(piece.u16) == 0 {
			continue
		}
		if C.cgPostUnicode((*C.uint16_t)(unsafe.Pointer(&piece.u16[0])), C.size_t(len(piece.u16))) == 0 {
			return errors.New("CGEventPost unicode failed")
		}
	}
	return nil
}

func injectPlatformInput(ev protocol.DesktopInputEvent) error {
	// If running as a normal GUI user without Accessibility permission, trigger the official
	// macOS Accessibility prompt once and return a clear error instead of spawning doomed JXA scripts.
	if os.Geteuid() != 0 {
		if err := ensureDarwinAccessibilityPermission(); err != nil {
			return err
		}
	}
	// If running as root LaunchDaemon without direct Session-0 GUI access, bridge via launchctl asuser.
	if C.cgDirectProbe() == 0 {
		return injectJXAInput(ev)
	}
	if os.Geteuid() == 0 {
		if _, hasConsole := consoleUserUID(); hasConsole {
			// Verify WindowServer cursor state is accessible before trusting Session-0 direct CG.
			var cx, cy C.double
			if C.cgCursorLocation(&cx, &cy) == 0 {
				return injectJXAInput(ev)
			}
		}
	}

	var ox, oy, w, h C.double
	if C.cgMainBounds(&ox, &oy, &w, &h) == 0 {
		return injectJXAInput(ev)
	}
	fx, fy, fw, fh := float64(ox), float64(oy), float64(w), float64(h)

	darwinState.mu.Lock()
	defer darwinState.mu.Unlock()

	switch ev.Kind {
	case "move":
		darwinState.lastWasRel = false
		px, py := clampCGPoint(fx+ev.X*fw, fy+ev.Y*fh, fx, fy, fw, fh)
		typ, btn := cgMouseType("move", 0, darwinDragButton(darwinState.mouseButtons))
		if C.cgPostMouse(typ, C.double(px), C.double(py), btn, 0, C.uint64_t(darwinState.modFlags)) == 0 {
			return errors.New("CGEventPost mouse move failed")
		}

	case "rel_move":
		darwinState.lastWasRel = true
		var cx, cy C.double
		if C.cgCursorLocation(&cx, &cy) == 0 {
			return errors.New("CGEventGetLocation failed")
		}
		px, py := clampCGPoint(float64(cx)+ev.DX*fw, float64(cy)+ev.DY*fh, fx, fy, fw, fh)
		typ, btn := cgMouseType("move", 0, darwinDragButton(darwinState.mouseButtons))
		if C.cgPostMouse(typ, C.double(px), C.double(py), btn, 0, C.uint64_t(darwinState.modFlags)) == 0 {
			return errors.New("CGEventPost relative move failed")
		}

	case "down":
		hasXY := (ev.X != 0 || ev.Y != 0) || !darwinState.lastWasRel
		px, py := fx+ev.X*fw, fy+ev.Y*fh
		if !hasXY {
			var cx, cy C.double
			if C.cgCursorLocation(&cx, &cy) != 0 {
				px, py = float64(cx), float64(cy)
			}
		}
		px, py = clampCGPoint(px, py, fx, fy, fw, fh)
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		darwinState.mouseButtons |= 1 << uint(bIdx)
		typ, btn := cgMouseType("down", bIdx, 0)
		if C.cgPostMouse(typ, C.double(px), C.double(py), btn, 1, C.uint64_t(darwinState.modFlags)) == 0 {
			return errors.New("CGEventPost mouse down failed")
		}

	case "up":
		hasXY := (ev.X != 0 || ev.Y != 0) || !darwinState.lastWasRel
		px, py := fx+ev.X*fw, fy+ev.Y*fh
		if !hasXY {
			var cx, cy C.double
			if C.cgCursorLocation(&cx, &cy) != 0 {
				px, py = float64(cx), float64(cy)
			}
		}
		px, py = clampCGPoint(px, py, fx, fy, fw, fh)
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		darwinState.mouseButtons &^= 1 << uint(bIdx)
		typ, btn := cgMouseType("up", bIdx, 0)
		if C.cgPostMouse(typ, C.double(px), C.double(py), btn, 1, C.uint64_t(darwinState.modFlags)) == 0 {
			return errors.New("CGEventPost mouse up failed")
		}

	case "dblclick":
		hasXY := (ev.X != 0 || ev.Y != 0) || !darwinState.lastWasRel
		px, py := fx+ev.X*fw, fy+ev.Y*fh
		if !hasXY {
			var cx, cy C.double
			if C.cgCursorLocation(&cx, &cy) != 0 {
				px, py = float64(cx), float64(cy)
			}
		}
		px, py = clampCGPoint(px, py, fx, fy, fw, fh)
		bIdx := ev.Button
		if bIdx < 0 || bIdx > 2 {
			bIdx = 0
		}
		darwinState.mouseButtons &^= 1 << uint(bIdx)
		dnTyp, btn := cgMouseType("down", bIdx, 0)
		upTyp, _ := cgMouseType("up", bIdx, 0)
		flags := C.uint64_t(darwinState.modFlags)
		C.cgPostMouse(dnTyp, C.double(px), C.double(py), btn, 1, flags)
		C.cgPostMouse(upTyp, C.double(px), C.double(py), btn, 1, flags)
		C.cgPostMouse(dnTyp, C.double(px), C.double(py), btn, 2, flags)
		C.cgPostMouse(upTyp, C.double(px), C.double(py), btn, 2, flags)

	case "wheel":
		sy := darwinScrollLines(ev.DeltaY)
		sx := darwinScrollLines(ev.DeltaX)
		if sy == 0 && sx == 0 {
			return nil
		}
		if ev.X != 0 || ev.Y != 0 {
			px, py := clampCGPoint(fx+ev.X*fw, fy+ev.Y*fh, fx, fy, fw, fh)
			C.cgPostMouse(C.kCGEventMouseMoved, C.double(px), C.double(py), C.kCGMouseButtonLeft, 0, C.uint64_t(darwinState.modFlags))
		}
		if C.cgPostScroll(C.int32_t(sy), C.int32_t(sx), C.uint64_t(darwinState.modFlags)) == 0 {
			return errors.New("CGEventPost scroll failed")
		}

	case "key":
		extraFlags := darwinFlagsFromSlice(ev.Modifiers)
		if vk, needsShift, ok := darwinResolveKey(ev.Key, ev.Code); ok {
			pressedInt := 0
			if ev.Pressed {
				pressedInt = 1
			}
			if modFlag := darwinModifierFlagForKeyCode(vk); modFlag != 0 {
				if ev.Pressed {
					darwinState.modFlags |= modFlag
					darwinState.heldKeys[vk] = true
				} else {
					darwinState.modFlags &^= modFlag
					delete(darwinState.heldKeys, vk)
				}
				if C.cgPostKey(C.uint16_t(vk), C.int(pressedInt), C.uint64_t(darwinState.modFlags|extraFlags), 1) == 0 {
					return errors.New("CGEventPost modifier key failed")
				}
			} else {
				flags := darwinState.modFlags | extraFlags
				if needsShift && (flags&cgFlagShift == 0) {
					flags |= cgFlagShift
				}
				if ev.Pressed {
					darwinState.heldKeys[vk] = true
				} else {
					delete(darwinState.heldKeys, vk)
				}
				if C.cgPostKey(C.uint16_t(vk), C.int(pressedInt), C.uint64_t(flags), 1) == 0 {
					return errors.New("CGEventPost key failed")
				}
			}
		} else if ev.Pressed && ev.Key != "" && (darwinState.modFlags|extraFlags) == 0 {
			return postTextCG(ev.Key)
		}

	case "text":
		if ev.Text != "" {
			return postTextCG(ev.Text)
		}

	case "combo":
		mods, key := parseCombo(ev.Combo)
		var modVKs []uint16
		var flags uint64
		for _, m := range mods {
			if mvk, mf, ok := darwinModifierKeyAndFlag(m); ok {
				modVKs = append(modVKs, mvk)
				flags |= mf
				C.cgPostKey(C.uint16_t(mvk), 1, C.uint64_t(flags), 1)
			}
		}
		if key != "" {
			if vk, needsShift, ok := darwinResolveKey(key, ""); ok {
				if needsShift {
					flags |= cgFlagShift
				}
				C.cgPostKey(C.uint16_t(vk), 1, C.uint64_t(flags), 1)
				C.cgPostKey(C.uint16_t(vk), 0, C.uint64_t(flags), 1)
			}
		}
		for i := len(modVKs) - 1; i >= 0; i-- {
			flags &^= darwinModifierFlagForKeyCode(modVKs[i])
			C.cgPostKey(C.uint16_t(modVKs[i]), 0, C.uint64_t(flags), 1)
		}

	case "release_all":
		var cx, cy C.double
		if C.cgCursorLocation(&cx, &cy) == 0 {
			cx = C.double(fx + fw/2)
			cy = C.double(fy + fh/2)
		}
		for b := 0; b <= 2; b++ {
			if darwinState.mouseButtons&(1<<uint(b)) != 0 {
				upTyp, btn := cgMouseType("up", b, 0)
				C.cgPostMouse(upTyp, cx, cy, btn, 1, 0)
			}
		}
		darwinState.mouseButtons = 0
		darwinState.modFlags = 0
		seenVK := make(map[uint16]bool)
		for vk := range darwinState.heldKeys {
			seenVK[vk] = true
			C.cgPostKey(C.uint16_t(vk), 0, 0, 1)
		}
		darwinState.heldKeys = make(map[uint16]bool)
		for _, mvk := range []uint16{0x37, 0x36, 0x3B, 0x3E, 0x3A, 0x3D, 0x38, 0x3C} {
			if !seenVK[mvk] {
				C.cgPostKey(C.uint16_t(mvk), 0, 0, 1)
			}
		}
	}
	return nil
}
