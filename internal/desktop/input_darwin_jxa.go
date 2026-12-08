//go:build darwin && !router && !ios

package desktop

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"aethermesh/internal/protocol"
)

type darwinInputTracker struct {
	mu           sync.Mutex
	mouseButtons uint32
	heldKeys     map[uint16]bool
	modFlags     uint64
	lastWasRel   bool
}

var darwinState = darwinInputTracker{
	heldKeys: make(map[uint16]bool),
}

func darwinScrollLines(delta int) int32 {
	if delta == 0 {
		return 0
	}
	if delta > 600 {
		delta = 600
	} else if delta < -600 {
		delta = -600
	}
	lines := -delta / 30
	if lines == 0 {
		if delta > 0 {
			lines = -1
		} else {
			lines = 1
		}
	}
	if lines > 20 {
		lines = 20
	} else if lines < -20 {
		lines = -20
	}
	return int32(lines)
}

type textPiece struct {
	specialVK uint16
	isSpecial bool
	u16       []uint16
}

func splitDarwinText(text string) []textPiece {
	var out []textPiece
	var run []rune
	flushRun := func() {
		if len(run) == 0 {
			return
		}
		encoded := utf16.Encode(run)
		run = run[:0]
		for len(encoded) > 0 {
			n := len(encoded)
			if n > 16 {
				n = 16
				// Keep surrogate pairs intact across chunk boundaries.
				if encoded[n-1] >= 0xD800 && encoded[n-1] <= 0xDBFF {
					n--
				}
				if n == 0 {
					n = 2
				}
			}
			chunk := make([]uint16, n)
			copy(chunk, encoded[:n])
			out = append(out, textPiece{u16: chunk})
			encoded = encoded[n:]
		}
	}

	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == '\r' {
			flushRun()
			if i+1 < len(runes) && runes[i+1] == '\n' {
				i++
			}
			out = append(out, textPiece{isSpecial: true, specialVK: 0x24})
			continue
		}
		if r == '\n' {
			flushRun()
			out = append(out, textPiece{isSpecial: true, specialVK: 0x24})
			continue
		}
		if r == '\t' {
			flushRun()
			out = append(out, textPiece{isSpecial: true, specialVK: 0x30})
			continue
		}
		run = append(run, r)
	}
	flushRun()
	return out
}

type jxaOp struct {
	Op         string   `json:"op"`
	Kind       string   `json:"kind,omitempty"`
	HasXY      bool     `json:"has_xy,omitempty"`
	X          float64  `json:"x,omitempty"`
	Y          float64  `json:"y,omitempty"`
	DX         float64  `json:"dx,omitempty"`
	DY         float64  `json:"dy,omitempty"`
	Drag       int      `json:"drag,omitempty"`
	Button     int      `json:"button,omitempty"`
	ClickState int      `json:"click_state,omitempty"`
	ScrollY    int32    `json:"scroll_y,omitempty"`
	ScrollX    int32    `json:"scroll_x,omitempty"`
	VK         uint16   `json:"vk,omitempty"`
	Pressed    bool     `json:"pressed,omitempty"`
	Flags      uint64   `json:"flags,omitempty"`
	ApplyFlags bool     `json:"apply_flags,omitempty"`
	U16        []uint16 `json:"u16,omitempty"`
	Buttons    []int    `json:"buttons,omitempty"`
	VKs        []uint16 `json:"vks,omitempty"`
}

const darwinJXAWorkerScript = `
ObjC.import("Foundation");
ObjC.import("CoreGraphics");

const stdin = $.NSFileHandle.fileHandleWithStandardInput;
const stdout = $.NSFileHandle.fileHandleWithStandardOutput;
const MOD_MASK = 0x00010000 | 0x00020000 | 0x00040000 | 0x00080000 | 0x00100000;

function writeLine(s) {
  stdout.writeData($.NSString.stringWithString(s + "\n").dataUsingEncoding($.NSUTF8StringEncoding));
}

function displayBounds() {
  const b = $.CGDisplayBounds($.CGMainDisplayID());
  if (b.size.width > 0 && b.size.height > 0) return b;
  return {origin: {x: 0, y: 0}, size: {width: 1920, height: 1080}};
}

function clampPt(x, y, b) {
  const minX = b.origin.x, minY = b.origin.y;
  const maxX = minX + b.size.width - 1, maxY = minY + b.size.height - 1;
  return {
    x: Math.max(minX, Math.min(maxX, x)),
    y: Math.max(minY, Math.min(maxY, y))
  };
}

function curPt() {
  const ev = $.CGEventCreate(null);
  const p = $.CGEventGetLocation(ev);
  return {x: p.x, y: p.y};
}

function postMouse(typ, pt, btn, clickState, flags) {
  const ev = $.CGEventCreateMouseEvent(null, typ, pt, btn);
  if (!ev) return;
  if (clickState > 0) $.CGEventSetIntegerValueField(ev, $.kCGMouseEventClickState, clickState);
  if (flags) $.CGEventSetFlags(ev, flags);
  $.CGEventPost($.kCGHIDEventTap, ev);
}

function mouseType(kind, btn, drag) {
  if (kind === "move") {
    if (drag === 1) return {t: $.kCGEventLeftMouseDragged, b: $.kCGMouseButtonLeft};
    if (drag === 3) return {t: $.kCGEventRightMouseDragged, b: $.kCGMouseButtonRight};
    if (drag === 2) return {t: $.kCGEventOtherMouseDragged, b: $.kCGMouseButtonCenter};
    return {t: $.kCGEventMouseMoved, b: $.kCGMouseButtonLeft};
  }
  if (kind === "down") {
    if (btn === 2) return {t: $.kCGEventRightMouseDown, b: $.kCGMouseButtonRight};
    if (btn === 1) return {t: $.kCGEventOtherMouseDown, b: $.kCGMouseButtonCenter};
    return {t: $.kCGEventLeftMouseDown, b: $.kCGMouseButtonLeft};
  }
  if (btn === 2) return {t: $.kCGEventRightMouseUp, b: $.kCGMouseButtonRight};
  if (btn === 1) return {t: $.kCGEventOtherMouseUp, b: $.kCGMouseButtonCenter};
  return {t: $.kCGEventLeftMouseUp, b: $.kCGMouseButtonLeft};
}

function postKey(vk, pressed, flags, applyFlags) {
  const ev = $.CGEventCreateKeyboardEvent(null, vk, pressed);
  if (!ev) return;
  if (applyFlags) {
    const cur = $.CGEventGetFlags(ev);
    $.CGEventSetFlags(ev, (cur & ~MOD_MASK) | flags);
  }
  $.CGEventPost($.kCGHIDEventTap, ev);
}

function postUnicode(u16) {
  if (!u16 || u16.length === 0) return;
  const down = $.CGEventCreateKeyboardEvent(null, 0, true);
  const up = $.CGEventCreateKeyboardEvent(null, 0, false);
  if (!down || !up) return;
  $.CGEventSetFlags(down, 0);
  $.CGEventSetFlags(up, 0);
  $.CGEventKeyboardSetUnicodeString(down, u16.length, u16);
  $.CGEventKeyboardSetUnicodeString(up, u16.length, u16);
  $.CGEventPost($.kCGHIDEventTap, down);
  $.CGEventPost($.kCGHIDEventTap, up);
}

let buf = "";
while (true) {
  const data = stdin.availableData;
  if (!data || data.length === 0) break;
  const s = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding).js;
  if (!s) break;
  buf += s;
  let nl;
  while ((nl = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    try {
      const m = JSON.parse(line);
      const b = displayBounds();
      if (m.op === "move") {
        const pt = clampPt(b.origin.x + m.x * b.size.width, b.origin.y + m.y * b.size.height, b);
        const mt = mouseType("move", 0, m.drag || 0);
        postMouse(mt.t, pt, mt.b, 0, m.flags || 0);
      } else if (m.op === "rel_move") {
        const c = curPt();
        const pt = clampPt(c.x + m.dx * b.size.width, c.y + m.dy * b.size.height, b);
        const mt = mouseType("move", 0, m.drag || 0);
        postMouse(mt.t, pt, mt.b, 0, m.flags || 0);
      } else if (m.op === "mouse") {
        const pt = m.has_xy ? clampPt(b.origin.x + m.x * b.size.width, b.origin.y + m.y * b.size.height, b) : curPt();
        const mt = mouseType(m.kind, m.button || 0, 0);
        postMouse(mt.t, pt, mt.b, m.click_state || 1, m.flags || 0);
      } else if (m.op === "dblclick") {
        const pt = m.has_xy ? clampPt(b.origin.x + m.x * b.size.width, b.origin.y + m.y * b.size.height, b) : curPt();
        const dn = mouseType("down", m.button || 0, 0);
        const up = mouseType("up", m.button || 0, 0);
        postMouse(dn.t, pt, dn.b, 1, m.flags || 0);
        postMouse(up.t, pt, up.b, 1, m.flags || 0);
        postMouse(dn.t, pt, dn.b, 2, m.flags || 0);
        postMouse(up.t, pt, up.b, 2, m.flags || 0);
      } else if (m.op === "wheel") {
        if (m.has_xy) {
          const pt = clampPt(b.origin.x + m.x * b.size.width, b.origin.y + m.y * b.size.height, b);
          postMouse($.kCGEventMouseMoved, pt, $.kCGMouseButtonLeft, 0, m.flags || 0);
        }
        const ev = $.CGEventCreateScrollWheelEvent(null, $.kCGScrollEventUnitLine, 2, m.scroll_y || 0, m.scroll_x || 0);
        if (ev) {
          if (m.flags) $.CGEventSetFlags(ev, m.flags);
          $.CGEventPost($.kCGHIDEventTap, ev);
        }
      } else if (m.op === "key") {
        postKey(m.vk, Boolean(m.pressed), m.flags || 0, Boolean(m.apply_flags));
      } else if (m.op === "unicode") {
        postUnicode(m.u16);
      } else if (m.op === "release_all") {
        const c = curPt();
        if (m.buttons) {
          for (let i = 0; i < m.buttons.length; i++) {
            const mt = mouseType("up", m.buttons[i], 0);
            postMouse(mt.t, c, mt.b, 1, 0);
          }
        }
        if (m.vks) {
          for (let i = 0; i < m.vks.length; i++) {
            postKey(m.vks[i], false, 0, true);
          }
        }
      }
      writeLine("ok");
    } catch (e) {
      writeLine("err:" + String(e));
    }
  }
}
`

type darwinJXAWorker struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	uid    int
	asRoot bool
}

var jxaWorker darwinJXAWorker

func (w *darwinJXAWorker) closeLocked() {
	if w.stdin != nil {
		_ = w.stdin.Close()
		w.stdin = nil
	}
	if w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
		_ = w.cmd.Wait()
	}
	w.cmd = nil
	w.reader = nil
}

func (w *darwinJXAWorker) ensureLocked() error {
	uid, asRoot := consoleUserUID()
	if w.cmd != nil && w.stdin != nil && w.reader != nil && w.asRoot == asRoot && w.uid == uid {
		return nil
	}
	w.closeLocked()

	cmd := consoleCmd("osascript", "-l", "JavaScript", "-e", darwinJXAWorkerScript)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return err
	}
	w.cmd = cmd
	w.stdin = stdin
	w.reader = bufio.NewReader(stdout)
	w.uid = uid
	w.asRoot = asRoot
	return nil
}

func (w *darwinJXAWorker) sendOps(ops []jxaOp) error {
	if len(ops) == 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		if err := w.ensureLocked(); err != nil {
			return err
		}
		var failed error
		for _, op := range ops {
			b, err := json.Marshal(op)
			if err != nil {
				return err
			}
			b = append(b, '\n')
			if _, err := w.stdin.Write(b); err != nil {
				failed = err
				break
			}
			done := make(chan struct{})
			var line string
			var rerr error
			go func(r *bufio.Reader) {
				line, rerr = r.ReadString('\n')
				close(done)
			}(w.reader)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				rerr = errors.New("jxa input worker timed out")
			}
			if rerr != nil {
				failed = rerr
				break
			}
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "err:") {
				return errors.New(strings.TrimPrefix(line, "err:"))
			}
		}
		if failed == nil {
			return nil
		}
		w.closeLocked()
	}
	return fmt.Errorf("jxa input worker failed")
}

func darwinDragButton(mask uint32) int {
	if mask&1 != 0 {
		return 1
	}
	if mask&4 != 0 {
		return 3
	}
	if mask&2 != 0 {
		return 2
	}
	return 0
}

func buildDarwinJXAOps(st *darwinInputTracker, ev protocol.DesktopInputEvent) []jxaOp {
	var ops []jxaOp
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.heldKeys == nil {
		st.heldKeys = make(map[uint16]bool)
	}
	switch ev.Kind {
	case "move":
		st.lastWasRel = false
		ops = append(ops, jxaOp{
			Op:    "move",
			X:     ev.X,
			Y:     ev.Y,
			Drag:  darwinDragButton(st.mouseButtons),
			Flags: st.modFlags,
		})
	case "rel_move":
		st.lastWasRel = true
		ops = append(ops, jxaOp{
			Op:    "rel_move",
			DX:    ev.DX,
			DY:    ev.DY,
			Drag:  darwinDragButton(st.mouseButtons),
			Flags: st.modFlags,
		})
	case "down":
		hasXY := (ev.X != 0 || ev.Y != 0) || !st.lastWasRel
		btn := ev.Button
		if btn < 0 || btn > 2 {
			btn = 0
		}
		st.mouseButtons |= 1 << uint(btn)
		ops = append(ops, jxaOp{
			Op:         "mouse",
			Kind:       "down",
			HasXY:      hasXY,
			X:          ev.X,
			Y:          ev.Y,
			Button:     btn,
			ClickState: 1,
			Flags:      st.modFlags,
		})
	case "up":
		hasXY := (ev.X != 0 || ev.Y != 0) || !st.lastWasRel
		btn := ev.Button
		if btn < 0 || btn > 2 {
			btn = 0
		}
		st.mouseButtons &^= 1 << uint(btn)
		ops = append(ops, jxaOp{
			Op:         "mouse",
			Kind:       "up",
			HasXY:      hasXY,
			X:          ev.X,
			Y:          ev.Y,
			Button:     btn,
			ClickState: 1,
			Flags:      st.modFlags,
		})
	case "dblclick":
		hasXY := (ev.X != 0 || ev.Y != 0) || !st.lastWasRel
		btn := ev.Button
		if btn < 0 || btn > 2 {
			btn = 0
		}
		st.mouseButtons &^= 1 << uint(btn)
		ops = append(ops, jxaOp{
			Op:     "dblclick",
			HasXY:  hasXY,
			X:      ev.X,
			Y:      ev.Y,
			Button: btn,
			Flags:  st.modFlags,
		})
	case "wheel":
		sy := darwinScrollLines(ev.DeltaY)
		sx := darwinScrollLines(ev.DeltaX)
		if sy != 0 || sx != 0 {
			ops = append(ops, jxaOp{
				Op:      "wheel",
				HasXY:   ev.X != 0 || ev.Y != 0,
				X:       ev.X,
				Y:       ev.Y,
				ScrollY: sy,
				ScrollX: sx,
				Flags:   st.modFlags,
			})
		}
	case "key":
		extraFlags := darwinFlagsFromSlice(ev.Modifiers)
		if vk, needsShift, ok := darwinResolveKey(ev.Key, ev.Code); ok {
			if modFlag := darwinModifierFlagForKeyCode(vk); modFlag != 0 {
				if ev.Pressed {
					st.modFlags |= modFlag
					st.heldKeys[vk] = true
				} else {
					st.modFlags &^= modFlag
					delete(st.heldKeys, vk)
				}
				ops = append(ops, jxaOp{
					Op:         "key",
					VK:         vk,
					Pressed:    ev.Pressed,
					Flags:      st.modFlags | extraFlags,
					ApplyFlags: true,
				})
			} else {
				flags := st.modFlags | extraFlags
				if needsShift && (flags&cgFlagShift == 0) {
					flags |= cgFlagShift
				}
				if ev.Pressed {
					st.heldKeys[vk] = true
				} else {
					delete(st.heldKeys, vk)
				}
				ops = append(ops, jxaOp{
					Op:         "key",
					VK:         vk,
					Pressed:    ev.Pressed,
					Flags:      flags,
					ApplyFlags: true,
				})
			}
		} else if ev.Pressed && ev.Key != "" && (st.modFlags|extraFlags) == 0 {
			for _, piece := range splitDarwinText(ev.Key) {
				if piece.isSpecial {
					ops = append(ops,
						jxaOp{Op: "key", VK: piece.specialVK, Pressed: true, ApplyFlags: true},
						jxaOp{Op: "key", VK: piece.specialVK, Pressed: false, ApplyFlags: true},
					)
				} else {
					ops = append(ops, jxaOp{Op: "unicode", U16: piece.u16})
				}
			}
		}
	case "text":
		if ev.Text != "" {
			for _, piece := range splitDarwinText(ev.Text) {
				if piece.isSpecial {
					ops = append(ops,
						jxaOp{Op: "key", VK: piece.specialVK, Pressed: true, ApplyFlags: true},
						jxaOp{Op: "key", VK: piece.specialVK, Pressed: false, ApplyFlags: true},
					)
				} else {
					ops = append(ops, jxaOp{Op: "unicode", U16: piece.u16})
				}
			}
		}
	case "combo":
		mods, key := parseCombo(ev.Combo)
		var modVKs []uint16
		var flags uint64
		for _, m := range mods {
			if mvk, mf, ok := darwinModifierKeyAndFlag(m); ok {
				modVKs = append(modVKs, mvk)
				flags |= mf
				ops = append(ops, jxaOp{Op: "key", VK: mvk, Pressed: true, Flags: flags, ApplyFlags: true})
			}
		}
		if key != "" {
			if vk, needsShift, ok := darwinResolveKey(key, ""); ok {
				if needsShift {
					flags |= cgFlagShift
				}
				ops = append(ops,
					jxaOp{Op: "key", VK: vk, Pressed: true, Flags: flags, ApplyFlags: true},
					jxaOp{Op: "key", VK: vk, Pressed: false, Flags: flags, ApplyFlags: true},
				)
			}
		}
		for i := len(modVKs) - 1; i >= 0; i-- {
			mf := darwinModifierFlagForKeyCode(modVKs[i])
			flags &^= mf
			ops = append(ops, jxaOp{Op: "key", VK: modVKs[i], Pressed: false, Flags: flags, ApplyFlags: true})
		}
	case "release_all":
		var buttons []int
		for b := 0; b <= 2; b++ {
			if st.mouseButtons&(1<<uint(b)) != 0 {
				buttons = append(buttons, b)
			}
		}
		st.mouseButtons = 0
		st.modFlags = 0
		seenVK := make(map[uint16]bool)
		var vks []uint16
		for vk := range st.heldKeys {
			seenVK[vk] = true
			vks = append(vks, vk)
		}
		st.heldKeys = make(map[uint16]bool)
		for _, mvk := range []uint16{0x37, 0x36, 0x3B, 0x3E, 0x3A, 0x3D, 0x38, 0x3C} {
			if !seenVK[mvk] {
				vks = append(vks, mvk)
			}
		}
		ops = append(ops, jxaOp{Op: "release_all", Buttons: buttons, VKs: vks})
	}
	return ops
}

func injectJXAInput(ev protocol.DesktopInputEvent) error {
	ops := buildDarwinJXAOps(&darwinState, ev)
	return jxaWorker.sendOps(ops)
}
