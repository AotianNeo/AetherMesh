//go:build darwin && !router && !ios

package desktop

import (
	"bytes"
	"image/jpeg"
	"testing"
	"time"
	"unicode/utf16"

	"aethermesh/internal/protocol"
)

func TestDarwinKeyMapAndTextChunking(t *testing.T) {
	vk, needsShift, ok := darwinResolveKey("c", "KeyC")
	if !ok || vk != 0x08 || needsShift {
		t.Fatalf("unexpected KeyC resolution: vk=%#x shift=%v ok=%v", vk, needsShift, ok)
	}
	vk, needsShift, ok = darwinResolveKey("?", "")
	if !ok || vk != 0x2C || !needsShift {
		t.Fatalf("unexpected '?' resolution: vk=%#x shift=%v ok=%v", vk, needsShift, ok)
	}
	vk, _, ok = darwinResolveKey("", "Space")
	if !ok || vk != 0x31 {
		t.Fatalf("unexpected Space resolution: vk=%#x ok=%v", vk, ok)
	}

	// Verify UTF-16 chunking keeps surrogate pairs intact and preserves newlines/tabs.
	sample := "你好世界🔐🔐🔐🔐🔐🔐🔐🔐🔐🔐\n\tOK"
	pieces := splitDarwinText(sample)
	var roundTrip []rune
	for _, p := range pieces {
		if p.isSpecial {
			switch p.specialVK {
			case 0x24:
				roundTrip = append(roundTrip, '\n')
			case 0x30:
				roundTrip = append(roundTrip, '\t')
			}
			continue
		}
		if len(p.u16) > 16 {
			t.Fatalf("UTF-16 chunk exceeded 16 units: %d", len(p.u16))
		}
		// Must never end with an unpaired high surrogate.
		last := p.u16[len(p.u16)-1]
		if last >= 0xD800 && last <= 0xDBFF {
			t.Fatalf("chunk split inside surrogate pair: %v", p.u16)
		}
		roundTrip = append(roundTrip, utf16.Decode(p.u16)...)
	}
	if string(roundTrip) != sample {
		t.Fatalf("round-trip text mismatch: got %q want %q", string(roundTrip), sample)
	}

	if got := darwinScrollLines(120); got != -4 {
		t.Fatalf("darwinScrollLines(120) = %d, want -4", got)
	}
	if got := darwinScrollLines(-10); got != 1 {
		t.Fatalf("darwinScrollLines(-10) = %d, want 1", got)
	}
	if got := darwinScrollLines(0); got != 0 {
		t.Fatalf("darwinScrollLines(0) = %d, want 0", got)
	}
	if got := darwinScrollLines(-1 << 60); got != 20 {
		t.Fatalf("darwinScrollLines(extreme negative) = %d, want 20", got)
	}
	if got := darwinScrollLines(1 << 60); got != -20 {
		t.Fatalf("darwinScrollLines(extreme positive) = %d, want -20", got)
	}

	if flags := darwinFlagsFromSlice([]string{"Cmd", "Shift", "Alt", "Ctrl"}); flags != cgFlagAllMods {
		t.Fatalf("darwinFlagsFromSlice = %#x, want %#x", flags, cgFlagAllMods)
	}
	if mf := darwinModifierFlagForKeyCode(0x37); mf != cgFlagCommand {
		t.Fatalf("expected cgFlagCommand for 0x37, got %#x", mf)
	}
	if px, py := clampCGPoint(-50, 5000, 0, 0, 1920, 1080); px != 0 || py != 1079 {
		t.Fatalf("clampCGPoint = (%v, %v), want (0, 1079)", px, py)
	}
	if drag := darwinDragButton(4); drag != 3 {
		t.Fatalf("darwinDragButton(4) = %d, want 3", drag)
	}
	if bin := resolveDarwinBin("screencapture"); bin == "" {
		t.Fatal("resolveDarwinBin('screencapture') returned empty")
	}
	if env := darwinUTF8Env(); len(env) < 3 {
		t.Fatalf("unexpected darwinUTF8Env: %v", env)
	}

	mgr := NewManager(nil)
	mgr.Close()
	_, _ = consoleUserUID()
	_ = consoleCmd("pbpaste")
	for _, b := range []int{0, 1, 2} {
		_, _ = cgMouseType("down", b, 0)
		_, _ = cgMouseType("up", b, 0)
	}
	for _, d := range []int{0, 1, 2, 3} {
		_, _ = cgMouseType("move", 0, d)
	}

	// Verify pure JXA input state machine without invoking WindowServer/osascript.
	var st darwinInputTracker
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "down", Button: 0, X: 0.25, Y: 0.75}); len(ops) != 1 || ops[0].Op != "mouse" || !ops[0].HasXY {
		t.Fatalf("unexpected down ops: %+v", ops)
	}
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "move", X: 0.5, Y: 0.5}); len(ops) != 1 || ops[0].Drag != 1 {
		t.Fatalf("expected left-button drag=1 during move while held, got %+v", ops)
	}
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "rel_move", DX: 0.1, DY: -0.1}); len(ops) != 1 || ops[0].Op != "rel_move" {
		t.Fatalf("unexpected rel_move ops: %+v", ops)
	}
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "up", Button: 0}); len(ops) != 1 || ops[0].HasXY {
		t.Fatalf("expected up after rel_move with X=0,Y=0 to set HasXY=false, got %+v", ops)
	}
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "dblclick", Button: 2, X: 0.3, Y: 0.4}); len(ops) != 1 || ops[0].Op != "dblclick" {
		t.Fatalf("unexpected dblclick ops: %+v", ops)
	}
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "wheel", DeltaY: 120, DeltaX: -60, X: 0.5, Y: 0.5}); len(ops) != 1 || ops[0].ScrollY != -4 {
		t.Fatalf("unexpected wheel ops: %+v", ops)
	}
	_ = buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "key", Key: "Meta", Code: "MetaLeft", Pressed: true})
	_ = buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "key", Key: "?", Pressed: true})
	_ = buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "key", Key: "?", Pressed: false})
	_ = buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "key", Key: "中\n", Pressed: true})
	_ = buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "key", Key: "Meta", Code: "MetaLeft", Pressed: false})
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "key", Key: "中\n", Pressed: true}); len(ops) < 2 {
		t.Fatalf("expected unicode + newline ops for unmapped key when no modifiers held, got %+v", ops)
	}
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "text", Text: "Hi\tOK\r\n"}); len(ops) < 4 {
		t.Fatalf("unexpected text ops: %+v", ops)
	}
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "combo", Combo: "Cmd+Shift+?"}); len(ops) < 6 {
		t.Fatalf("unexpected combo ops: %+v", ops)
	}
	_ = buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "down", Button: 1, X: 0.1, Y: 0.1})
	_ = buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "key", Key: "a", Code: "KeyA", Pressed: true})
	if ops := buildDarwinJXAOps(&st, protocol.DesktopInputEvent{Kind: "release_all"}); len(ops) != 1 || len(ops[0].Buttons) != 1 {
		t.Fatalf("unexpected release_all ops: %+v", ops)
	}
}

func TestDarwinPermissionsAndScreenCaptureKitLive(t *testing.T) {
	perms := PlatformPermissions()
	t.Logf("macOS desktop permissions: supported=%v screen_recording=%v accessibility=%v hint=%q",
		perms.Supported, perms.ScreenRecording, perms.Accessibility, perms.Hint)
	if !perms.ScreenRecording {
		t.Skip("Screen Recording TCC not granted to current test runner; skipping live ScreenCaptureKit capture check")
	}

	t0 := time.Now()
	jpg1, w1, h1, err := capturePlatformScreen(1280, 72, true)
	d1 := time.Since(t0)
	if err != nil {
		t.Fatalf("first macOS capture failed: %v", err)
	}
	if len(jpg1) < 100 || jpg1[0] != 0xFF || jpg1[1] != 0xD8 {
		t.Fatalf("invalid JPEG output from macOS capture: len=%d", len(jpg1))
	}
	if w1 <= 0 || h1 <= 0 || w1 > 1280 {
		t.Fatalf("unexpected captured dimensions: %dx%d (maxWidth=1280)", w1, h1)
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(jpg1))
	if err != nil || cfg.Width != w1 || cfg.Height != h1 {
		t.Fatalf("JPEG header mismatch: cfg=%+v err=%v want=%dx%d", cfg, err, w1, h1)
	}

	// Second frame exercises cached SCContentFilter fast path.
	t1 := time.Now()
	jpg2, w2, h2, err := capturePlatformScreen(1280, 72, true)
	d2 := time.Since(t1)
	if err != nil {
		t.Fatalf("warm macOS capture failed: %v", err)
	}
	if w2 != w1 || h2 != h1 || len(jpg2) < 100 {
		t.Fatalf("unexpected warm frame: %dx%d len=%d", w2, h2, len(jpg2))
	}
	t.Logf("macOS ScreenCaptureKit live OK: %dx%d cold=%v (%d B) warm=%v (%d B)",
		w1, h1, d1.Round(time.Millisecond), len(jpg1), d2.Round(time.Millisecond), len(jpg2))
}

func containsAnnexBNALType(data []byte, wantType byte) bool {
	for i := 0; i+4 < len(data); i++ {
		if data[i] == 0 && data[i+1] == 0 {
			startLen := 0
			if data[i+2] == 1 {
				startLen = 3
			} else if data[i+2] == 0 && data[i+3] == 1 {
				startLen = 4
			}
			if startLen > 0 && i+startLen < len(data) && (data[i+startLen]&0x1f) == wantType {
				return true
			}
		}
	}
	return false
}

func TestDarwinHardwareH264SCStream60FPSLive(t *testing.T) {
	perms := PlatformPermissions()
	if !perms.ScreenRecording {
		t.Skip("Screen Recording TCC not granted to current test runner; skipping live H.264 SCStream+VideoToolbox benchmark")
	}

	mgr := NewManager(nil)
	defer mgr.Close()

	t0 := time.Now()
	resp, err := mgr.Start("gamer-viewer", protocol.DesktopStartRequest{
		FPS:      60,
		MaxWidth: 1920,
		Quality:  80,
		Codec:    "h264",
	})
	firstDur := time.Since(t0)
	if err != nil {
		t.Fatalf("Start(h264 60fps) failed: %v", err)
	}
	if resp.Codec != "h264" || resp.StreamAddr != protocol.DesktopStreamAddress {
		t.Fatalf("unexpected H.264 start response: %+v", resp)
	}
	if resp.Width <= 0 || resp.Height <= 0 || resp.Width > 1920 {
		t.Fatalf("unexpected H.264 dimensions: %dx%d", resp.Width, resp.Height)
	}

	ch, detach, err := mgr.SubscribeBinary("gamer-viewer", resp.SessionID)
	if err != nil {
		t.Fatalf("SubscribeBinary failed: %v", err)
	}
	defer detach()

	// 1. First cached/live frame MUST be an Annex-B H.264 IDR keyframe carrying SPS(7) + PPS(8) + IDR(5).
	var raw1 []byte
	select {
	case raw1 = <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first AEDV H.264 keyframe")
	}
	codec, isKey, w, h, seq1, _, payLen, err := DecodeBinaryFrameHeader(raw1)
	if err != nil {
		t.Fatalf("DecodeBinaryFrameHeader failed: %v", err)
	}
	payload1 := raw1[protocol.DesktopStreamHeaderSize:]
	if codec != protocol.DesktopCodecH264 || !isKey || int(payLen) != len(payload1) {
		t.Fatalf("expected H.264 keyframe, got codec=%d key=%v len=%d", codec, isKey, len(payload1))
	}
	if !containsAnnexBNALType(payload1, 7) || !containsAnnexBNALType(payload1, 8) || !containsAnnexBNALType(payload1, 5) {
		t.Fatalf("H.264 IDR frame missing Annex-B SPS(7)/PPS(8)/IDR(5), len=%d", len(payload1))
	}

	// 2. Verify hot-update to 120 FPS + instant on-demand IDR keyframe even on static desktop.
	tKey := time.Now()
	if _, err := mgr.Start("gamer-viewer", protocol.DesktopStartRequest{
		FPS:      120,
		MaxWidth: 1920,
		Quality:  85,
		Codec:    "h264",
	}); err != nil {
		t.Fatalf("hot-update 120fps failed: %v", err)
	}
	mgr.RequestKeyframe()

	gotFreshKey := false
	keyLatency := time.Duration(0)
	framesSeen := 1
	totalBytes := len(payload1)
	dl := time.After(2 * time.Second)
	for !gotFreshKey {
		select {
		case pkt, ok := <-ch:
			if !ok {
				t.Fatal("binary frame channel closed unexpectedly")
			}
			_, k, _, _, seqN, _, _, decErr := DecodeBinaryFrameHeader(pkt)
			if decErr != nil {
				t.Fatalf("bad AEDV packet: %v", decErr)
			}
			framesSeen++
			totalBytes += len(pkt) - protocol.DesktopStreamHeaderSize
			if k && seqN > seq1 {
				gotFreshKey = true
				keyLatency = time.Since(tKey)
			}
		case <-dl:
			t.Fatalf("timed out waiting for on-demand IDR keyframe after hot-update (framesSeen=%d)", framesSeen)
		}
	}
	t.Logf("macOS SCStream+VideoToolbox H.264 60/120FPS LIVE OK: %dx%d startup=%v IDR1=%dB onDemandIDR=%v frames=%d total=%dB",
		w, h, firstDur.Round(time.Millisecond), len(payload1), keyLatency.Round(time.Millisecond), framesSeen, totalBytes)
}
