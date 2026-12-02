//go:build !router && !ios && !android

package desktop

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"aethermesh/internal/protocol"
)

func TestManagerFrameDedupAndMultiSubscriber(t *testing.T) {
	var mu sync.Mutex
	framePayloads := [][]byte{[]byte("frame-A"), []byte("frame-A"), []byte("frame-B")}
	idx := 0
	delivered := make(map[string]int)

	mgr := newManagerWithBackend(
		func(subs []string, frame protocol.DesktopFrameEvent) {
			mu.Lock()
			for _, s := range subs {
				delivered[s]++
			}
			mu.Unlock()
		},
		func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
			mu.Lock()
			defer mu.Unlock()
			b := framePayloads[idx]
			if idx < len(framePayloads)-1 {
				idx++
			}
			return b, 1280, 720, nil
		},
		func(ev protocol.DesktopInputEvent) error {
			if ev.X < 0 || ev.X > 1 || ev.Y < 0 || ev.Y > 1 {
				t.Fatalf("coordinates not clamped: %+v", ev)
			}
			return nil
		},
	)
	defer mgr.Close()

	// Input must be rejected before any active session exists.
	if err := mgr.InjectInputFor("peer-1", protocol.DesktopInputEvent{Kind: "move", X: 0.5, Y: 0.5}); err == nil {
		t.Fatalf("expected error injecting input before Start")
	}

	resp, err := mgr.Start("peer-1", protocol.DesktopStartRequest{FPS: 20})
	if err != nil {
		t.Fatalf("Start peer-1: %v", err)
	}
	if resp.Width != 1280 || resp.Height != 720 {
		t.Fatalf("unexpected dimensions: %+v", resp)
	}
	if _, err := mgr.Start("peer-2", protocol.DesktopStartRequest{FPS: 20}); err != nil {
		t.Fatalf("Start peer-2: %v", err)
	}

	time.Sleep(220 * time.Millisecond)

	// Missing/wrong session ID and unauthorized subscribers must be rejected.
	if err := mgr.InjectInput(protocol.DesktopInputEvent{Kind: "move", X: 0.5, Y: 0.5}); err == nil {
		t.Fatalf("expected error for missing session_id")
	}
	if err := mgr.InjectInputFor("peer-1", protocol.DesktopInputEvent{SessionID: "wrong-sid", Kind: "move", X: 0.5, Y: 0.5}); err == nil {
		t.Fatalf("expected error for wrong session_id")
	}
	if err := mgr.InjectInputFor("rogue-peer", protocol.DesktopInputEvent{SessionID: resp.SessionID, Kind: "move", X: 0.5, Y: 0.5}); err == nil {
		t.Fatalf("expected error for non-subscriber")
	}

	if err := mgr.InjectInput(protocol.DesktopInputEvent{SessionID: resp.SessionID, Kind: "move", X: 1.5, Y: -0.2}); err != nil {
		t.Fatalf("InjectInput: %v", err)
	}
	if err := mgr.InjectInputFor("peer-1", protocol.DesktopInputEvent{SessionID: resp.SessionID, Kind: "move", X: 1.5, Y: -0.2}); err != nil {
		t.Fatalf("InjectInputFor peer-1: %v", err)
	}

	mu.Lock()
	c1, c2 := delivered["peer-1"], delivered["peer-2"]
	mu.Unlock()
	if c1 < 2 || c2 < 1 {
		t.Fatalf("expected multi-subscriber frame delivery, got peer-1=%d peer-2=%d", c1, c2)
	}

	mgr.Stop("peer-1")
	if err := mgr.InjectInputFor("peer-1", protocol.DesktopInputEvent{SessionID: resp.SessionID, Kind: "move", X: 0.5, Y: 0.5}); err == nil {
		t.Fatalf("expected error for unsubscribed peer-1")
	}
	if err := mgr.InjectInputFor("peer-2", protocol.DesktopInputEvent{SessionID: resp.SessionID, Kind: "move", X: 0.5, Y: 0.5}); err != nil {
		t.Fatalf("InjectInputFor peer-2 while still active: %v", err)
	}
	mgr.Stop("peer-2")
	if err := mgr.InjectInputFor("peer-2", protocol.DesktopInputEvent{SessionID: resp.SessionID, Kind: "move", X: 0.5, Y: 0.5}); err == nil {
		t.Fatalf("expected error after all subscribers stopped")
	}
}

func TestManagerHotUpdateViewOnlyAndReleaseAll(t *testing.T) {
	var mu sync.Mutex
	var capCalls []struct {
		maxW   int
		qual   int
		cursor bool
	}
	var injected []protocol.DesktopInputEvent

	mgr := newManagerWithBackends(
		nil,
		func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
			mu.Lock()
			capCalls = append(capCalls, struct {
				maxW   int
				qual   int
				cursor bool
			}{maxWidth, quality, showCursor})
			mu.Unlock()
			return []byte("jpeg-bytes"), maxWidth, 1080, nil
		},
		func(ev protocol.DesktopInputEvent) error {
			mu.Lock()
			injected = append(injected, ev)
			mu.Unlock()
			return nil
		},
		nil,
		nil,
		nil,
	)
	defer mgr.Close()

	// Start controlling subscriber and view-only subscriber.
	r1, err := mgr.Start("ctrl-peer", protocol.DesktopStartRequest{FPS: 10, Quality: 60, MaxWidth: 1280})
	if err != nil {
		t.Fatalf("Start ctrl-peer: %v", err)
	}
	r2, err := mgr.Start("view-peer", protocol.DesktopStartRequest{FPS: 15, ViewOnly: true})
	if err != nil {
		t.Fatalf("Start view-peer: %v", err)
	}
	if r2.SessionID != r1.SessionID || !r2.ViewOnly {
		t.Fatalf("expected shared session %q with ViewOnly=true, got %+v", r1.SessionID, r2)
	}

	// View-only subscriber must be strictly blocked from injecting input.
	if err := mgr.InjectInputFor("view-peer", protocol.DesktopInputEvent{
		SessionID: r1.SessionID,
		Kind:      "move",
		X:         0.5,
		Y:         0.5,
	}); err == nil || !strings.Contains(err.Error(), "view-only") {
		t.Fatalf("expected view-only rejection, got %v", err)
	}

	// Relative move and NaN clamping check for controlling subscriber.
	if err := mgr.InjectInputFor("ctrl-peer", protocol.DesktopInputEvent{
		SessionID: r1.SessionID,
		Kind:      "rel_move",
		DX:        3.0,
		DY:        -3.0,
		X:         math.NaN(),
		Y:         2.0,
	}); err != nil {
		t.Fatalf("InjectInputFor rel_move: %v", err)
	}
	if err := mgr.InjectInputFor("ctrl-peer", protocol.DesktopInputEvent{
		SessionID: r1.SessionID,
		Kind:      "bogus_kind",
	}); err == nil {
		t.Fatalf("expected error for unsupported input kind")
	}

	// Hot-update FPS=60 (clamped to 30), Quality=99 (clamped to 95), MaxWidth=2560, ShowCursor=false.
	hideCursor := false
	r3, err := mgr.Start("ctrl-peer", protocol.DesktopStartRequest{
		FPS:        60,
		Quality:    99,
		MaxWidth:   2560,
		ShowCursor: &hideCursor,
	})
	if err != nil {
		t.Fatalf("hot-update Start: %v", err)
	}
	if r3.SessionID != r1.SessionID {
		t.Fatalf("hot-update changed session ID from %q to %q", r1.SessionID, r3.SessionID)
	}

	// Partial hot-update switching ctrl-peer into ViewOnly must keep FPS/Quality/MaxWidth/ShowCursor and trigger release_all.
	r4, err := mgr.Start("ctrl-peer", protocol.DesktopStartRequest{ViewOnly: true})
	if err != nil {
		t.Fatalf("partial hot-update ViewOnly: %v", err)
	}
	if r4.SessionID != r1.SessionID || !r4.ViewOnly {
		t.Fatalf("unexpected partial hot-update response: %+v", r4)
	}
	if err := mgr.InjectInputFor("ctrl-peer", protocol.DesktopInputEvent{
		SessionID: r1.SessionID,
		Kind:      "key",
		Key:       "a",
		Pressed:   true,
	}); err == nil {
		t.Fatalf("expected ctrl-peer to be blocked after switching to view-only")
	}

	mgr.Stop("ctrl-peer")
	mgr.Stop("view-peer")

	mu.Lock()
	defer mu.Unlock()
	if len(capCalls) < 4 {
		t.Fatalf("expected >=4 capture calls, got %d", len(capCalls))
	}
	lastCap := capCalls[len(capCalls)-1]
	if lastCap.maxW != 2560 || lastCap.qual != 95 || lastCap.cursor {
		t.Fatalf("expected hot-updated capture params (2560, 95, false), got %+v", lastCap)
	}
	if len(injected) < 3 {
		t.Fatalf("expected injected events including rel_move and release_all, got %+v", injected)
	}
	if injected[0].DX != 1 || injected[0].DY != -1 || injected[0].X != 0 || injected[0].Y != 1 {
		t.Fatalf("unexpected clamped rel_move: %+v", injected[0])
	}
	releaseCount := 0
	for _, ev := range injected {
		if ev.Kind == "release_all" {
			releaseCount++
		}
	}
	if releaseCount < 2 {
		t.Fatalf("expected release_all on view-only transition and session stop, got %d", releaseCount)
	}
}

func TestManagerClipboardAndActions(t *testing.T) {
	clipStore := ""
	var ranActions []protocol.DesktopActionRequest

	mgr := newManagerWithBackends(
		nil,
		func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
			return []byte("x"), 800, 600, nil
		},
		func(ev protocol.DesktopInputEvent) error { return nil },
		func() (string, error) { return clipStore, nil },
		func(text string) error {
			clipStore = text
			return nil
		},
		func(req protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error) {
			ranActions = append(ranActions, req)
			return protocol.DesktopActionResponse{OK: true, Message: req.Action + " ok"}, nil
		},
	)

	// Clipboard set/get UTF-8 + 30 KiB limit.
	sample := "你好 AetherMesh 远控剪贴板 🔐"
	resSet, err := mgr.Clipboard(protocol.DesktopClipboardRequest{Op: "set", Text: sample})
	if err != nil || !resSet.OK {
		t.Fatalf("Clipboard set failed: %+v, err=%v", resSet, err)
	}
	resGet, err := mgr.Clipboard(protocol.DesktopClipboardRequest{Op: "get"})
	if err != nil || !resGet.OK || resGet.Text != sample {
		t.Fatalf("Clipboard get mismatch: %+v, err=%v", resGet, err)
	}

	oversized := strings.Repeat("A", protocol.DesktopClipboardMaxBytes+1)
	if _, err := mgr.Clipboard(protocol.DesktopClipboardRequest{Op: "set", Text: oversized}); err == nil {
		t.Fatalf("expected oversized clipboard set to fail")
	}
	if _, err := mgr.Clipboard(protocol.DesktopClipboardRequest{Op: "unknown"}); err == nil {
		t.Fatalf("expected invalid clipboard op to fail")
	}

	// Verify UTF-8 safe truncation on oversized get.
	clipStore = strings.Repeat("中", 12000) // 36,000 bytes > 30 KiB
	resTrunc, err := mgr.Clipboard(protocol.DesktopClipboardRequest{Op: "get"})
	if err != nil || len(resTrunc.Text) > protocol.DesktopClipboardMaxBytes || !utf8.ValidString(resTrunc.Text) {
		t.Fatalf("expected valid UTF-8 <= %d bytes, got len=%d valid=%v err=%v",
			protocol.DesktopClipboardMaxBytes, len(resTrunc.Text), utf8.ValidString(resTrunc.Text), err)
	}

	// Actions validation.
	for _, act := range []string{"lock", "show_desktop", "task_manager"} {
		ar, err := mgr.Action(protocol.DesktopActionRequest{Action: act})
		if err != nil || !ar.OK {
			t.Fatalf("Action %s failed: %+v err=%v", act, ar, err)
		}
	}
	for _, act := range []string{"reboot", "shutdown"} {
		ar, err := mgr.Action(protocol.DesktopActionRequest{Action: act, Confirm: false})
		if err == nil || ar.OK {
			t.Fatalf("expected %s without confirm=true to be rejected, got %+v err=%v", act, ar, err)
		}
	}
	for _, act := range []string{"reboot", "shutdown"} {
		ar, err := mgr.Action(protocol.DesktopActionRequest{Action: act, Confirm: true})
		if err != nil || !ar.OK {
			t.Fatalf("expected %s with confirm=true to succeed, got %+v err=%v", act, ar, err)
		}
	}
	if _, err := mgr.Action(protocol.DesktopActionRequest{Action: "invalid"}); err == nil {
		t.Fatalf("expected unsupported action to fail")
	}
	if len(ranActions) != 5 {
		t.Fatalf("expected 5 executed actions (rejected ones must not reach backend), got %d", len(ranActions))
	}
}

func TestParseComboAndDownscaleFastPath(t *testing.T) {
	cases := []struct {
		combo    string
		wantMods []string
		wantKey  string
	}{
		{"Cmd+C", []string{"meta"}, "C"},
		{"Ctrl+Alt+Del", []string{"ctrl", "alt"}, "Delete"},
		{"Cmd+Space", []string{"meta"}, " "},
		{"Ctrl+Shift++", []string{"ctrl", "shift"}, "+"},
		{"Alt+Tab", []string{"alt"}, "Tab"},
	}
	for _, tc := range cases {
		mods, key := parseCombo(tc.combo)
		if key != tc.wantKey || len(mods) != len(tc.wantMods) {
			t.Fatalf("parseCombo(%q) = (%v, %q), want (%v, %q)", tc.combo, mods, key, tc.wantMods, tc.wantKey)
		}
		for i := range mods {
			if mods[i] != tc.wantMods[i] {
				t.Fatalf("parseCombo(%q) mod[%d] = %q, want %q", tc.combo, i, mods[i], tc.wantMods[i])
			}
		}
	}

	rgba := image.NewRGBA(image.Rect(0, 0, 1600, 900))
	for y := 0; y < 900; y += 50 {
		for x := 0; x < 1600; x += 50 {
			rgba.SetRGBA(x, y, color.RGBA{R: 200, G: 100, B: 50, A: 255})
		}
	}
	out, w, h, err := downscaleAndEncodeJPEG(rgba, 800, 75)
	if err != nil || w != 800 || h != 450 || len(out) == 0 {
		t.Fatalf("downscale RGBA failed: w=%d h=%d len=%d err=%v", w, h, len(out), err)
	}
	decoded, err := jpeg.Decode(bytes.NewReader(out))
	if err != nil || decoded.Bounds().Dx() != 800 || decoded.Bounds().Dy() != 450 {
		t.Fatalf("decoded JPEG mismatch: %v", err)
	}
	// Also exercise *image.YCbCr fast path by downscaling the decoded JPEG further.
	out2, w2, h2, err := downscaleAndEncodeJPEG(decoded, 400, 60)
	if err != nil || w2 != 400 || h2 != 225 || len(out2) == 0 {
		t.Fatalf("downscale YCbCr failed: w=%d h=%d len=%d err=%v", w2, h2, len(out2), err)
	}
}
