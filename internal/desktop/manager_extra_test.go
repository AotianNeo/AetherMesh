//go:build !router && !ios && !android

package desktop

import (
	"errors"
	"image"
	"image/color"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"aethermesh/internal/protocol"
)

func TestConcurrentStartStopAndCloseRace(t *testing.T) {
	inCapture := make(chan struct{}, 1)
	releaseCapture := make(chan struct{})

	mgr := newManagerWithBackends(
		func(subs []string, frame protocol.DesktopFrameEvent) {},
		func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
			select {
			case inCapture <- struct{}{}:
				<-releaseCapture
			default:
			}
			return []byte("frame-jpeg"), 1280, 720, nil
		},
		func(ev protocol.DesktopInputEvent) error { return nil },
		nil, nil, nil,
	)

	// Start peer-1 and block inside capture(), then concurrently Stop("peer-1") before capture finishes.
	startErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.Start("peer-1", protocol.DesktopStartRequest{FPS: 15})
		startErrCh <- err
	}()

	<-inCapture
	mgr.Stop("peer-1")
	close(releaseCapture)

	if err := <-startErrCh; err == nil {
		t.Fatal("expected Start superseded by concurrent Stop to return error and not leak captureLoop")
	}

	mgr.mu.Lock()
	stillRunning := mgr.running
	subCount := len(mgr.subscribers)
	mgr.mu.Unlock()
	if stillRunning || subCount != 0 {
		t.Fatalf("expected manager stopped with 0 subscribers after superseded Start, got running=%v subs=%d", stillRunning, subCount)
	}

	// Subsequent Start after Stop/Close must still succeed cleanly!
	mgr.Close()
	resp, err := mgr.Start("peer-1", protocol.DesktopStartRequest{FPS: 12})
	if err != nil || resp.SessionID == "" {
		t.Fatalf("expected fresh Start after Close to succeed, got %+v err=%v", resp, err)
	}

	// Hammer concurrent hot-updates, InjectInputFor, and Stop under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			peer := "peer-race"
			if id%2 == 0 {
				_, _ = mgr.Start(peer, protocol.DesktopStartRequest{FPS: 10 + id, Quality: 50 + id})
			} else {
				_ = mgr.InjectInputFor("peer-1", protocol.DesktopInputEvent{
					SessionID: resp.SessionID,
					Kind:      "wheel",
					DeltaY:    999999,
					DeltaX:    -999999,
				})
			}
		}(i)
	}
	wg.Wait()
	mgr.Close()

	// Empty subscriber_id must be rejected.
	if _, err := mgr.Start("   ", protocol.DesktopStartRequest{}); err == nil {
		t.Fatal("expected empty subscriber_id to be rejected")
	}
}

func TestInputSanitizationWheelAndTextBounds(t *testing.T) {
	var lastEv protocol.DesktopInputEvent
	mgr := newManagerWithBackends(
		nil,
		func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
			return []byte("f"), 800, 600, nil
		},
		func(ev protocol.DesktopInputEvent) error {
			lastEv = ev
			return nil
		},
		nil, nil, nil,
	)
	defer mgr.Close()

	resp, err := mgr.Start("p1", protocol.DesktopStartRequest{})
	if err != nil {
		t.Fatal(err)
	}

	// NUL bytes in Text/Key/Combo must be rejected.
	for _, ev := range []protocol.DesktopInputEvent{
		{SessionID: resp.SessionID, Kind: "text", Text: "abc\x00def"},
		{SessionID: resp.SessionID, Kind: "key", Key: "a\x00"},
		{SessionID: resp.SessionID, Kind: "combo", Combo: "Ctrl+\x00C"},
	} {
		if err := mgr.InjectInputFor("p1", ev); err == nil {
			t.Fatalf("expected NUL input %+v to be rejected", ev)
		}
	}

	// Extreme wheel deltas must be clamped, and oversized UTF-8 text truncated cleanly.
	hugeText := strings.Repeat("你", 4000) // 12,000 bytes > 8192 cap
	if err := mgr.InjectInputFor("p1", protocol.DesktopInputEvent{
		SessionID: resp.SessionID,
		Kind:      "text",
		Text:      hugeText,
		DeltaX:    500000,
		DeltaY:    -500000,
	}); err != nil {
		t.Fatalf("InjectInputFor failed: %v", err)
	}
	if lastEv.DeltaX != maxDesktopWheelDelta || lastEv.DeltaY != -maxDesktopWheelDelta {
		t.Fatalf("expected wheel deltas clamped to +-%d, got dx=%d dy=%d", maxDesktopWheelDelta, lastEv.DeltaX, lastEv.DeltaY)
	}
	if len(lastEv.Text) > maxDesktopInputTextBytes || !utf8.ValidString(lastEv.Text) {
		t.Fatalf("expected truncated valid UTF-8 <= %d bytes, got len=%d valid=%v", maxDesktopInputTextBytes, len(lastEv.Text), utf8.ValidString(lastEv.Text))
	}
}

func TestWinResolveKeyShiftedSymbolsAndDownscaleBranches(t *testing.T) {
	// Verify "+" and shifted symbols resolve with needsShift=true (fixes Ctrl++ / Ctrl+Shift++ on Windows)
	vk, shift, ok := winResolveKey("+", "")
	if !ok || vk != 0xBB || !shift {
		t.Fatalf("expected '+' -> (0xBB, shift=true, true), got (%#x, %v, %v)", vk, shift, ok)
	}
	if vk, shift, ok := winResolveKey("?", ""); !ok || vk != 0xBF || !shift {
		t.Fatalf("expected '?' -> (0xBF, shift=true, true), got (%#x, %v, %v)", vk, shift, ok)
	}
	if vk, ok := jsKeyToVK("", "Digit7"); !ok || vk != '7' {
		t.Fatalf("expected Digit7 -> '7', got %#x ok=%v", vk, ok)
	}
	if vk, ok := jsKeyToVK("f12", ""); !ok || vk != 0x7B {
		t.Fatalf("expected f12 -> 0x7B, got %#x ok=%v", vk, ok)
	}
	if vk, ok := jsKeyToVK("ArrowLeft", "ArrowLeft"); !ok || vk != 0x25 {
		t.Fatalf("expected ArrowLeft -> 0x25, got %#x ok=%v", vk, ok)
	}
	if _, ok := jsKeyToVK("UnmappedEmoji🔐", ""); ok {
		t.Fatal("expected unmapped emoji to return ok=false")
	}

	// parseCombo edge cases
	mods, key := parseCombo("Ctrl+Plus")
	if len(mods) != 1 || mods[0] != "ctrl" || key != "+" {
		t.Fatalf("parseCombo('Ctrl+Plus') = (%v, %q)", mods, key)
	}
	mods, key = parseCombo("Super")
	if len(mods) != 1 || mods[0] != "meta" || key != "" {
		t.Fatalf("parseCombo('Super') = (%v, %q)", mods, key)
	}
	if m, k := parseCombo("   "); len(m) != 0 || k != "" {
		t.Fatalf("expected empty combo, got (%v, %q)", m, k)
	}

	// downscaleAndEncodeJPEG: nil image, empty bounds, NRGBA fast path, Gray generic path
	if _, _, _, err := downscaleAndEncodeJPEG(nil, 800, 60); err == nil {
		t.Fatal("expected nil image error")
	}
	if _, _, _, err := downscaleAndEncodeJPEG(image.NewRGBA(image.Rect(0, 0, 0, 0)), 800, 60); err == nil {
		t.Fatal("expected zero-dimension image error")
	}

	nrgba := image.NewNRGBA(image.Rect(0, 0, 1000, 500))
	nrgba.SetNRGBA(10, 10, color.NRGBA{R: 10, G: 20, B: 30, A: 255})
	jb, w, h, err := downscaleAndEncodeJPEG(nrgba, 500, 70)
	if err != nil || w != 500 || h != 250 || len(jb) == 0 {
		t.Fatalf("NRGBA downscale failed: %dx%d len=%d err=%v", w, h, len(jb), err)
	}

	gray := image.NewGray(image.Rect(0, 0, 1000, 500))
	gray.SetGray(20, 20, color.Gray{Y: 180})
	jb2, w2, h2, err := downscaleAndEncodeJPEG(gray, 400, 70)
	if err != nil || w2 != 400 || h2 != 200 || len(jb2) == 0 {
		t.Fatalf("Gray generic downscale failed: %dx%d len=%d err=%v", w2, h2, len(jb2), err)
	}

	// Transient capture failure inside captureLoop must recover without crashing
	calls := 0
	mgr := newManagerWithBackends(
		nil,
		func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
			calls++
			if calls == 2 {
				return nil, 0, 0, errors.New("transient display switch")
			}
			return jb, w, h, nil
		},
		nil, nil, nil, nil,
	)
	if _, err := mgr.Start("sub-1", protocol.DesktopStartRequest{FPS: 30}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	mgr.Close()
}
