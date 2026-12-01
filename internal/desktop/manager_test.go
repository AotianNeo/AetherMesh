//go:build !router && !cloudflare

package desktop

import (
	"sync"
	"testing"
	"time"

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
		func(maxWidth, quality int) ([]byte, int, int, error) {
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
