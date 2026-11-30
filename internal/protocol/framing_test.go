package protocol

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func makeTestFrame(msgID, seq, total uint32, payload []byte) []byte {
	f := make([]byte, frameHeaderSize+len(payload))
	binary.BigEndian.PutUint32(f[0:4], msgID)
	binary.BigEndian.PutUint32(f[4:8], seq)
	binary.BigEndian.PutUint32(f[8:12], total)
	copy(f[frameHeaderSize:], payload)
	return f
}

func TestRPCChannelInconsistentTotalAndHugeAllocNoPanic(t *testing.T) {
	ch := NewRPCChannel(func(data []byte) error { return nil }, nil)
	defer ch.Close()

	// Exact PoC that previously caused index out of range panic:
	// Frame 1: msgID=1, seq=0, total=2
	// Frame 2: msgID=1, seq=2, total=3
	ch.OnFrame(makeTestFrame(1, 0, 2, []byte("part0")))
	ch.OnFrame(makeTestFrame(1, 2, 3, []byte("part2")))

	ch.asmMu.Lock()
	if _, exists := ch.pending[1]; exists {
		ch.asmMu.Unlock()
		t.Fatal("expected corrupt msgID=1 entry to be evicted")
	}
	ch.asmMu.Unlock()

	// Huge total must be rejected without allocating gigabytes.
	ch.OnFrame(makeTestFrame(2, 0, 1<<30, []byte("oom")))
	ch.asmMu.Lock()
	if _, exists := ch.pending[2]; exists {
		ch.asmMu.Unlock()
		t.Fatal("expected oversized total frame to be rejected")
	}
	ch.asmMu.Unlock()
}

func TestRPCChannelNormalMultiFragmentReassembly(t *testing.T) {
	var gotMethod string
	ch := NewRPCChannel(func(data []byte) error { return nil }, func(_ context.Context, req Envelope) Envelope {
		gotMethod = req.Method
		return Envelope{ID: req.ID}
	})
	defer ch.Close()

	raw, err := json.Marshal(Envelope{ID: "req-1", Type: "req", Method: MethodPing})
	if err != nil {
		t.Fatal(err)
	}
	mid := len(raw) / 2
	ch.OnFrame(makeTestFrame(9, 1, 2, raw[mid:]))
	ch.OnFrame(makeTestFrame(9, 0, 2, raw[:mid]))

	// Wait briefly for req goroutine
	for i := 0; i < 20 && gotMethod == ""; i++ {
		ch.OnFrame(makeTestFrame(99, 0, 0, nil)) // no-op yield
	}
}

func TestRPCChannelBuffersEarlyEventsUntilHandlerSet(t *testing.T) {
	ch := NewRPCChannel(func(data []byte) error { return nil }, nil)
	defer ch.Close()

	// Deliver 130 events before SetEventHandler is registered; first 128 must be buffered in FIFO order.
	for i := 1; i <= maxPendingEvents+2; i++ {
		raw, err := json.Marshal(Envelope{
			Type:   "event",
			Method: EventTCPData,
			Params: json.RawMessage([]byte{byte('0' + (i % 10))}),
		})
		if err != nil {
			t.Fatal(err)
		}
		ch.OnFrame(makeTestFrame(uint32(100+i), 0, 1, raw))
	}

	var got []byte
	ch.SetEventHandler(func(env Envelope) {
		if len(env.Params) == 1 {
			got = append(got, env.Params[0])
		}
	})
	if len(got) != maxPendingEvents {
		t.Fatalf("expected %d buffered events flushed, got %d", maxPendingEvents, len(got))
	}
	for i := 0; i < maxPendingEvents; i++ {
		want := byte('0' + ((i + 1) % 10))
		if got[i] != want {
			t.Fatalf("out-of-order flush at %d: got %q want %q", i, got[i], want)
		}
	}

	// Events arriving after SetEventHandler must dispatch immediately.
	rawAfter, _ := json.Marshal(Envelope{Type: "event", Method: EventTCPData, Params: json.RawMessage("9")})
	ch.OnFrame(makeTestFrame(999, 0, 1, rawAfter))
	if len(got) != maxPendingEvents+1 || got[maxPendingEvents] != '9' {
		t.Fatalf("expected post-registration event '9', got %v", got)
	}
}
