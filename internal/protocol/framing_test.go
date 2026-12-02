package protocol

import (
	"bytes"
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
	gotCh := make(chan string, 1)
	ch := NewRPCChannel(func(data []byte) error { return nil }, func(_ context.Context, req Envelope) Envelope {
		select {
		case gotCh <- req.Method:
		default:
		}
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

	if got := <-gotCh; got != MethodPing {
		t.Fatalf("expected method %q, got %q", MethodPing, got)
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

func TestBinaryCodecAndRPCChannelFirstByteDispatch(t *testing.T) {
	inner := AppendBinaryTCPData(nil, "stream-abc-12", 42, []byte("hello-raw-tcp-payload"))
	sub, sid, seq, pl, err := DecodeBinaryDataPayload(inner)
	if err != nil || sub != BinarySubTCPData || sid != "stream-abc-12" || seq != 42 || !bytes.Equal(pl, []byte("hello-raw-tcp-payload")) {
		t.Fatalf("DecodeBinaryDataPayload(TCPData) mismatch: sub=%d sid=%q seq=%d pl=%q err=%v", sub, sid, seq, pl, err)
	}

	ackBytes := AppendBinaryTCPAck(nil, "stream-abc-12", 99)
	sub, sid, seq, pl, err = DecodeBinaryDataPayload(ackBytes)
	if err != nil || sub != BinarySubTCPAck || sid != "stream-abc-12" || seq != 99 || len(pl) != 0 {
		t.Fatalf("DecodeBinaryDataPayload(TCPAck) mismatch: sub=%d sid=%q seq=%d len=%d err=%v", sub, sid, seq, len(pl), err)
	}

	ipBytes := AppendBinaryMeshIP(nil, []byte{0x45, 0x00, 0x00, 0x18})
	sub, _, _, pl, err = DecodeBinaryDataPayload(ipBytes)
	if err != nil || sub != BinarySubMeshIP || !bytes.Equal(pl, []byte{0x45, 0x00, 0x00, 0x18}) {
		t.Fatalf("DecodeBinaryDataPayload(MeshIP) mismatch: sub=%d pl=%x err=%v", sub, pl, err)
	}

	wire, err := EncodeMeshBinaryFrame(BinaryMeshFrame{
		Flags:    BinaryFlagEncrypted | BinaryFlagInnerBinary,
		TTL:      4,
		Src:      "n-src111",
		Dst:      "n-dst222",
		KeyID:    "0123456789abcdef",
		PacketID: "pkt-999",
		Via:      []string{"n-src111", "n-relay1"},
		Payload:  []byte{1, 2, 3, 4, 5},
	})
	if err != nil {
		t.Fatalf("EncodeMeshBinaryFrame: %v", err)
	}
	if !IsBinaryFrame(wire) {
		t.Fatalf("expected 0xAE 0x01 magic on encoded wire frame")
	}
	dec, err := DecodeMeshBinaryFrame(wire)
	if err != nil {
		t.Fatalf("DecodeMeshBinaryFrame: %v", err)
	}
	if dec.Src != "n-src111" || dec.Dst != "n-dst222" || dec.KeyID != "0123456789abcdef" ||
		dec.PacketID != "pkt-999" || dec.TTL != 4 || len(dec.Via) != 2 || !bytes.Equal(dec.Payload, []byte{1, 2, 3, 4, 5}) {
		t.Fatalf("DecodeMeshBinaryFrame mismatch: %+v", dec)
	}

	// Verify RPCChannel dispatches unframed 0xAE 0x01, chunked >16KB binary, and '{' JSON seamlessly.
	var recv *RPCChannel
	sender := NewRPCChannel(func(data []byte) error {
		recv.OnFrame(data)
		return nil
	}, nil)
	defer sender.Close()

	var gotEvents []Envelope
	var gotBins [][]byte
	recv = NewRPCChannel(func(data []byte) error { return nil }, nil)
	defer recv.Close()
	recv.SetEventHandler(func(env Envelope) {
		gotEvents = append(gotEvents, env)
	})
	// Deliver one early binary frame before SetBinaryHandler to test FIFO buffering.
	if err := sender.SendBinary(wire); err != nil {
		t.Fatalf("SendBinary(small): %v", err)
	}
	recv.SetBinaryHandler(func(b []byte) {
		gotBins = append(gotBins, append([]byte(nil), b...))
	})

	// Send a large 36KB binary frame over default 16KB WebRTC-capped RPCChannel (tests chunked binary path).
	bigWire, err := EncodeMeshBinaryFrame(BinaryMeshFrame{
		Flags:   BinaryFlagEncrypted | BinaryFlagInnerBinary,
		TTL:     4,
		Src:     "n-a",
		Dst:     "n-b",
		Payload: bytes.Repeat([]byte{0x77}, 36*1024),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.SendBinary(bigWire); err != nil {
		t.Fatalf("SendBinary(36KB): %v", err)
	}
	// Send JSON event + raw '{' frame.
	if err := sender.SendEvent(EventMeshTopology, map[string]any{"ok": true}); err != nil {
		t.Fatalf("SendEvent: %v", err)
	}
	rawJSON, _ := json.Marshal(Envelope{Type: "event", Method: EventMeshSignal})
	recv.OnFrame(rawJSON)

	if len(gotBins) != 2 || !bytes.Equal(gotBins[0], wire) || !bytes.Equal(gotBins[1], bigWire) {
		t.Fatalf("binary dispatch mismatch: count=%d", len(gotBins))
	}
	if len(gotEvents) != 2 || gotEvents[0].Method != EventMeshTopology || gotEvents[1].Method != EventMeshSignal {
		t.Fatalf("json dispatch mismatch: %+v", gotEvents)
	}
}
