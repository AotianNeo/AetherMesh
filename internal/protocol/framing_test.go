package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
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

func TestBinaryCodecBoundsAndErrorPaths(t *testing.T) {
	// TCPClose roundtrip + TCPAck trailing-byte rejection + malformed payloads.
	closeBytes := AppendBinaryTCPClose(nil, "stream-close-1", 1024, "reset by peer")
	sub, sid, seq, pl, err := DecodeBinaryDataPayload(closeBytes)
	if err != nil || sub != BinarySubTCPClose || sid != "stream-close-1" || seq != 1024 || string(pl) != "reset by peer" {
		t.Fatalf("DecodeBinaryDataPayload(TCPClose) mismatch: sub=%d sid=%q seq=%d pl=%q err=%v", sub, sid, seq, pl, err)
	}

	if _, _, _, _, err := DecodeBinaryDataPayload(nil); err == nil {
		t.Fatal("expected error on empty binary data payload")
	}
	if _, _, _, _, err := DecodeBinaryDataPayload([]byte{0xFF}); err == nil {
		t.Fatal("expected error on unknown subtype")
	}
	// Truncated streamID and truncated 8B sequence.
	if _, _, _, _, err := DecodeBinaryDataPayload([]byte{BinarySubTCPData}); err == nil {
		t.Fatal("expected error on missing streamID")
	}
	if _, _, _, _, err := DecodeBinaryDataPayload([]byte{BinarySubTCPData, 0x03, 'a', 'b', 'c', 0x01}); err == nil {
		t.Fatal("expected error on truncated 8B sequence")
	}
	// Trailing bytes in BinarySubTCPAck must be rejected.
	badAck := append(AppendBinaryTCPAck(nil, "s1", 7), 0x99)
	if _, _, _, _, err := DecodeBinaryDataPayload(badAck); err == nil {
		t.Fatal("expected error on trailing bytes in BinarySubTCPAck")
	}

	// Header field length > 512, via hops > 32, and via hop length > 512.
	tooLong := strings.Repeat("x", maxBinaryFieldLen+1)
	if _, err := EncodeMeshBinaryFrame(BinaryMeshFrame{Src: tooLong}); err == nil {
		t.Fatal("expected error for oversized Src")
	}
	manyVias := make([]string, maxBinaryViaHops+1)
	if _, err := EncodeMeshBinaryFrame(BinaryMeshFrame{Via: manyVias}); err == nil {
		t.Fatal("expected error for >32 Via hops")
	}
	if _, err := EncodeMeshBinaryFrame(BinaryMeshFrame{Via: []string{tooLong}}); err == nil {
		t.Fatal("expected error for oversized Via entry")
	}
	// Verify uvarintLen multi-byte field (>= 128 bytes) round-trips accurately.
	medField := strings.Repeat("m", 200)
	wireMed, err := EncodeMeshBinaryFrame(BinaryMeshFrame{
		Flags:   BinaryFlagEncrypted,
		TTL:     8,
		Src:     medField,
		Dst:     "dst",
		Via:     []string{medField},
		Payload: []byte("ok"),
	})
	if err != nil {
		t.Fatalf("EncodeMeshBinaryFrame(200B field): %v", err)
	}
	decMed, err := DecodeMeshBinaryFrame(wireMed)
	if err != nil || decMed.Src != medField || len(decMed.Via) != 1 || decMed.Via[0] != medField {
		t.Fatalf("DecodeMeshBinaryFrame(200B field) mismatch: %+v err=%v", decMed, err)
	}

	// Malformed wire frames in DecodeMeshBinaryFrame.
	malformed := [][]byte{
		nil,
		{BinaryMagic0},
		{BinaryMagic0, 0x02, 0, 1},
		// Overflow uvarint (11 bytes of 0x80) for Src length:
		{BinaryMagic0, BinaryMagic1, 0, 1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80},
		// Src length > 512 (uvarint 600 = 0xD8, 0x04):
		{BinaryMagic0, BinaryMagic1, 0, 1, 0xD8, 0x04},
		// Truncated Src string body (length 5, only 2 bytes):
		{BinaryMagic0, BinaryMagic1, 0, 1, 0x05, 'a', 'b'},
		// Missing via count after 4 empty strings:
		{BinaryMagic0, BinaryMagic1, 0, 1, 0, 0, 0, 0},
		// Via count > 32 (33):
		{BinaryMagic0, BinaryMagic1, 0, 1, 0, 0, 0, 0, 33},
		// Via count = 1, but hop string truncated:
		{BinaryMagic0, BinaryMagic1, 0, 1, 0, 0, 0, 0, 1, 4, 'a'},
	}
	for i, bad := range malformed {
		if _, err := DecodeMeshBinaryFrame(bad); err == nil {
			t.Fatalf("malformed case %d: expected DecodeMeshBinaryFrame error", i)
		}
	}
}

func TestRPCChannelHandlerFlushNoDeadlockOnCloseOrReentry(t *testing.T) {
	// Regression test: calling Close() or SetEventHandler/SetBinaryHandler inside an early-flushed
	// callback previously self-deadlocked on eventMu / binaryMu.
	ch := NewRPCChannel(func(data []byte) error { return nil }, nil)
	rawEv1, _ := json.Marshal(Envelope{Type: "event", Method: EventPTYExit})
	rawEv2, _ := json.Marshal(Envelope{Type: "event", Method: EventPTYOutput})
	ch.OnFrame(rawEv1)
	ch.OnFrame(rawEv2)

	done := make(chan struct{})
	go func() {
		defer close(done)
		var count int
		ch.SetEventHandler(func(ev Envelope) {
			count++
			// Re-entrant SetEventHandler + Close() inside callback must never deadlock.
			ch.SetEventHandler(func(Envelope) {})
			ch.Close()
		})
		if count != 1 {
			t.Errorf("expected flush to stop after Close(), got %d callbacks", count)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK in SetEventHandler when callback invokes Close()/SetEventHandler")
	}

	// Same check for SetBinaryHandler.
	chBin := NewRPCChannel(func(data []byte) error { return nil }, nil)
	binFrame, _ := EncodeMeshBinaryFrame(BinaryMeshFrame{Src: "a", Dst: "b", Payload: []byte{1}})
	chBin.OnFrame(binFrame)
	binDone := make(chan struct{})
	go func() {
		defer close(binDone)
		chBin.SetBinaryHandler(func(b []byte) {
			chBin.SetBinaryHandler(nil)
			chBin.Close()
		})
	}()
	select {
	case <-binDone:
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK in SetBinaryHandler when callback invokes Close()")
	}
}

func TestRPCChannelCallErrorsLimitsWraparoundAndCancel(t *testing.T) {
	var client, server *RPCChannel
	handlerCanceled := make(chan struct{}, 1)

	client = NewRPCChannel(func(data []byte) error {
		server.OnFrame(data)
		return nil
	}, nil)
	defer client.Close()

	server = NewRPCChannel(func(data []byte) error {
		client.OnFrame(data)
		return nil
	}, func(ctx context.Context, req Envelope) Envelope {
		switch req.Method {
		case MethodPing:
			raw, _ := json.Marshal(map[string]any{"pong": true})
			return Envelope{Result: raw}
		case "fail":
			return Envelope{Error: "remote boom"}
		case "block":
			<-ctx.Done()
			select {
			case handlerCanceled <- struct{}{}:
			default:
			}
			return Envelope{Error: "canceled"}
		default:
			return Envelope{Error: "unknown"}
		}
	})
	defer server.Close()

	// 1. Successful Call with typed result.
	var pingOut map[string]bool
	if err := client.Call(context.Background(), MethodPing, map[string]int{"x": 1}, &pingOut); err != nil || !pingOut["pong"] {
		t.Fatalf("Call(ping) failed: out=%v err=%v", pingOut, err)
	}

	// 2. Remote error propagation.
	if err := client.Call(context.Background(), "fail", nil, nil); err == nil || err.Error() != "remote boom" {
		t.Fatalf("expected 'remote boom', got %v", err)
	}

	// 3. Caller context timeout cleans up pending call entry.
	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := client.Call(shortCtx, "block", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	// 4. SetMaxDirectFrame bounds & SendBinary validation.
	client.SetMaxDirectFrame(0)
	client.SetMaxDirectFrame(1 << 30) // clamped to maxReassembledBytes without int32 sign overflow
	if got := client.maxDirectFrame.Load(); got != maxReassembledBytes {
		t.Fatalf("expected maxDirectFrame clamped to %d, got %d", maxReassembledBytes, got)
	}
	if err := client.SendBinary([]byte("not-magic")); err == nil {
		t.Fatal("expected SendBinary without 0xAE 0x01 magic to fail")
	}

	// 5. Oversized >64MiB chunked payload rejected immediately on send.
	client.SetMaxDirectFrame(maxChunkPayload)
	huge := make([]byte, maxReassembledBytes+10)
	huge[0], huge[1] = BinaryMagic0, BinaryMagic1
	if err := client.SendBinary(huge); err == nil {
		t.Fatal("expected >64MiB payload to be rejected on send")
	}

	// 6. nextMsgID skips reserved 0x7B ('{') and 0xAE top bytes in O(1).
	client.msgSeq.Store(0x7AFFFFFF)
	id1 := client.nextMsgID()
	if byte(id1>>24) == '{' || id1 == 0 {
		t.Fatalf("nextMsgID leaked '{' top byte: %#x", id1)
	}
	client.msgSeq.Store(0xADFFFFFF)
	id2 := client.nextMsgID()
	if byte(id2>>24) == BinaryMagic0 || id2 == 0 {
		t.Fatalf("nextMsgID leaked 0xAE top byte: %#x", id2)
	}

	// 7. Reassembly edge cases: duplicate chunk seq, maxInflightMessages cap, and timeout eviction.
	server.asmMu.Lock()
	server.pending[777] = &reassembly{total: 2, createdAt: time.Now().Add(-2 * reassemblyTimeout), chunks: make([][]byte, 2)}
	server.asmMu.Unlock()
	// Duplicate seq=0 must not complete a 2-fragment message prematurely.
	server.OnFrame(makeTestFrame(888, 0, 2, []byte(`{"type":"event",`)))
	server.OnFrame(makeTestFrame(888, 0, 2, []byte(`{"type":"event",`)))
	server.asmMu.Lock()
	_, staleExists := server.pending[777]
	r888 := server.pending[888]
	server.asmMu.Unlock()
	if staleExists {
		t.Fatal("expected expired reassembly entry 777 to be pruned")
	}
	if r888 == nil || r888.received != 1 {
		t.Fatalf("duplicate seq incremented received count: %+v", r888)
	}

	// 8. Closing server cancels in-flight handler context; closing client unblocks in-flight Call.
	server.Close()
	select {
	case <-handlerCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected server.Close() to cancel in-flight request handler context")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	orphan := NewRPCChannel(func(data []byte) error { return nil }, nil)
	go func() {
		defer wg.Done()
		if err := orphan.Call(context.Background(), MethodPing, nil, nil); err == nil {
			t.Errorf("expected Call on closed channel to fail")
		}
	}()
	time.Sleep(20 * time.Millisecond)
	orphan.Close()
	wg.Wait()

	if err := orphan.Call(context.Background(), MethodPing, nil, nil); err == nil {
		t.Fatal("expected post-Close Call to fail")
	}
	if err := orphan.SendEvent(EventMeshPing, nil); err == nil {
		t.Fatal("expected post-Close SendEvent to fail")
	}
	if err := orphan.SendBinary([]byte{BinaryMagic0, BinaryMagic1, 0, 1}); err == nil {
		t.Fatal("expected post-Close SendBinary to fail")
	}
}

func TestProtocolTypesUniqueNamesAndTCPDialStreamID(t *testing.T) {
	seen := make(map[string]struct{})
	allNames := []string{
		MethodPing, MethodSysInfo, MethodExec, MethodFileRead, MethodFileWrite, MethodFileList,
		MethodSessionCreate, MethodSessionExec, MethodSessionClose, MethodPTYOpen, MethodPTYList,
		MethodPTYAttach, MethodPTYClose, MethodSelfUpgrade, MethodTCPDial, MethodChatSend,
		MethodOTAFetchChunk, MethodOTAStatus, MethodDesktopStart, MethodDesktopStop,
		MethodDesktopClipboard, MethodDesktopAction,
		EventPTYInput, EventPTYOutput, EventPTYResize, EventPTYExit, EventTCPData, EventTCPClose,
		EventTCPAck, EventMeshPacket, EventMeshTopology, EventMeshSignal, EventMeshPing,
		EventMeshPong, EventMeshIP, EventMeshRekey, EventOTAManifest, EventDesktopFrame, EventDesktopInput,
	}
	for _, name := range allNames {
		if name == "" {
			t.Fatal("empty protocol method/event constant")
		}
		if _, dup := seen[name]; dup {
			t.Fatalf("duplicate protocol method/event constant: %q", name)
		}
		seen[name] = struct{}{}
	}

	raw, err := json.Marshal(TCPDialRequest{Address: "127.0.0.1:22", StreamID: "s-custom", TimeoutSec: 5})
	if err != nil {
		t.Fatal(err)
	}
	var decoded TCPDialRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Address != "127.0.0.1:22" || decoded.StreamID != "s-custom" || decoded.TimeoutSec != 5 {
		t.Fatalf("TCPDialRequest JSON round-trip mismatch: %+v", decoded)
	}
}
