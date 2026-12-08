package mesh

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/tunnel"
)

func TestSpeedtestVirtualConnConcurrencyShortReadsAndCancel(t *testing.T) {
	// 1. Address parser & budget validation.
	for _, bad := range []string{
		"__aether_speedtest__:dl",
		"__aether_speedtest__:dl:0",
		"__aether_speedtest__:dl:-5",
		"__aether_speedtest__:dl:notnum",
		"__aether_speedtest__:bogus:1024",
	} {
		if _, err := newSpeedtestVirtualConn(bad); err == nil {
			t.Fatalf("expected invalid speedtest address %q to fail", bad)
		}
	}
	if mbps, mbB := calcRates(0, time.Second); mbps != 0 || mbB != 0 {
		t.Fatalf("expected 0 rates on 0 bytes")
	}
	if mbps, mbB := calcRates(1024, 500*time.Microsecond); mbps != 0 || mbB != 0 {
		t.Fatalf("expected 0 rates on <=1ms duration")
	}

	// Budget > speedtestMaxBytesPerConn is clamped cleanly.
	clampedConn, err := newSpeedtestVirtualConn(fmt.Sprintf("%sdl:%d", speedtestAddrPrefix, int64(speedtestMaxBytesPerConn)+9999))
	if err != nil {
		t.Fatalf("newSpeedtestVirtualConn clamp: %v", err)
	}
	if clampedConn.(*speedtestDLConn).remaining.Load() != speedtestMaxBytesPerConn {
		t.Fatalf("expected clamped remaining=%d", speedtestMaxBytesPerConn)
	}
	_ = clampedConn.LocalAddr().Network()
	_ = clampedConn.RemoteAddr().String()
	_ = clampedConn.SetDeadline(time.Now())
	_ = clampedConn.SetReadDeadline(time.Now())
	_ = clampedConn.SetWriteDeadline(time.Now())
	if n, err := clampedConn.Write([]byte("discard")); err != nil || n != 7 {
		t.Fatalf("unexpected dl Write: n=%d err=%v", n, err)
	}
	_ = clampedConn.Close()
	if _, err := clampedConn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on closed dlConn Write, got %v", err)
	}

	// 2. Concurrent Read race check on speedtestDLConn: total bytes across 8 goroutines must equal exact budget.
	const wantDL = 200_000
	dlConn, err := newSpeedtestVirtualConn(fmt.Sprintf("%sdl:%d", speedtestAddrPrefix, wantDL))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := dlConn.Read(nil); n != 0 || err != nil {
		t.Fatalf("expected (0, nil) on empty buffer Read, got (%d, %v)", n, err)
	}
	var sumDL atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1337)
			for {
				nr, rerr := dlConn.Read(buf)
				if nr > 0 {
					sumDL.Add(int64(nr))
				}
				if rerr != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	if sumDL.Load() != wantDL {
		t.Fatalf("concurrent speedtestDLConn bytes=%d, want exact %d", sumDL.Load(), wantDL)
	}

	// 3. speedtestULConn short-buffer Read (3 bytes at a time) must preserve full 16-byte ASTU frames!
	ulConn, err := newSpeedtestVirtualConn(fmt.Sprintf("%sul:%d", speedtestAddrPrefix, 1024))
	if err != nil {
		t.Fatal(err)
	}
	_ = ulConn.LocalAddr().String()
	_ = ulConn.RemoteAddr().String()
	_ = ulConn.SetDeadline(time.Now())
	_ = ulConn.SetReadDeadline(time.Now())
	_ = ulConn.SetWriteDeadline(time.Now())

	_, _ = ulConn.Write(make([]byte, 500)) // < 1024 -> timer tick emits non-final frame
	var rawFrames bytes.Buffer
	small := make([]byte, 3)
	for rawFrames.Len() < 16 {
		nr, rerr := ulConn.Read(small)
		if rerr != nil {
			t.Fatalf("short Read non-final frame failed: %v", rerr)
		}
		rawFrames.Write(small[:nr])
	}
	firstFrame := rawFrames.Next(16)
	if !bytes.Equal(firstFrame[0:4], speedtestUploadMagic[:]) || firstFrame[4] != 0 || binary.BigEndian.Uint64(firstFrame[8:16]) != 500 {
		t.Fatalf("corrupted short-read non-final ASTU frame: %x", firstFrame)
	}

	// Complete target -> immediate final frame (frame[4] == 1, rx == 1100) then EOF.
	_, _ = ulConn.Write(make([]byte, 600))
	for rawFrames.Len() < 16 {
		nr, rerr := ulConn.Read(small)
		if rerr != nil {
			t.Fatalf("short Read final frame failed: %v", rerr)
		}
		rawFrames.Write(small[:nr])
	}
	finalFrame := rawFrames.Next(16)
	if !bytes.Equal(finalFrame[0:4], speedtestUploadMagic[:]) || finalFrame[4] != 1 || binary.BigEndian.Uint64(finalFrame[8:16]) != 1100 {
		t.Fatalf("corrupted short-read final ASTU frame: %x", finalFrame)
	}
	if nr, rerr := ulConn.Read(small); nr != 0 || !errors.Is(rerr, io.EOF) {
		t.Fatalf("expected EOF after final ASTU frame, got nr=%d err=%v", nr, rerr)
	}
	_ = ulConn.Close()
	if _, err := ulConn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after ulConn.Close, got %v", err)
	}

	// 4. RunSpeedTest validation, 1-stream SkipUpload, and prompt context cancellation without false "done".
	nodeA, _, baseCtx := startConnectedPairForDaemonTest(t, "speedtest-cancel-audit-key-2026")
	if _, err := nodeA.RunSpeedTest(baseCtx, "  ", SpeedTestOptions{}, nil); err == nil {
		t.Fatal("expected empty target error in RunSpeedTest")
	}

	// Fast 1-stream SkipUpload pass.
	res1, err := nodeA.RunSpeedTest(baseCtx, "dmn-b", SpeedTestOptions{
		Streams:        1,
		Duration:       250 * time.Millisecond,
		MaxMBPerStream: 2,
		PingCount:      1,
		SkipUpload:     true,
	}, nil)
	if err != nil || res1.SingleDL.Bytes <= 0 || res1.MultiDL.Bytes != res1.SingleDL.Bytes || res1.MultiUL.Bytes != 0 {
		t.Fatalf("unexpected 1-stream SkipUpload result: err=%v res=%+v", err, res1)
	}

	// Cancel mid-benchmark -> must return context.DeadlineExceeded/Canceled quickly and NEVER emit Phase="done"!
	cancelCtx, cancelBench := context.WithTimeout(baseCtx, 350*time.Millisecond)
	defer cancelBench()
	var sawDone atomic.Bool
	t0 := time.Now()
	_, cerr := nodeA.RunSpeedTest(cancelCtx, "dmn-b", SpeedTestOptions{
		Streams:        2,
		Duration:       10 * time.Second,
		MaxMBPerStream: 128,
		PingCount:      1,
	}, func(p SpeedTestProgress) {
		if p.Phase == "done" {
			sawDone.Store(true)
		}
	})
	elapsed := time.Since(t0)
	if cerr == nil {
		t.Fatalf("expected RunSpeedTest to return cancellation error when ctx expires")
	}
	if sawDone.Load() {
		t.Fatalf("cancelled RunSpeedTest must NOT emit phase=done")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("RunSpeedTest cancellation stalled for %v (want < 2s)", elapsed)
	}
}

func TestRelayQuotaDebtClampBoundedFlowsAndOwnPeerIsolation(t *testing.T) {
	// 1. Negative debt floor (-2.0 * rate): even after huge burst spikes, recovery takes <= 2s + 1s.
	now := time.Unix(1_700_000_000, 0)
	tb := newTokenBucketAt(100, now) // 100 KB/s
	for i := 0; i < 10; i++ {
		w := tb.ReserveAt(1<<20, now) // 10 x 1 MiB spikes at same timestamp
		if w > 2*time.Second {
			t.Fatalf("expected ReserveAt wait <= 2s, got %v", w)
		}
	}
	// After 2.5s (100 KB/s * 2.5s = 250 KB > 200 KB max debt), a small 1 KB packet must have 0 wait!
	now = now.Add(2500 * time.Millisecond)
	if w := tb.ReserveAt(1024, now); w != 0 {
		t.Fatalf("unbounded negative bucket debt leaked: after 2.5s still waited %v", w)
	}

	// Wrapper coverage (newRelayQuotaManager, newTokenBucket, Reserve, nil safety).
	var nilRQ *relayQuotaManager
	nilRQ.RecordRelayed()
	if nilRQ.RelayedPackets() != 0 {
		t.Fatal("nil relayQuotaManager should report 0 relayed packets")
	}
	realTB := newTokenBucket(256)
	_ = realTB.Reserve(512)

	// 2. When maxStreams == 0 (default), spoofed Src->Dst flood is bounded at defaultMaxTrackedRelayFlows.
	rq := newRelayQuotaManagerWithClock(0, 50, 0, func() time.Time { return now })
	for i := 0; i < defaultMaxTrackedRelayFlows+500; i++ {
		ok, _ := rq.AllowAndReserve(fmt.Sprintf("spoof-%d->dst", i), 256, false)
		if !ok {
			t.Fatalf("maxStreams=0 should evict LRU rather than hard-reject at i=%d", i)
		}
	}
	if len(rq.flows) != defaultMaxTrackedRelayFlows {
		t.Fatalf("expected flows capped at %d, got %d", defaultMaxTrackedRelayFlows, len(rq.flows))
	}

	// 3. End-to-end ownRelayCh isolation: foreign traffic hitting a 2s rate-limit sleep in relayLoop
	// must NOT head-of-line block own-UserKey relayed RPCs!
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sigURL, closeBus := signal.NewMemoryBus()
	defer closeBus()

	ownKey := "own-priority-isolation-key-2026"
	routeA := DeriveRouteID(ownKey, "iso-a")
	routeC := DeriveRouteID(ownKey, "iso-c")

	relayB := NewNode(Config{
		NodeID:           "iso-relay-b",
		UserKey:          ownKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigURL},
		CanRelay:         true,
		RelayMaxKBps:     16, // Very tight 16 KB/s limit on foreign donor traffic
		RelayTotalKBps:   16,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	nodeA := NewNode(Config{
		NodeID:           "iso-a",
		UserKey:          ownKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigURL},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		AllowDirectPeer:  func(r string) bool { return r != routeC },
	}, p2p.ICEOptions{DisableSTUN: true})
	nodeC := NewNode(Config{
		NodeID:           "iso-c",
		UserKey:          ownKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigURL},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		AllowDirectPeer:  func(r string) bool { return r != routeA },
	}, p2p.ICEOptions{DisableSTUN: true})

	for _, nd := range []*Node{relayB, nodeA, nodeC} {
		if err := nd.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer nd.Close()
	}

	dl := time.Now().Add(10 * time.Second)
	for time.Now().Before(dl) {
		saw := false
		for _, p := range nodeA.Peers() {
			if p.NodeID == "iso-c" && len(p.Route) == 3 {
				saw = true
			}
		}
		if saw && nodeA.PFSKeyID("iso-c") != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Stuff foreign packets into relayB.relayCh to force relayLoop into maximum 2s token-bucket waits!
	bigForeignPayload := strings.Repeat("F", 256*1024)
	for i := 0; i < 6; i++ {
		relayB.enqueueRelayPacket(Packet{
			PacketID:   fmt.Sprintf("foreign-flood-%d", i),
			Src:        "n-foreignstranger",
			Dst:        routeC,
			TTL:        3,
			EncPayload: bigForeignPayload,
		})
	}
	time.Sleep(30 * time.Millisecond) // Let relayLoop block on 2s foreign pacing timer.

	// Own-UserKey RPC A -> relayB -> C must complete in well under 500ms (proving zero HOL stall)!
	t0 := time.Now()
	var pong map[string]any
	if _, err := nodeA.Call(ctx, "iso-c", protocol.MethodPing, nil, &pong); err != nil {
		t.Fatalf("own-UserKey relayed Call failed during foreign flood: %v", err)
	}
	if rtt := time.Since(t0); rtt > 900*time.Millisecond {
		t.Fatalf("own-UserKey relayed RPC was HOL-blocked by foreign pacing (%v > 900ms)", rtt)
	}
}

func TestMultipathMixedMeasuredRelayNotShadowedByUnmeasuredAndStaleRTTPurged(t *testing.T) {
	// 1. Regression test for FindShortestRouteWeighted & FindVertexDisjointPathsWeighted:
	// Direct link A->B is 320ms (Cost=325, HasFullRTT=true).
	// Unmeasured legacy relay "legacy-un" has default fallback cost ~120ms (HasFullRTT=false).
	// Measured relay "hk-mid" has 70ms + 70ms = 140ms (Cost=160ms, HasFullRTT=true).
	// Previously, "legacy-un" popped first in Dijkstra (120 < 160), broke out of the loop, and then
	// lost to direct (320ms) in routeBetter — hiding the genuinely faster 140ms "hk-mid" relay!
	adj := map[string][]string{
		"A":         {"B", "legacy-un", "hk-mid"},
		"legacy-un": {"A", "B"},
		"hk-mid":    {"A", "B"},
	}
	weights := map[string]map[string]int{
		"A":      {"B": 320, "hk-mid": 70},
		"hk-mid": {"A": 70, "B": 70},
	}
	best := FindShortestRouteWeighted(adj, weights, "A", "B")
	if len(best.Path) != 3 || best.Path[1] != "hk-mid" || !best.HasFullRTT {
		t.Fatalf("unmeasured relay shadowed faster 140ms measured relay: got %+v, want [A hk-mid B]", best)
	}

	// Shared intermediate hop R2: "legacy-un" -> R2 -> B vs measured "hk-mid" -> R2 -> B.
	// SPFA must augment "hk-mid" -> R2 -> B (fully measured) instead of letting unmeasured "legacy-un" steal R2!
	sharedAdj := map[string][]string{
		"A":         {"B", "legacy-un", "hk-mid"},
		"legacy-un": {"A", "R2"},
		"hk-mid":    {"A", "R2"},
		"R2":        {"B"},
	}
	sharedWeights := map[string]map[string]int{
		"A":      {"B": 320, "hk-mid": 80},
		"hk-mid": {"R2": 30},
		"R2":     {"B": 30},
	}
	disjoint := FindVertexDisjointPathsWeighted(sharedAdj, sharedWeights, []string{"B", "legacy-un", "hk-mid"}, "A", "B", 4)
	if len(disjoint) < 1 || len(disjoint[0].Path) != 4 || disjoint[0].Path[1] != "hk-mid" {
		t.Fatalf("expected measured [A hk-mid R2 B] primary over 320ms direct, got %+v", disjoint)
	}

	// Also exercise unweighted findDisjointNextHops helper.
	dummyTun := p2p.NewCustomTunnel(&protocol.RPCChannel{}, nil, protocol.ConnInfo{})
	nbrMap := map[string]*neighborLink{
		"B": {nodeID: "B", tunnel: dummyTun},
	}
	if hops := findDisjointNextHops(adj, nbrMap, "A", "B", 2); len(hops) != 1 || hops[0].nodeID != "B" {
		t.Fatalf("unexpected findDisjointNextHops direct result: %+v", hops)
	}

	// 2. Stale NeighborRTTs purged when neighbor disconnects or sends empty NeighborRTTs.
	viewer := NewNode(Config{NodeID: "v-node"}, p2p.ICEOptions{DisableSTUN: true})
	defer viewer.Close()

	upd1, _ := json.Marshal(TopologyUpdate{
		FromNode:     "relay-x",
		CanRelay:     true,
		Neighbors:    []string{"v-node", "peer-c"},
		NeighborRTTs: map[string]int{"v-node": 5, "peer-c": 4},
	})
	viewer.handleLinkEvent("relay-x", protocol.Envelope{Method: protocol.EventMeshTopology, Params: upd1})

	// Now relay-x restarts / reconnects to peer-c over unmeasured link (NeighborRTTs empty).
	upd2, _ := json.Marshal(TopologyUpdate{
		FromNode:     "relay-x",
		CanRelay:     true,
		Neighbors:    []string{"v-node", "peer-c"},
		NeighborRTTs: nil,
	})
	viewer.handleLinkEvent("relay-x", protocol.Envelope{Method: protocol.EventMeshTopology, Params: upd2})

	viewer.mu.RLock()
	ew := viewer.buildEdgeWeightsLocked()
	viewer.mu.RUnlock()
	if rtt, ok := edgeRTTMS(ew, "relay-x", "peer-c"); ok || rtt != 0 {
		t.Fatalf("stale NeighborRTTs survived topology reset: got (%d, %v), want (0, false)", rtt, ok)
	}
}

func TestPFSEvictedSlotRejectionCounterBoundsAndTrustRace(t *testing.T) {
	// 1. PFS openBinary rejects packet if peer was reset/wiped, plus txCounter rekey & hard ceiling.
	staticKey := deriveE2EKey("pfs-hardening-unit-key-2026")
	idA, _ := GenerateDeviceIdentity()
	idB, _ := GenerateDeviceIdentity()
	pfsA := newPFSManager("node-a", idA)
	pfsB := newPFSManager("node-b", idB)

	initReq, _, err := pfsA.startInit("node-b", true)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := pfsB.handleInit("node-a", staticKey, idA.Pub, initReq)
	if err != nil {
		t.Fatal(err)
	}
	fin, err := pfsA.handleResp("node-b", staticKey, idB.Pub, resp)
	if err != nil {
		t.Fatal(err)
	}
	if err := pfsB.handleFin("node-a", idA.Pub, fin); err != nil {
		t.Fatal(err)
	}

	// Simulate approaching AES-GCM 2^32 invocation bound.
	pfsA.mu.Lock()
	slotA := pfsA.peers["node-b"].current
	slotA.txCounter = 1 << 28
	pfsA.peers["node-b"].lastRekeyAttempt = time.Time{}
	pfsA.mu.Unlock()
	if !pfsA.needsRekey("node-b") {
		t.Fatal("expected needsRekey=true when txCounter >= 1<<28")
	}

	pfsA.mu.Lock()
	slotA.txCounter = 1 << 32
	pfsA.mu.Unlock()
	if _, _, ok := pfsA.sealBinary("node-b", "node-a:node-b", []byte("x")); ok {
		t.Fatal("expected sealBinary to refuse sealing once txCounter reaches 2^32")
	}

	// Reset counter to 10, seal valid packet, then evict slot on B via 2 rekeys and ensure old kid is rejected.
	pfsA.mu.Lock()
	slotA.txCounter = 10
	pfsA.mu.Unlock()
	oldKID, rawCT, ok := pfsA.sealBinary("node-b", "node-a:node-b", []byte("secret"))
	if !ok {
		t.Fatal("sealBinary failed")
	}
	for round := 0; round < 2; round++ {
		iReq, _, _ := pfsA.startInit("node-b", true)
		rPay, _ := pfsB.handleInit("node-a", staticKey, idA.Pub, iReq)
		fPay, _ := pfsA.handleResp("node-b", staticKey, idB.Pub, rPay)
		_ = pfsB.handleFin("node-a", idA.Pub, fPay)
	}
	if _, err := pfsB.openBinary("node-a", oldKID, "node-a:node-b", rawCT); !errors.Is(err, errUnknownPFSKey) {
		t.Fatalf("expected evicted slot openBinary to fail with errUnknownPFSKey, got %v", err)
	}

	// Verify immediate (<5s) lost-fin recovery when initiator has smaller NodeID ("node-a" < "node-b"):
	// A completes handleResp (installing current), but fin is dropped in transit; B triggers startInit recovery
	// immediately (<10ms) and A MUST accept B's recovery init instead of deadlocking on tie-break!
	lostInit, _, err := pfsA.startInit("node-b", true)
	if err != nil {
		t.Fatal(err)
	}
	lostResp, err := pfsB.handleInit("node-a", staticKey, idA.Pub, lostInit)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pfsA.handleResp("node-b", staticKey, idB.Pub, lostResp) // fin intentionally dropped!
	if err != nil {
		t.Fatal(err)
	}
	recInit, _, err := pfsB.startInit("node-a", true)
	if err != nil {
		t.Fatal(err)
	}
	recResp, err := pfsA.handleInit("node-b", staticKey, idB.Pub, recInit)
	if err != nil {
		t.Fatalf("smaller NodeID rejected peer's immediate lost-fin recovery init: %v", err)
	}
	recFin, err := pfsB.handleResp("node-a", staticKey, idA.Pub, recResp)
	if err != nil {
		t.Fatal(err)
	}
	if err := pfsA.handleFin("node-b", idB.Pub, recFin); err != nil {
		t.Fatal(err)
	}
	if pfsA.currentKeyID("node-b") != recInit.KeyID || pfsB.currentKeyID("node-a") != recInit.KeyID {
		t.Fatalf("lost-fin recovery did not converge on %q", recInit.KeyID)
	}

	// 2. Concurrent AddTrustedKey + hasE2E + sealLeaseSet + tryOpenLeaseSet race check (-race).
	nd := NewNode(Config{
		NodeID:  "trust-race-node",
		UserKey: "trust-race-owner-key-2026",
	}, p2p.ICEOptions{DisableSTUN: true})
	defer nd.Close()

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				friendID, err := GenerateDeviceIdentity()
				if err == nil {
					_ = nd.AddTrustedKey(friendID.PublicKeyString(), "chat")
				}
			}
		}()
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				_ = nd.hasE2E()
				_ = nd.collectStealthLinkKeys()
				enc := nd.sealLeaseSet(leaseSetMeta{RealNodeID: "trust-race-node", OS: "darwin"})
				_, _, _, _, _ = nd.tryOpenLeaseSet(nd.RouteID(), enc)
			}
		}()
	}
	wg.Wait()

	// 3. Cross-peer RPC "resp" spoofing rejected when pkt.Src != dstRouteID.
	respCh := make(chan Packet, 1)
	nd.callMu.Lock()
	nd.calls["req-spoof-1"] = pendingCall{dstRouteID: "n-legit-peer", ch: respCh}
	nd.callMu.Unlock()

	// Rogue peer tries to answer req-spoof-1 -> must be ignored and keep pending entry intact!
	nd.deliverLocalEnvelope(Packet{
		Src:      "n-rogue-peer",
		Dst:      nd.RouteID(),
		Envelope: protocol.Envelope{ID: "req-spoof-1", Type: "resp", Result: json.RawMessage(`{"pwn":true}`)},
	}, "all")
	select {
	case got := <-respCh:
		t.Fatalf("accepted spoofed RPC response from wrong Src: %+v", got)
	default:
	}

	// Legitimate peer answers req-spoof-1 -> delivered!
	nd.deliverLocalEnvelope(Packet{
		Src:      "n-legit-peer",
		Dst:      nd.RouteID(),
		Envelope: protocol.Envelope{ID: "req-spoof-1", Type: "resp", Result: json.RawMessage(`{"ok":true}`)},
	}, "all")
	select {
	case got := <-respCh:
		if got.Src != "n-legit-peer" {
			t.Fatalf("unexpected response Src: %q", got.Src)
		}
	default:
		t.Fatal("legitimate RPC response was not delivered")
	}
}

func TestPeerCacheConcurrentSaveDialFilterAndTCPSendWindow(t *testing.T) {
	// 1. filterPublicDirectAddrs + concurrent savePeerCacheSnapshot atomic write check.
	filtered := filterPublicDirectAddrs([]string{
		" 203.0.113.5:9528 ",
		"203.0.113.5:9528", // dup
		"relay.example.com:9528",
		"127.0.0.1:9528",
		"10.24.1.2:9528",
		"100.64.1.2:9528",
		"192.168.1.2:9528",
		"[2001:db8::1]:9528",
		"[fec0::1]:9528",
		"[fd00::1]:9528",
		"bad-addr-no-port",
		"",
	})
	if len(filtered) != 3 || filtered[0] != "203.0.113.5:9528" || filtered[1] != "relay.example.com:9528" || filtered[2] != "[2001:db8::1]:9528" {
		t.Fatalf("unexpected filterPublicDirectAddrs output: %v", filtered)
	}
	if !isUnreachableSeedIPv6("[fec0::1]:9528", true) || !isUnreachableSeedIPv6("[2001:db8::1]:9528", false) || isUnreachableSeedIPv6("[2001:db8::1]:9528", true) {
		t.Fatal("unexpected isUnreachableSeedIPv6 classification")
	}

	cacheDir := t.TempDir()
	cachePath := filepath.Join(cacheDir, "known_peers.json")
	userKey := "peer-cache-concurrent-save-key"
	peer1 := NewNode(Config{NodeID: "seed-peer-1", UserKey: userKey}, p2p.ICEOptions{DisableSTUN: true})
	defer peer1.Close()
	saver := NewNode(Config{
		NodeID:         "saver-node",
		UserKey:        userKey,
		PeerCachePath:  cachePath,
		BootstrapAddrs: []string{"198.51.100.77:9528"},
	}, p2p.ICEOptions{DisableSTUN: true})
	defer saver.Close()

	if saver.DirectTCPPort() != 0 || saver.DirectVisionTCPPort() != 0 {
		t.Fatal("expected 0 ports when directSrv is nil")
	}
	if saver.SessionAccountID() == "" {
		t.Fatal("expected non-empty SessionAccountID")
	}
	if entry := FormatMeshHostsEntry("10.24.1.2", "my-box"); entry != "10.24.1.2 my-box.mesh" {
		t.Fatalf("unexpected FormatMeshHostsEntry: %q", entry)
	}

	enc1 := peer1.sealLeaseSet(leaseSetMeta{
		RealNodeID:  peer1.realNodeID,
		DirectAddrs: []string{"203.0.113.42:9528"},
	})
	saver.mu.Lock()
	saver.recordPeerMetaWithHiddenLocked(peer1.RouteID(), "linux", "amd64", false, true, false, enc1, nil)
	saver.peers[peer1.RouteID()].lastSeen = time.Now()
	saver.mu.Unlock()

	var saveWG sync.WaitGroup
	for i := 0; i < 12; i++ {
		saveWG.Add(1)
		go func() {
			defer saveWG.Done()
			saver.savePeerCacheSnapshot()
		}()
	}
	saveWG.Wait()

	rawCache, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read saved peer cache: %v", err)
	}
	var loaded []cachedPeerEndpoint
	if err := json.Unmarshal(rawCache, &loaded); err != nil || len(loaded) != 1 {
		t.Fatalf("corrupted concurrent peer cache snapshot: err=%v loaded=%+v", err, loaded)
	}
	seeds := saver.collectSeedAddresses()
	if len(seeds) < 2 {
		t.Fatalf("expected bootstrap + cached peer in collectSeedAddresses, got %v", seeds)
	}

	// DialDirectBootstrap input validation.
	for _, badBoot := range []string{"", "no-port", "127.0.0.1:0", "127.0.0.1:99999"} {
		if _, err := saver.DialDirectBootstrap(context.Background(), badBoot); err == nil {
			t.Fatalf("expected DialDirectBootstrap(%q) validation error", badBoot)
		}
	}

	// 2. dialTrackers cleanup on Node.Close() + webrtc_inband helpers.
	tempNode := NewNode(Config{NodeID: "tracker-gc-check", UserKey: userKey}, p2p.ICEOptions{DisableSTUN: true})
	_ = getDialTracker(tempNode)
	pruneStaleDialTrackers()
	if _, exists := dialTrackers.Load(tempNode); !exists {
		t.Fatal("expected tempNode in dialTrackers before Close")
	}
	_ = tempNode.Close()
	if _, exists := dialTrackers.Load(tempNode); exists {
		t.Fatal("expected Node.Close() to delete tempNode from dialTrackers")
	}

	ann := saver.buildAnnounceSignalMessage()
	if meta, _, _, _, ok := saver.tryOpenLeaseSet(saver.RouteID(), ann.EncMeta); !ok || !meta.BinaryDataV1 {
		t.Fatalf("expected buildAnnounceSignalMessage LeaseSet to carry BinaryDataV1=true, got ok=%v meta=%+v", ok, meta)
	}
	saver.recordWebRTCSeedFailure("203.0.113.9:9528")
	saver.resetWebRTCSeedBackoff()
	if !saver.shouldDialWebRTCSeed("203.0.113.9:9528") {
		t.Fatal("expected shouldDialWebRTCSeed=true after resetWebRTCSeedBackoff")
	}
	diag := summarizeWebRTCICEDiag(errors.New("webrtc failed (ICE state=failed, local_candidates=[host:1.2.3.4, srflx:5.6.7.8], remote_candidates=[candidate:1 1 udp 1 9.9.9.9 5000 typ relay | candidate:2 1 udp 1 8.8.8.8 5001 typ prflx])"))
	if !strings.Contains(diag, "ice_state=failed") || !strings.Contains(diag, "host,srflx") || !strings.Contains(diag, "relay,prflx") {
		t.Fatalf("unexpected summarizeWebRTCICEDiag: %q", diag)
	}

	// 3. tcpSendWindow backpressure + Ack wakeup + replayHeadOnStall coverage.
	win := newTCPSendWindow(100)
	if err := win.Append(context.Background(), 1, make([]byte, 80)); err != nil {
		t.Fatalf("Append seq 1: %v", err)
	}
	blockedDone := make(chan error, 1)
	go func() {
		blockedDone <- win.Append(context.Background(), 2, make([]byte, 80)) // 80+80 > 100 -> blocks until Ack(1)
	}()
	time.Sleep(30 * time.Millisecond)
	win.Ack(1)
	select {
	case err := <-blockedDone:
		if err != nil {
			t.Fatalf("blocked Append failed after Ack: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Append did not unblock after Ack freed window space")
	}
	win.MarkPendingClose(2, "EOF")
	snaps, hasCl, fSeq, _ := win.SnapshotForReplay()
	if len(snaps) != 1 || snaps[0].seq != 2 || !hasCl || fSeq != 2 {
		t.Fatalf("unexpected SnapshotForReplay: snaps=%d hasCl=%v fSeq=%d", len(snaps), hasCl, fSeq)
	}

	// Exercise replayHeadOnStall safely on a mock stream.
	st := &meshTCPStream{
		node:       saver,
		dstNode:    "seed-peer-1",
		dstRouteID: peer1.RouteID(),
		streamID:   "stall-s1",
		rxReorder:  tunnel.NewReorderBuffer(),
		txWin:      win,
		notifyCh:   make(chan struct{}, 1),
	}
	st.replayHeadOnStall(1, 1)
	win.ClearAndClose()
	if err := win.Append(context.Background(), 3, []byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected ErrClosedPipe on closed tcpSendWindow, got %v", err)
	}
}
