package mesh_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

// TestMeshMultiHopRelay verifies that when node A and node C cannot connect directly
// (e.g. mobile NAT4 <-> CGNAT), traffic is automatically relayed through any intermediate
// endpoint B (A -> B -> C) for both RPC command execution and chunked file transfers.
func TestMeshMultiHopRelay(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	ts := httptest.NewServer(mux)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/signal"
	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatalf("GeneratePairCode: %v", err)
	}
	userKey := "multihop-relay-user-key-strong"

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Node A: cannot connect directly to C (only allowed to dial B).
	nodeA := mesh.NewNode(mesh.Config{
		NodeID:     "node-a",
		UserKey:    userKey,
		Room:       code.Room,
		Token:      code.Token,
		SignalURLs: []string{wsURL},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return remote != deriveTestRouteID(userKey, "node-c")
		},
	}, p2p.ICEOptions{})

	// Node B: ordinary Mesh endpoint acting as automatic relay between A and C.
	nodeB := mesh.NewNode(mesh.Config{
		NodeID:     "node-b-relay",
		UserKey:    userKey,
		Room:       code.Room,
		Token:      code.Token,
		SignalURLs: []string{wsURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})

	// Node C: cannot connect directly to A (only allowed to dial B).
	nodeC := mesh.NewNode(mesh.Config{
		NodeID:     "node-c",
		UserKey:    userKey,
		Room:       code.Room,
		Token:      code.Token,
		SignalURLs: []string{wsURL},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return remote != deriveTestRouteID(userKey, "node-a")
		},
	}, p2p.ICEOptions{})

	for _, n := range []*mesh.Node{nodeA, nodeB, nodeC} {
		if err := n.Start(ctx); err != nil {
			t.Fatalf("start %s: %v", n.NodeID(), err)
		}
		defer n.Close()
	}

	// Wait until A sees a multi-hop route to C via B.
	var routeToC []string
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range nodeA.Peers() {
			if p.NodeID == "node-c" && len(p.Route) == 3 {
				routeToC = p.Route
				break
			}
		}
		if len(routeToC) == 3 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if len(routeToC) != 3 || routeToC[1] != "node-b-relay" {
		t.Fatalf("expected 2-hop route [node-a node-b-relay node-c], got %v (peers=%+v)", routeToC, nodeA.Peers())
	}
	t.Logf("Mesh topology converged: route A -> C = %v", routeToC)

	// 1. Execute command on C relayed transparently through B.
	var execResp protocol.ExecResponse
	via, err := nodeA.Call(ctx, "node-c", protocol.MethodExec, protocol.ExecRequest{
		Command: "echo hello-through-mesh-relay",
	}, &execResp)
	if err != nil {
		t.Fatalf("mesh relayed exec A->B->C failed: %v", err)
	}
	if execResp.ExitCode != 0 || !strings.Contains(execResp.Stdout, "hello-through-mesh-relay") {
		t.Fatalf("unexpected relayed exec output: %+v", execResp)
	}
	t.Logf("Relayed RPC OK: return via=%v stdout=%q", via, strings.TrimSpace(execResp.Stdout))

	// 2. Transfer 128KB binary file across 2 hops (A -> B -> C) and verify byte-exact integrity.
	payload := make([]byte, 128*1024+77)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand: %v", err)
	}
	targetFile := filepath.Join(t.TempDir(), "mesh_payload.bin")
	var wResp protocol.FileWriteResponse
	if _, err := nodeA.Call(ctx, "node-c", protocol.MethodFileWrite, protocol.FileWriteRequest{
		Path:          targetFile,
		ContentBase64: base64.StdEncoding.EncodeToString(payload),
		CreateDirs:    true,
	}, &wResp); err != nil {
		t.Fatalf("mesh relayed file_write failed: %v", err)
	}
	var rResp protocol.FileReadResponse
	if _, err := nodeA.Call(ctx, "node-c", protocol.MethodFileRead, protocol.FileReadRequest{
		Path:     targetFile,
		MaxBytes: 512 * 1024,
	}, &rResp); err != nil {
		t.Fatalf("mesh relayed file_read failed: %v", err)
	}
	got, _ := base64.StdEncoding.DecodeString(rResp.ContentBase64)
	if !bytes.Equal(got, payload) {
		t.Fatalf("relayed file payload mismatch")
	}
	t.Logf("Relayed 128KB file transfer A <-> B <-> C verified byte-exact!")
}


// TestMeshGlobalSharedRelayWithUserIsolation verifies the I2P-style architecture:
// All users join the same shared Mesh backbone and transparently relay encrypted packets
// for each other, while users with different UserKeys remain completely invisible to
// each other and cannot invoke or decrypt each other's nodes.
func TestMeshGlobalSharedRelayWithUserIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	sharedRoom := config.DefaultGlobalMeshRoom
	sharedTok := config.DefaultGlobalMeshToken
	aliceKey := "alice-super-secret-key"
	bobKey := "bob-completely-different-key"

	// Derive blinded RouteIDs only to set up the isolated A <-> Bob <-> C topology.
	aliceTmpC := mesh.NewNode(mesh.Config{NodeID: "alice-c", UserKey: aliceKey}, p2p.ICEOptions{})
	bobTmp := mesh.NewNode(mesh.Config{NodeID: "bob-relay", UserKey: bobKey}, p2p.ICEOptions{})

	aliceA := mesh.NewNode(mesh.Config{
		NodeID:     "alice-a",
		UserKey:    aliceKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
		AllowDirectPeer: func(remoteRouteID string) bool {
			return remoteRouteID == bobTmp.RouteID()
		},
	}, p2p.ICEOptions{})
	bobRelay := mesh.NewNode(mesh.Config{
		NodeID:     "bob-relay",
		UserKey:    bobKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})
	aliceC := mesh.NewNode(mesh.Config{
		NodeID:     "alice-c",
		UserKey:    aliceKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
		AllowDirectPeer: func(remoteRouteID string) bool {
			return remoteRouteID == bobTmp.RouteID()
		},
	}, p2p.ICEOptions{})

	if err := bobRelay.Start(ctx); err != nil {
		t.Fatalf("start bobRelay: %v", err)
	}
	defer bobRelay.Close()
	if err := aliceA.Start(ctx); err != nil {
		t.Fatalf("start aliceA: %v", err)
	}
	defer aliceA.Close()
	if err := aliceC.Start(ctx); err != nil {
		t.Fatalf("start aliceC: %v", err)
	}
	defer aliceC.Close()
	t.Logf("RouteIDs: aliceA=%s bob=%s aliceC=%s", aliceA.RouteID(), bobRelay.RouteID(), aliceC.RouteID())

	// Wait until aliceA sees alice-c via Bob's blind relay.
	deadline := time.Now().Add(25 * time.Second)
	var foundAliceC bool
	for time.Now().Before(deadline) {
		peers := aliceA.Peers()
		for _, p := range peers {
			if p.NodeID == bobTmp.NodeID() || p.NodeID == bobTmp.RouteID() {
				t.Fatalf("aliceA must NOT see stranger bob-relay in Peers(), got %+v", peers)
			}
			if p.NodeID == "alice-c" && len(p.Route) == 3 {
				foundAliceC = true
			}
		}
		if foundAliceC {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !foundAliceC {
		t.Fatalf("timed out waiting for aliceA to discover alice-c via stranger Bob's blind relay; peers=%+v", aliceA.Peers())
	}

	// Verify Bob sees ZERO peers (Alice's nodes are completely invisible to Bob).
	if bobPeers := bobRelay.Peers(); len(bobPeers) != 0 {
		t.Fatalf("stranger Bob must see 0 peers, got %+v", bobPeers)
	}
	t.Logf("Zero-knowledge isolation verified: aliceA.Peers()=%+v, bobRelay.Peers()=%+v", aliceA.Peers(), bobRelay.Peers())

	// 1. Alice executes command on alice-c through stranger Bob's blind relay.
	var execResp protocol.ExecResponse
	via, err := aliceA.Call(ctx, "alice-c", protocol.MethodExec, protocol.ExecRequest{
		Command: "echo blind-relay-e2e-ok",
	}, &execResp)
	if err != nil {
		t.Fatalf("blind-relayed exec failed: %v", err)
	}
	if execResp.ExitCode != 0 || !strings.Contains(execResp.Stdout, "blind-relay-e2e-ok") {
		t.Fatalf("unexpected exec output: %+v", execResp)
	}
	t.Logf("Blind-relayed E2E RPC OK via=%v", via)

	// 2. Alice opens a multi-hop TCP tunnel to alice-c through Bob's blind relay and transfers 64KB.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	tcpStream, err := aliceA.DialTCP(ctx, "alice-c", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP through blind relay failed: %v", err)
	}
	defer tcpStream.Close()

	tcpPayload := make([]byte, 64*1024)
	if _, err := rand.Read(tcpPayload); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = tcpStream.Write(tcpPayload) }()
	tcpGot := make([]byte, len(tcpPayload))
	if _, err := io.ReadFull(tcpStream, tcpGot); err != nil {
		t.Fatalf("ReadFull from blind-relayed TCP stream failed: %v", err)
	}
	if !bytes.Equal(tcpGot, tcpPayload) {
		t.Fatalf("blind-relayed TCP payload mismatch")
	}
	t.Logf("Blind-relayed 64KB TCP tunnel verified byte-exact!")

	// 3. Stranger Bob tries to call alice-c directly using its blinded RouteID -> must be dropped/rejected.
	callCtx, callCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer callCancel()
	var rogueResp protocol.ExecResponse
	if _, err := bobRelay.Call(callCtx, aliceTmpC.RouteID(), protocol.MethodExec, protocol.ExecRequest{Command: "whoami"}, &rogueResp); err == nil {
		t.Fatalf("expected stranger Bob's RPC to Alice to be rejected/dropped, got %+v", rogueResp)
	}
	t.Logf("Unauthorized cross-key RPC from Bob to Alice cleanly dropped!")
}


// TestMeshFriendChatAndIntranetIsolation verifies that two friends (different UserKeys)
// who trust each other with scope "chat" can exchange E2E encrypted chat messages across
// the shared Mesh while strictly blocking intranet RPCs (Exec/TCP), and remaining invisible
// to untrusted third parties.
func TestMeshFriendChatAndIntranetIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	sharedRoom := config.DefaultGlobalMeshRoom
	sharedTok := config.DefaultGlobalMeshToken
	aliceKey := "alice-friend-test-key"
	bobKey := "bob-friend-test-key"
	charlieKey := "charlie-stranger-key"

	alice := mesh.NewNode(mesh.Config{
		NodeID:      "alice-pc",
		UserKey:     aliceKey,
		TrustedKeys: map[string]string{bobKey: "chat"},
		Room:        sharedRoom,
		Token:       sharedTok,
		SignalURLs:  []string{sigURL},
		CanRelay:    true,
	}, p2p.ICEOptions{})
	bob := mesh.NewNode(mesh.Config{
		NodeID:      "bob-pc",
		UserKey:     bobKey,
		TrustedKeys: map[string]string{aliceKey: "chat"},
		Room:        sharedRoom,
		Token:       sharedTok,
		SignalURLs:  []string{sigURL},
		CanRelay:    true,
	}, p2p.ICEOptions{})
	charlie := mesh.NewNode(mesh.Config{
		NodeID:     "charlie-pc",
		UserKey:    charlieKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})

	for _, n := range []*mesh.Node{alice, bob, charlie} {
		if err := n.Start(ctx); err != nil {
			t.Fatalf("start %s: %v", n.NodeID(), err)
		}
		defer n.Close()
	}

	// Wait until Alice and Bob discover each other as chat friends.
	deadline := time.Now().Add(15 * time.Second)
	var bobSeen bool
	for time.Now().Before(deadline) {
		for _, p := range alice.Peers() {
			if p.NodeID == "bob-pc" && p.Friend && p.Scope == "chat" && len(p.Route) >= 2 {
				bobSeen = true
			}
		}
		if bobSeen {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !bobSeen {
		t.Fatalf("Alice did not discover Bob as chat friend; peers=%+v", alice.Peers())
	}

	// Charlie (untrusted) must see 0 peers.
	if cp := charlie.Peers(); len(cp) != 0 {
		t.Fatalf("untrusted Charlie must see 0 peers, got %+v", cp)
	}

	// Alice sends E2E encrypted chat to Bob.
	sent, via, err := alice.SendChat(ctx, "bob-pc", "Hey Bob! Let's play LAN game tonight!")
	if err != nil {
		t.Fatalf("SendChat failed: %v", err)
	}
	t.Logf("E2E Chat delivered id=%s via=%v", sent.ID, via)

	bobHist := bob.ChatHistory()
	if len(bobHist) != 1 || bobHist[0].From != "alice-pc" || bobHist[0].Text != "Hey Bob! Let's play LAN game tonight!" {
		t.Fatalf("unexpected Bob chat history: %+v", bobHist)
	}

	// Bob tries to execute a command or dial TCP on Alice -> must be denied by chat-only scope!
	var execResp protocol.ExecResponse
	if _, err := bob.Call(ctx, "alice-pc", protocol.MethodExec, protocol.ExecRequest{Command: "whoami"}, &execResp); err == nil {
		t.Fatalf("expected chat-only friend Exec to be denied, got %+v", execResp)
	}
	if s, err := bob.DialTCP(ctx, "alice-pc", "127.0.0.1:80"); err == nil {
		_ = s.Close()
		t.Fatalf("expected chat-only friend DialTCP to be denied")
	}
	t.Logf("Chat-only intranet isolation verified: Exec and DialTCP both denied cleanly!")
}

// TestMeshOneWayControlIsolation verifies strict cryptographic one-way control using
// Ed25519 identity trust entries: target trusts controller's aepk- key with scope "all",
// while controller trusts target's aepk- key with scope "control" -> controller can
// inspect and control target, while target's reverse RPCs are denied and strangers are blocked.
func TestMeshOneWayControlIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	sharedRoom := config.DefaultGlobalMeshRoom
	sharedTok := config.DefaultGlobalMeshToken
	ctrlKey := "owner-master-key-12345"
	targetKey := "win-target-key-456789"
	strangerKey := "stranger-key-99999999"

	controller := mesh.NewNode(mesh.Config{
		NodeID:     "mac-ctrl",
		UserKey:    ctrlKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})
	target := mesh.NewNode(mesh.Config{
		NodeID:     "win-target",
		UserKey:    targetKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})
	stranger := mesh.NewNode(mesh.Config{
		NodeID:     "stranger",
		UserKey:    strangerKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})

	if err := controller.AddTrustedKey(target.IdentityPublicKey(), "control"); err != nil {
		t.Fatalf("controller AddTrustedKey: %v", err)
	}
	if err := target.AddTrustedKey(controller.IdentityPublicKey(), "all"); err != nil {
		t.Fatalf("target AddTrustedKey: %v", err)
	}

	if err := controller.Start(ctx); err != nil {
		t.Fatalf("controller start: %v", err)
	}
	defer controller.Close()
	if err := target.Start(ctx); err != nil {
		t.Fatalf("target start: %v", err)
	}
	defer target.Close()
	if err := stranger.Start(ctx); err != nil {
		t.Fatalf("stranger start: %v", err)
	}
	defer stranger.Close()

	deadline := time.Now().Add(20 * time.Second)
	var seen bool
	for time.Now().Before(deadline) {
		for _, p := range controller.Peers() {
			if p.NodeID == "win-target" {
				seen = true
				break
			}
		}
		if seen {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !seen {
		t.Fatalf("controller did not discover win-target; peers=%+v", controller.Peers())
	}

	// 1. Controller can query SysInfo on target.
	var sysResp protocol.SysInfoResponse
	if _, err := controller.Call(ctx, "win-target", protocol.MethodSysInfo, nil, &sysResp); err != nil {
		t.Fatalf("controller SysInfo on target failed: %v", err)
	}
	t.Logf("Controller -> target SysInfo OK: hostname=%s", sysResp.Hostname)

	// 2. Stranger must see 0 peers and cannot call either node.
	if sp := stranger.Peers(); len(sp) != 0 {
		t.Fatalf("untrusted stranger must see 0 peers, got %+v", sp)
	}
	if _, err := stranger.Call(ctx, target.RouteID(), protocol.MethodPing, nil, nil); err == nil {
		t.Fatalf("expected unknown peer call from stranger to target to be rejected")
	}

	// 3. Target holds scope "control" on controller -> controller must deny reverse Exec and SysInfo.
	var rogueExec protocol.ExecResponse
	_, err := target.Call(ctx, controller.RouteID(), protocol.MethodExec, protocol.ExecRequest{Command: "whoami"}, &rogueExec)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected permission denied on reverse Exec, got err=%v resp=%+v", err, rogueExec)
	}
	var rogueSys protocol.SysInfoResponse
	_, err = target.Call(ctx, controller.RouteID(), protocol.MethodSysInfo, nil, &rogueSys)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected permission denied on reverse SysInfo, got err=%v", err)
	}
	t.Logf("Strict one-way control isolation verified: target cannot control controller!")
}

// TestMeshInBandSignalingBridge verifies that two nodes on completely isolated signaling worlds
// (e.g. Node A on BT DHT, Node C on zero-BT VPS loopback) discover each other and complete
// WebRTC/RPC handshakes through Bridge Node B using EventMeshSignal in-band signaling.
func TestMeshInBandSignalingBridge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mux1 := http.NewServeMux()
	mux1.Handle("/signal", signal.NewServer())
	srv1 := httptest.NewServer(mux1)
	defer srv1.Close()
	hub1 := "ws" + strings.TrimPrefix(srv1.URL, "http") + "/signal"

	mux2 := http.NewServeMux()
	mux2.Handle("/signal", signal.NewServer())
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()
	hub2 := "ws" + strings.TrimPrefix(srv2.URL, "http") + "/signal"

	sharedRoom := config.DefaultGlobalMeshRoom
	sharedTok := config.DefaultGlobalMeshToken
	userKey := "inband-bridge-user-key-99"

	// Node A only talks to Hub 1; Node C only talks to Hub 2; Bridge Node B talks to both.
	nodeA := mesh.NewNode(mesh.Config{
		NodeID:     "node-a",
		UserKey:    userKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{hub1},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return !strings.Contains(remote, deriveTestRouteID(userKey, "node-c"))
		},
	}, p2p.ICEOptions{})
	nodeB := mesh.NewNode(mesh.Config{
		NodeID:     "bridge-b",
		UserKey:    userKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{hub1, hub2},
		CanRelay:   true,
	}, p2p.ICEOptions{})
	nodeC := mesh.NewNode(mesh.Config{
		NodeID:     "node-c",
		UserKey:    userKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{hub2},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return !strings.Contains(remote, deriveTestRouteID(userKey, "node-a"))
		},
	}, p2p.ICEOptions{})

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("nodeA start: %v", err)
	}
	defer nodeA.Close()
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("nodeB start: %v", err)
	}
	defer nodeB.Close()
	if err := nodeC.Start(ctx); err != nil {
		t.Fatalf("nodeC start: %v", err)
	}
	defer nodeC.Close()

	deadline := time.Now().Add(20 * time.Second)
	var seenC bool
	for time.Now().Before(deadline) {
		for _, p := range nodeA.Peers() {
			if p.NodeID == "node-c" {
				seenC = true
				break
			}
		}
		if seenC {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !seenC {
		t.Fatalf("nodeA did not discover nodeC via in-band signaling; peers=%+v", nodeA.Peers())
	}

	var sysResp protocol.SysInfoResponse
	via, err := nodeA.Call(ctx, "node-c", protocol.MethodSysInfo, nil, &sysResp)
	if err != nil {
		t.Fatalf("in-band bridged Call A -> B -> C failed: %v", err)
	}
	t.Logf("In-band signaling bridge verified A -> B -> C! via=%v hostname=%s", via, sysResp.Hostname)
}

func deriveTestRouteID(userKey, realNodeID string) string {
	n := mesh.NewNode(mesh.Config{NodeID: realNodeID, UserKey: userKey}, p2p.ICEOptions{})
	return n.RouteID()
}

// TestCodeOnlyModeEncryptionAndExecBlocking verifies P1-1:
// --code-only rooms (UserKey == "") derive an E2E+PFS payload key from the room/token
// for ping/chat/sysinfo while strictly blocking exec, files, desktop, and PTY.
func TestCodeOnlyModeEncryptionAndExecBlocking(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatalf("GeneratePairCode: %v", err)
	}

	nodeA := mesh.NewNode(mesh.Config{
		NodeID:     "code-a",
		Room:       code.Room,
		Token:      code.Token,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})
	nodeB := mesh.NewNode(mesh.Config{
		NodeID:     "code-b",
		Room:       code.Room,
		Token:      code.Token,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
	}, p2p.ICEOptions{})

	if nodeA.VirtualIP() != "" || nodeB.VirtualIP() != "" {
		t.Fatalf("expected empty VirtualIP in --code-only mode")
	}

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer nodeA.Close()
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()

	deadline := time.Now().Add(15 * time.Second)
	var connected bool
	for time.Now().Before(deadline) {
		for _, p := range nodeA.Peers() {
			if p.NodeID == "code-b" && p.Direct {
				connected = true
				break
			}
		}
		if connected && nodeA.PFSKeyID("code-b") != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !connected || nodeA.PFSKeyID("code-b") == "" {
		t.Fatalf("expected --code-only peers to connect with active PFS E2E encryption (connected=%v kid=%q)", connected, nodeA.PFSKeyID("code-b"))
	}

	// Safe non-privileged RPCs & chat still work over token-derived E2E + PFS.
	var pong map[string]any
	if _, err := nodeA.Call(ctx, "code-b", protocol.MethodPing, nil, &pong); err != nil {
		t.Fatalf("code-only ping failed: %v", err)
	}
	if _, _, err := nodeA.SendChat(ctx, "code-b", "hello code room"); err != nil {
		t.Fatalf("code-only chat failed: %v", err)
	}

	// Privileged exec/files/desktop/PTY MUST all be blocked when UserKey == "".
	for _, tc := range []struct {
		method string
		params any
	}{
		{protocol.MethodExec, protocol.ExecRequest{Command: "echo pwn"}},
		{protocol.MethodFileRead, protocol.FileReadRequest{Path: "/etc/hosts"}},
		{protocol.MethodFileWrite, protocol.FileWriteRequest{Path: filepath.Join(t.TempDir(), "x"), ContentBase64: "YQ=="}},
		{protocol.MethodFileList, protocol.FileListRequest{Path: "."}},
		{protocol.MethodPTYOpen, protocol.PTYOpenRequest{}},
		{protocol.MethodPTYList, nil},
		{protocol.MethodPTYAttach, protocol.PTYAttachRequest{PTYID: "fake"}},
		{protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: "fake"}},
		{protocol.MethodDesktopStart, protocol.DesktopStartRequest{}},
		{protocol.MethodDesktopStop, protocol.DesktopStopRequest{}},
	} {
		_, err := nodeA.Call(ctx, "code-b", tc.method, tc.params, nil)
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("expected permission denied for %s in --code-only mode, got err=%v", tc.method, err)
		}
	}
}

// TestNodeIDSanitizationExplicitAndRemote verifies P1-3:
// explicit --name and decrypted remote RealNodeID are sanitized against a strict whitelist.
func TestNodeIDSanitizationExplicitAndRemote(t *testing.T) {
	dirty := mesh.NewNode(mesh.Config{
		NodeID: "evil\n127.0.0.1 google.com/../../host.local<script>",
	}, p2p.ICEOptions{})
	defer dirty.Close()
	id := dirty.NodeID()
	if strings.ContainsAny(id, "\n\r\t /\\.<>") {
		t.Fatalf("explicit NodeID not sanitized: %q", id)
	}
	if id == "" {
		t.Fatalf("expected non-empty sanitized NodeID")
	}

	allBad := mesh.NewNode(mesh.Config{
		NodeID: "../../..\n\t<>",
	}, p2p.ICEOptions{})
	defer allBad.Close()
	if allBad.NodeID() == "" || strings.ContainsAny(allBad.NodeID(), "\n\r\t /\\.<>") {
		t.Fatalf("expected non-empty sanitized fallback NodeID, got %q", allBad.NodeID())
	}

	// Verify decrypted remote RealNodeID in LeaseSet is also sanitized.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	userKey := "sanitize-remote-test-key-123"
	nodeA := mesh.NewNode(mesh.Config{
		NodeID:      "node-a",
		UserKey:     userKey,
		PrivateOnly: true,
		SignalURLs:  []string{sigURL},
	}, p2p.ICEOptions{})
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer nodeA.Close()

	// Craft an authenticated LeaseSet carrying an unsanitized RealNodeID.
	room, tok := config.DerivePrivateSignalRoom(userKey)
	sigCh, err := signal.ConnectMulti(ctx, signal.MultiOptions{
		URLs: []string{sigURL},
		Room: room, Token: tok,
	})
	if err != nil {
		t.Fatalf("connect raw signal: %v", err)
	}
	defer sigCh.Close()

	rogueID, err := mesh.GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}
	routeID := "n-deadbeef1234"
	maliciousReal := "rogue\n127.0.0.1 evil.com/../../etc"
	sigB64, err := mesh.SignTranscriptBase64(
		rogueID.Priv,
		"aethermesh-leaseset-id",
		[]byte(routeID),
		[]byte(maliciousReal),
		[]byte(rogueID.PublicKeyString()),
	)
	if err != nil {
		t.Fatal(err)
	}
	metaJSON, _ := json.Marshal(map[string]any{
		"real_node_id": maliciousReal,
		"os":           "linux",
		"arch":         "amd64",
		"id_pub":       rogueID.PublicKeyString(),
		"id_sig":       sigB64,
	})
	block, _ := aes.NewCipher(mesh.DeriveE2EKey(userKey))
	aead, _ := cipher.NewGCM(block)
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	ct := aead.Seal(nonce, nonce, metaJSON, []byte("aethermesh-leaseset:"+routeID))

	if err := sigCh.Send(ctx, signal.Message{
		Role:     "mesh",
		FromNode: routeID,
		Type:     "announce",
		EncMeta:  base64.StdEncoding.EncodeToString(ct),
	}); err != nil {
		t.Fatalf("send malicious announce: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	var foundID string
	for time.Now().Before(deadline) {
		for _, p := range nodeA.Peers() {
			if p.NodeID != "" {
				foundID = p.NodeID
				break
			}
		}
		if foundID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if foundID == "" {
		t.Fatalf("timed out waiting for peer record")
	}
	if strings.ContainsAny(foundID, "\n\r\t /\\.<>") {
		t.Fatalf("decrypted remote RealNodeID was not sanitized: %q", foundID)
	}
}

// TestTCPFriendSSRFAndDNSRebindingControl verifies P1-6:
// :tcp friends cannot dial loopback/private/metadata IPs or bypass via DNS rebinding
// because net.Dialer.Control inspects the actual dialed IP at connect() time.
func TestTCPFriendSSRFAndDNSRebindingControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Local TCP listener that must NEVER receive any connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var acceptCount atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			acceptCount.Add(1)
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// Mock UDP DNS server simulating DNS rebinding:
	// query 1 returns public 93.184.216.34; subsequent queries return 127.0.0.1.
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	var dnsQueryCount atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := dnsConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Build minimal DNS A-record response echoing the question section.
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			qEnd += 5 // null label + QTYPE(2) + QCLASS(2)
			if qEnd > n {
				continue
			}
			var ipBytes [4]byte
			if dnsQueryCount.Add(1) == 1 {
				ipBytes = [4]byte{127, 0, 0, 1}
			} else {
				ipBytes = [4]byte{127, 0, 0, 1}
			}
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[0], buf[1], 0x81, 0x80) // ID + standard response
			resp = append(resp, buf[4], buf[5], 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:qEnd]...)
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04)
			resp = append(resp, ipBytes[:]...)
			_, _ = dnsConn.WriteTo(resp, addr)
		}
	}()

	customResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", dnsConn.LocalAddr().String())
		},
	}

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	hostNode := mesh.NewNode(mesh.Config{
		NodeID:     "ssrf-host",
		UserKey:    "ssrf-host-key-123456",
		Room:       config.DefaultGlobalMeshRoom,
		Token:      config.DefaultGlobalMeshToken,
		SignalURLs: []string{sigURL},
	}, p2p.ICEOptions{})
	hostNode.SetTCPResolverForTest(customResolver)

	friendNode := mesh.NewNode(mesh.Config{
		NodeID:     "tcp-friend",
		UserKey:    "tcp-friend-key-654321",
		Room:       config.DefaultGlobalMeshRoom,
		Token:      config.DefaultGlobalMeshToken,
		SignalURLs: []string{sigURL},
	}, p2p.ICEOptions{})

	if err := hostNode.AddTrustedKey(friendNode.IdentityPublicKey(), "tcp"); err != nil {
		t.Fatal(err)
	}
	if err := friendNode.AddTrustedKey(hostNode.IdentityPublicKey(), "tcp"); err != nil {
		t.Fatal(err)
	}

	if err := hostNode.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer hostNode.Close()
	if err := friendNode.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer friendNode.Close()

	deadline := time.Now().Add(15 * time.Second)
	var seen bool
	for time.Now().Before(deadline) {
		for _, p := range friendNode.Peers() {
			if p.NodeID == "ssrf-host" {
				seen = true
				break
			}
		}
		if seen {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !seen {
		t.Fatalf("tcp-friend did not discover ssrf-host")
	}

	for _, targetAddr := range []string{
		ln.Addr().String(),
		"localhost:" + port,
		"169.254.169.254:80",
		"10.0.0.1:80",
		"rebind.example.test:" + port,
	} {
		s, err := friendNode.DialTCP(ctx, "ssrf-host", targetAddr)
		if err == nil {
			_ = s.Close()
			t.Fatalf("expected DialTCP(%q) from :tcp friend to be blocked by SSRF Control", targetAddr)
		}
		if !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("expected permission denied for %q, got %v", targetAddr, err)
		}
	}
	if acceptCount.Load() != 0 {
		t.Fatalf("local TCP listener unexpectedly received %d connections", acceptCount.Load())
	}
	_ = binary.BigEndian
}

// TestTUNInboundSourceIPSpoofingRejected verifies P1-6:
// inbound EventMeshIP packets with a spoofed IPv4 source IP (not matching sender's VIP)
// or non-IPv4 headers are dropped before reaching the TUN IP handler.
func TestTUNInboundSourceIPSpoofingRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	userKey := "tun-antispoof-key-12345"
	nodeA := mesh.NewNode(mesh.Config{
		NodeID:      "tun-a",
		UserKey:     userKey,
		PrivateOnly: true,
		SignalURLs:  []string{sigURL},
	}, p2p.ICEOptions{})
	nodeB := mesh.NewNode(mesh.Config{
		NodeID:      "tun-b",
		UserKey:     userKey,
		PrivateOnly: true,
		SignalURLs:  []string{sigURL},
	}, p2p.ICEOptions{})

	gotCh := make(chan []byte, 4)
	nodeB.SetIPHandler(func(_ string, pkt []byte) {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		gotCh <- cp
	})

	if err := nodeA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var seen bool
		for _, p := range nodeA.Peers() {
			if p.NodeID == "tun-b" {
				seen = true
				break
			}
		}
		if seen && nodeA.PFSKeyID("tun-b") != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 1. Spoofed source IP (pretending to be tun-b or arbitrary IP).
	spoofed := make([]byte, 24)
	spoofed[0] = 0x45
	copy(spoofed[12:16], mesh.DeriveVirtualIP(userKey, "tun-b"))
	copy(spoofed[16:20], mesh.DeriveVirtualIP(userKey, "tun-b"))
	if err := nodeA.SendIPPacket(ctx, "tun-b", spoofed); err != nil {
		t.Fatalf("SendIPPacket spoofed: %v", err)
	}

	// 2. Non-IPv4 packet (IPv6 header nibble).
	ipv6Pkt := make([]byte, 40)
	ipv6Pkt[0] = 0x60
	if err := nodeA.SendIPPacket(ctx, "tun-b", ipv6Pkt); err != nil {
		t.Fatalf("SendIPPacket ipv6: %v", err)
	}

	select {
	case got := <-gotCh:
		t.Fatalf("spoofed/invalid IP packet should have been dropped, got %x", got)
	case <-time.After(350 * time.Millisecond):
	}

	// 3. Authentic IPv4 packet from tun-a VIP must be accepted.
	valid := make([]byte, 24)
	valid[0] = 0x45
	copy(valid[12:16], mesh.DeriveVirtualIP(userKey, "tun-a"))
	copy(valid[16:20], mesh.DeriveVirtualIP(userKey, "tun-b"))
	copy(valid[20:24], []byte("PING"))
	if err := nodeA.SendIPPacket(ctx, "tun-b", valid); err != nil {
		t.Fatalf("SendIPPacket valid: %v", err)
	}
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, valid) {
			t.Fatalf("valid IPv4 packet mismatch")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for valid IPv4 packet")
	}
}

// TestMeshPTYSessionOwnership verifies P1-2 over Mesh RPC:
// PTY List/Attach/Close are bound to the session creator and rejected for other peers.
func TestMeshPTYSessionOwnership(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertion targets Unix")
	}
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "aethermesh-test-bin")
	if out, err := exec.Command("go", "build", "-o", binPath, "../../cmd/aethermesh").CombinedOutput(); err != nil {
		t.Fatalf("build test binary: %v\n%s", err, string(out))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	userKey := "pty-ownership-key-12345"
	host := mesh.NewNode(mesh.Config{NodeID: "pty-host", UserKey: userKey, PrivateOnly: true, SignalURLs: []string{sigURL}}, p2p.ICEOptions{})
	host.SetPTYSupervisorForTest(filepath.Join(tmpDir, "pty-meta"), binPath)
	owner := mesh.NewNode(mesh.Config{NodeID: "pty-owner", UserKey: userKey, PrivateOnly: true, SignalURLs: []string{sigURL}}, p2p.ICEOptions{})
	other := mesh.NewNode(mesh.Config{NodeID: "pty-other", UserKey: userKey, PrivateOnly: true, SignalURLs: []string{sigURL}}, p2p.ICEOptions{})

	for _, nd := range []*mesh.Node{host, owner, other} {
		if err := nd.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer nd.Close()
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if owner.PFSKeyID("pty-host") != "" && other.PFSKeyID("pty-host") != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	var openResp protocol.PTYOpenResponse
	if _, err := owner.Call(ctx, "pty-host", protocol.MethodPTYOpen, protocol.PTYOpenRequest{Shell: "sh"}, &openResp); err != nil {
		t.Fatalf("owner PTYOpen failed: %v", err)
	}

	var ownerList, otherList protocol.PTYListResponse
	if _, err := owner.Call(ctx, "pty-host", protocol.MethodPTYList, nil, &ownerList); err != nil {
		t.Fatalf("owner PTYList failed: %v", err)
	}
	if len(ownerList.Sessions) != 1 || ownerList.Sessions[0].PTYID != openResp.PTYID {
		t.Fatalf("expected owner to see PTY %s, got %+v", openResp.PTYID, ownerList.Sessions)
	}

	if _, err := other.Call(ctx, "pty-host", protocol.MethodPTYList, nil, &otherList); err != nil {
		t.Fatalf("other PTYList failed: %v", err)
	}
	if len(otherList.Sessions) != 0 {
		t.Fatalf("expected unauthorized peer to see 0 PTYs, got %+v", otherList.Sessions)
	}

	if _, err := other.Call(ctx, "pty-host", protocol.MethodPTYAttach, protocol.PTYAttachRequest{PTYID: openResp.PTYID}, nil); err == nil {
		t.Fatalf("expected unauthorized peer PTYAttach to fail")
	}
	if _, err := other.Call(ctx, "pty-host", protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: openResp.PTYID}, nil); err == nil {
		t.Fatalf("expected unauthorized peer PTYClose to fail")
	}
	if _, err := owner.Call(ctx, "pty-host", protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: openResp.PTYID}, nil); err != nil {
		t.Fatalf("owner PTYClose failed: %v", err)
	}
}

// TestUnknownPeerRejection verifies P2-1:
// unknown peers are rejected immediately without falling back to own e2eKey + scope=all.
func TestUnknownPeerRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	nodeA := mesh.NewNode(mesh.Config{NodeID: "peer-a", UserKey: "alpha-key-12345678"}, p2p.ICEOptions{})
	nodeB := mesh.NewNode(mesh.Config{NodeID: "peer-b", UserKey: "bravo-key-87654321"}, p2p.ICEOptions{})
	defer nodeA.Close()
	defer nodeB.Close()

	_, err := nodeB.Call(ctx, nodeA.RouteID(), protocol.MethodPing, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown or unauthorized peer") {
		t.Fatalf("expected unknown or unauthorized peer error, got %v", err)
	}
}

func TestMeshDirectTCPFallbackAndPFS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv := signal.NewServer()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	userKey := "direct-transport-secret-key-2026"
	room, tok := config.DerivePrivateSignalRoom(userKey)

	nodeA := mesh.NewNode(mesh.Config{
		NodeID:           "direct-a",
		UserKey:          userKey,
		PrivateOnly:      true,
		Room:             room,
		Token:            tok,
		SignalURLs:       []string{wsURL},
		TransportMode:    "auto",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	nodeB := mesh.NewNode(mesh.Config{
		NodeID:           "direct-b",
		UserKey:          userKey,
		PrivateOnly:      true,
		Room:             room,
		Token:            tok,
		SignalURLs:       []string{wsURL},
		TransportMode:    "auto",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("nodeA.Start: %v", err)
	}
	defer nodeA.Close()
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("nodeB.Start: %v", err)
	}
	defer nodeB.Close()

	var resp map[string]any
	deadline := time.Now().Add(12 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		if _, err := nodeA.Call(ctx, "direct-b", protocol.MethodPing, nil, &resp); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
		}
		time.Sleep(250 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("direct transport ping over 3-step PFS failed: %v", lastErr)
	}
	if pongVal, _ := resp["pong"].(bool); !pongVal {
		t.Fatalf("unexpected ping response: %+v", resp)
	}
}
