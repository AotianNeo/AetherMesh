package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func TestIdentityKeypairTrustParsingAndECDH(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "identity.key")

	id1, err := LoadOrCreateDeviceIdentity(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceIdentity create: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("stat identity key: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions on identity.key, got %04o", perm)
		}
	}

	id2, err := LoadOrCreateDeviceIdentity(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceIdentity reload: %v", err)
	}
	if !bytes.Equal(id1.Pub, id2.Pub) || !bytes.Equal(id1.Priv, id2.Priv) {
		t.Fatalf("reloaded identity keypair did not match created keypair")
	}
	if !strings.HasPrefix(id1.PublicKeyString(), IdentityPublicKeyPrefix) {
		t.Fatalf("unexpected identity public key format: %q", id1.PublicKeyString())
	}
	if !strings.HasPrefix(id1.RouteID(), "n-") || len(id1.RouteID()) != 18 {
		t.Fatalf("unexpected identity RouteID: %q", id1.RouteID())
	}

	// Trust entry parsing: valid scopes & rejections.
	for _, tc := range []struct {
		spec      string
		wantScope string
		wantErr   bool
	}{
		{id1.PublicKeyString() + ":all", "all", false},
		{id1.PublicKeyString() + ":tcp", "tcp", false},
		{id1.PublicKeyString() + ":chat", "chat", false},
		{id1.PublicKeyString() + ":control", "control", false},
		{id1.PublicKeyString(), "chat", false},
		{id1.PublicKeyString() + ":admin", "", true},
		{"not-aepk-key:all", "", true},
		{"aepk-short:chat", "", true},
	} {
		te, err := ParseTrustEntry(tc.spec)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseTrustEntry(%q) expected error, got %+v", tc.spec, te)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseTrustEntry(%q) unexpected error: %v", tc.spec, err)
		}
		if te.Scope != tc.wantScope || !bytes.Equal(te.PublicKey, id1.Pub) {
			t.Fatalf("ParseTrustEntry(%q) mismatch: got scope=%q", tc.spec, te.Scope)
		}
	}

	// Transcript sign / verify.
	sig, err := SignTranscriptBase64(id1.Priv, "test-domain", []byte("alpha"), []byte("beta"))
	if err != nil {
		t.Fatalf("SignTranscriptBase64: %v", err)
	}
	if !VerifyTranscriptBase64(id1.Pub, sig, "test-domain", []byte("alpha"), []byte("beta")) {
		t.Fatalf("VerifyTranscriptBase64 failed for valid signature")
	}
	if VerifyTranscriptBase64(id1.Pub, sig, "other-domain", []byte("alpha"), []byte("beta")) {
		t.Fatalf("VerifyTranscriptBase64 accepted wrong domain")
	}
	if VerifyTranscriptBase64(id1.Pub, sig, "test-domain", []byte("alphab"), []byte("eta")) {
		t.Fatalf("VerifyTranscriptBase64 vulnerable to concatenation ambiguity")
	}

	// Pairwise ECDH key agreement between two Ed25519 device identities.
	idB, err := GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idC, err := GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sharedAB, err := DeriveIdentitySharedKey(id1.Priv, idB.Pub)
	if err != nil {
		t.Fatalf("DeriveIdentitySharedKey A->B: %v", err)
	}
	sharedBA, err := DeriveIdentitySharedKey(idB.Priv, id1.Pub)
	if err != nil {
		t.Fatalf("DeriveIdentitySharedKey B->A: %v", err)
	}
	if len(sharedAB) != 32 || !bytes.Equal(sharedAB, sharedBA) {
		t.Fatalf("pairwise Ed25519->X25519 shared keys did not match")
	}
	sharedAC, err := DeriveIdentitySharedKey(id1.Priv, idC.Pub)
	if err != nil {
		t.Fatalf("DeriveIdentitySharedKey A->C: %v", err)
	}
	if bytes.Equal(sharedAB, sharedAC) {
		t.Fatalf("shared keys with distinct peers collided")
	}

	// Zeroing check.
	privCopy := id1.Priv
	id1.Wipe()
	for i, b := range privCopy {
		if b != 0 {
			t.Fatalf("identity private key byte %d not zeroed on Wipe", i)
		}
	}
}

func TestConfigParseNetworkKeyAndArgon2id(t *testing.T) {
	if _, err := config.ParseNetworkKey("123456"); err == nil {
		t.Fatalf("ParseNetworkKey must reject 6-char weak code")
	}
	if _, err := config.ParseNetworkKey("15-chars-only!!"); err == nil {
		t.Fatalf("ParseNetworkKey must reject 15-char key")
	}
	if _, err := config.ParseNetworkKey("wina-abcd-short"); err == nil {
		t.Fatalf("ParseNetworkKey must reject short wina token")
	}
	pc, err := config.ParseNetworkKey("strong-passphrase-16+")
	if err != nil {
		t.Fatalf("ParseNetworkKey failed for valid >=16 char passphrase: %v", err)
	}
	if len(pc.Room) != 32 || len(pc.Token) != 64 {
		t.Fatalf("unexpected derived room/token lengths: %d/%d", len(pc.Room), len(pc.Token))
	}

	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.ParseNetworkKey(code.String()); err != nil {
		t.Fatalf("ParseNetworkKey rejected generated pair code: %v", err)
	}

	if k := DeriveCodeE2EKey(config.DefaultGlobalMeshRoom, config.DefaultGlobalMeshToken); k != nil {
		t.Fatalf("DeriveCodeE2EKey must return nil for DefaultGlobalMeshToken")
	}
	codeKey := DeriveCodeE2EKey(code.Room, code.Token)
	if len(codeKey) != 32 {
		t.Fatalf("expected 32-byte code E2E key, got %d", len(codeKey))
	}
	if bytes.Equal(codeKey, DeriveCodeE2EKey(code.Room, code.Token+"x")) {
		t.Fatalf("DeriveCodeE2EKey must depend on token")
	}

	r1, t1 := config.DerivePrivateSignalRoom("my-secret-user-key")
	r2, t2 := config.DerivePrivateSignalRoom("my-secret-user-key")
	if r1 != r2 || t1 != t2 || r1 == config.DefaultGlobalMeshRoom || t1 == config.DefaultGlobalMeshToken {
		t.Fatalf("DerivePrivateSignalRoom mismatch or leaked global defaults")
	}
}

func TestPFSSessionDerivationAndAntiReplay(t *testing.T) {
	if pfsRekeyMaxBytes != 1024*1024*1024 || pfsRekeyMaxAge != 15*time.Minute {
		t.Fatalf("PFS rekey thresholds changed unexpectedly: bytes=%d age=%v", pfsRekeyMaxBytes, pfsRekeyMaxAge)
	}

	staticKey := deriveE2EKey("test-pfs-static-key-strong")
	idA, err := GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idRogue, err := GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}

	pfsA := newPFSManager("node-a", idA)
	pfsB := newPFSManager("node-b", idB)

	initReq, started, err := pfsA.startInit("node-b", true)
	if err != nil || !started {
		t.Fatalf("startInit failed: started=%v err=%v", started, err)
	}

	// Wrong expected identity must fail handleInit.
	if _, err := pfsB.handleInit("node-a", staticKey, idRogue.Pub, initReq); err == nil {
		t.Fatalf("handleInit should reject mismatched peer identity")
	}

	resp, err := pfsB.handleInit("node-a", staticKey, idA.Pub, initReq)
	if err != nil {
		t.Fatalf("handleInit failed: %v", err)
	}

	// Responder MUST stage a half-open slot only, NOT install it before fin!
	if pfsB.currentKeyID("node-a") != "" || pfsB.hasActiveSession("node-a") {
		t.Fatalf("handleInit prematurely installed PFS slot before Finished confirmation")
	}

	// Tampered resp MAC/Sig must fail handleResp without installing.
	badResp := resp
	badResp.MAC = strings.Repeat("A", len(resp.MAC))
	if _, err := pfsA.handleResp("node-b", staticKey, idB.Pub, badResp); err == nil {
		t.Fatalf("handleResp should reject tampered MAC")
	}
	if pfsA.hasActiveSession("node-b") {
		t.Fatalf("failed handleResp should not install PFS slot")
	}

	// Re-init cleanly so A has pending state again, then complete 3-step handshake.
	initReq, started, err = pfsA.startInit("node-b", true)
	if err != nil || !started {
		t.Fatalf("second startInit failed: %v", err)
	}
	resp, err = pfsB.handleInit("node-a", staticKey, idA.Pub, initReq)
	if err != nil {
		t.Fatalf("second handleInit failed: %v", err)
	}
	fin, err := pfsA.handleResp("node-b", staticKey, idB.Pub, resp)
	if err != nil {
		t.Fatalf("handleResp failed: %v", err)
	}

	aad := "node-a:node-b"
	plain0 := []byte("hello-pfs-0")
	kid, enc0, ok := pfsA.seal("node-b", aad, plain0)
	if !ok || kid == "" {
		t.Fatalf("seal failed: ok=%v kid=%q", ok, kid)
	}

	// Before handleFin, responder B must NOT accept PFS ciphertext for the half-open slot!
	if _, err := pfsB.open("node-a", kid, aad, enc0); err == nil {
		t.Fatalf("responder accepted PFS packet before handleFin")
	}

	// Tampered fin MAC or wrong signer must fail handleFin without installing!
	badFin := fin
	badFin.Sig, _ = SignTranscriptBase64(idRogue.Priv, pfsInitFinSigDomain, []byte("bogus"))
	if err := pfsB.handleFin("node-a", idA.Pub, badFin); err == nil {
		t.Fatalf("handleFin should reject forged Ed25519 signature")
	}
	if pfsB.hasActiveSession("node-a") {
		t.Fatalf("failed handleFin must not install half-open slot")
	}

	// Valid handleFin installs the slot on responder B.
	if err := pfsB.handleFin("node-a", idA.Pub, fin); err != nil {
		t.Fatalf("handleFin failed: %v", err)
	}

	if pfsA.currentKeyID("node-b") == "" || pfsA.currentKeyID("node-b") != pfsB.currentKeyID("node-a") {
		t.Fatalf("mismatched keyIDs: A=%q B=%q", pfsA.currentKeyID("node-b"), pfsB.currentKeyID("node-a"))
	}

	// Static key must NOT be able to decrypt PFS ciphertext.
	if _, err := openE2E(staticKey, aad, enc0); err == nil {
		t.Fatalf("static key unexpectedly decrypted PFS ciphertext")
	}

	// Valid decrypt on B.
	got0, err := pfsB.open("node-a", kid, aad, enc0)
	if err != nil || !bytes.Equal(got0, plain0) {
		t.Fatalf("open0 failed: got=%q err=%v", got0, err)
	}

	// Replay of identical packet must be rejected.
	if _, err := pfsB.open("node-a", kid, aad, enc0); err == nil {
		t.Fatalf("replay of seq 0 should have been rejected")
	}

	// Out-of-order delivery within 64-packet window: seal seq 1, 2, 3, 4; deliver 3, 1, 4, 2.
	_, enc1, _ := pfsA.seal("node-b", aad, []byte("m1"))
	_, enc2, _ := pfsA.seal("node-b", aad, []byte("m2"))
	_, enc3, _ := pfsA.seal("node-b", aad, []byte("m3"))
	_, enc4, _ := pfsA.seal("node-b", aad, []byte("m4"))

	for _, tc := range []struct {
		enc  string
		want string
	}{
		{enc3, "m3"},
		{enc1, "m1"},
		{enc4, "m4"},
		{enc2, "m2"},
	} {
		got, err := pfsB.open("node-a", kid, aad, tc.enc)
		if err != nil || string(got) != tc.want {
			t.Fatalf("out-of-order open(%s) failed: got=%q err=%v", tc.want, got, err)
		}
	}
	if _, err := pfsB.open("node-a", kid, aad, enc2); err == nil {
		t.Fatalf("replay of out-of-order seq 2 should have been rejected")
	}

	// Keep references to underlying key slices to verify WipeAll zeroes them.
	pfsA.mu.Lock()
	txRef := pfsA.peers["node-b"].current.txKey
	rxRef := pfsA.peers["node-b"].current.rxKey
	pfsA.mu.Unlock()

	pfsA.WipeAll()
	for i, b := range txRef {
		if b != 0 {
			t.Fatalf("txKey byte %d not zeroed after WipeAll", i)
		}
	}
	for i, b := range rxRef {
		if b != 0 {
			t.Fatalf("rxKey byte %d not zeroed after WipeAll", i)
		}
	}
	if _, _, ok := pfsA.seal("node-b", aad, []byte("after-wipe")); ok {
		t.Fatalf("seal should fail after WipeAll")
	}
	_ = ed25519.PublicKeySize
}

func TestMeshEndToEndPFSHandshakeAndRekey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sigURL, closeBus := signal.NewMemoryBus()
	defer closeBus()

	userKey := "pfs-e2e-test-key-strong-enough"
	nodeA := NewNode(Config{
		NodeID:      "pfs-a",
		UserKey:     userKey,
		PrivateOnly: true,
		Room:        config.DefaultGlobalMeshRoom,
		Token:       config.DefaultGlobalMeshToken,
		SignalURLs:  []string{sigURL},
	}, p2p.ICEOptions{})
	nodeB := NewNode(Config{
		NodeID:      "pfs-b",
		UserKey:     userKey,
		PrivateOnly: true,
		Room:        config.DefaultGlobalMeshRoom,
		Token:       config.DefaultGlobalMeshToken,
		SignalURLs:  []string{sigURL},
	}, p2p.ICEOptions{})

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer nodeA.Close()
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()

	// Wait for nodeA to establish direct link to nodeB.
	deadline := time.Now().Add(15 * time.Second)
	connected := false
	for time.Now().Before(deadline) {
		for _, p := range nodeA.Peers() {
			if p.NodeID == "pfs-b" && p.Direct {
				connected = true
				break
			}
		}
		if connected {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !connected {
		t.Fatalf("nodeA did not establish direct link to nodeB")
	}

	// Wait until 3-step PFS handshake establishes matching KeyIDs (no static fallback for RPCs).
	var kid1 string
	for time.Now().Before(deadline) {
		ka := nodeA.PFSKeyID("pfs-b")
		kb := nodeB.PFSKeyID("pfs-a")
		if ka != "" && ka == kb {
			kid1 = ka
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if kid1 == "" {
		t.Fatalf("PFS handshake did not complete: A=%q B=%q", nodeA.PFSKeyID("pfs-b"), nodeB.PFSKeyID("pfs-a"))
	}

	var pong map[string]any
	if _, err := nodeA.Call(ctx, "pfs-b", protocol.MethodPing, nil, &pong); err != nil {
		t.Fatalf("ping over PFS failed: %v", err)
	}

	// Subsequent RPC travels under PFS.
	var info protocol.SysInfoResponse
	if _, err := nodeA.Call(ctx, "pfs-b", protocol.MethodSysInfo, nil, &info); err != nil {
		t.Fatalf("sysinfo over PFS failed: %v", err)
	}

	// Force rekey and verify rotation to a new KeyID.
	nodeA.ForceRekey("pfs-b")
	var kid2 string
	rekeyDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(rekeyDeadline) {
		ka := nodeA.PFSKeyID("pfs-b")
		kb := nodeB.PFSKeyID("pfs-a")
		if ka != "" && ka != kid1 && ka == kb {
			kid2 = ka
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if kid2 == "" || kid2 == kid1 {
		t.Fatalf("PFS forced rekey did not rotate KeyID: kid1=%q kid2=%q", kid1, kid2)
	}

	if _, err := nodeA.Call(ctx, "pfs-b", protocol.MethodPing, nil, &pong); err != nil {
		t.Fatalf("ping after forced rekey failed: %v", err)
	}
}

func TestPFSConcurrentInFlightRetriesDoNotClobber(t *testing.T) {
	staticKey := deriveE2EKey("test-pfs-retry-static-key")
	idA, err := GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := GenerateDeviceIdentity()
	if err != nil {
		t.Fatal(err)
	}

	pfsA := newPFSManager("node-a", idA)
	pfsB := newPFSManager("node-b", idB)

	// Simulate an in-flight init1 followed by an early force-retry init2 before resp1 arrives.
	init1, ok1, err := pfsA.startInit("node-b", true)
	if err != nil || !ok1 {
		t.Fatalf("init1 failed: ok=%v err=%v", ok1, err)
	}
	init2, ok2, err := pfsA.startInit("node-b", true)
	if err != nil || !ok2 {
		t.Fatalf("init2 failed: ok=%v err=%v", ok2, err)
	}

	resp1, err := pfsB.handleInit("node-a", staticKey, idA.Pub, init1)
	if err != nil {
		t.Fatalf("handleInit(init1) failed: %v", err)
	}
	if _, err := pfsB.handleInit("node-a", staticKey, idA.Pub, init2); err != nil {
		t.Fatalf("handleInit(init2) failed: %v", err)
	}

	// Late resp1 arriving after init2 was sent must still succeed on both sides.
	fin1, err := pfsA.handleResp("node-b", staticKey, idB.Pub, resp1)
	if err != nil {
		t.Fatalf("handleResp(resp1) clobbered by init2: %v", err)
	}
	if err := pfsB.handleFin("node-a", idA.Pub, fin1); err != nil {
		t.Fatalf("handleFin(fin1) clobbered by init2: %v", err)
	}
	if pfsA.currentKeyID("node-b") != init1.KeyID || pfsB.currentKeyID("node-a") != init1.KeyID {
		t.Fatalf("unexpected active keyID: A=%q B=%q want=%q", pfsA.currentKeyID("node-b"), pfsB.currentKeyID("node-a"), init1.KeyID)
	}
}

func TestPFSAntiReplayWindow2048(t *testing.T) {
	slot := &pfsSlot{}
	tryAccept := func(seq uint64) bool {
		if !slot.checkReplayWindow(seq) {
			return false
		}
		slot.acceptReplayWindow(seq)
		return true
	}
	// Advance head well beyond the legacy 64-packet limit.
	if !tryAccept(1000) {
		t.Fatal("seq 1000 should be accepted")
	}
	// Out-of-order packets 999 steps behind (within 2048 window) must succeed.
	if !tryAccept(1) {
		t.Fatal("seq 1 should be accepted within 2048-packet window")
	}
	if tryAccept(1) {
		t.Fatal("duplicate seq 1 must be rejected")
	}
	if !tryAccept(500) {
		t.Fatal("seq 500 should be accepted within 2048-packet window")
	}
	// Advance to pfsReplayWindowSize (4096, word 64); seq 0 is outside window, seq 1 was already seen
	// (must NOT be clobbered by ring wrap!), and seq 2 is unseen inside [1..4096].
	if !tryAccept(pfsReplayWindowSize) {
		t.Fatalf("seq %d should be accepted", pfsReplayWindowSize)
	}
	if tryAccept(0) {
		t.Fatalf("seq 0 must be rejected once head reaches %d", pfsReplayWindowSize)
	}
	if tryAccept(1) {
		t.Fatalf("duplicate seq 1 must remain rejected after head advances to %d", pfsReplayWindowSize)
	}
	if !tryAccept(2) {
		t.Fatalf("seq 2 should still be accepted when head=%d", pfsReplayWindowSize)
	}
	if tryAccept(2) {
		t.Fatal("duplicate seq 2 must be rejected")
	}
	// Multi-step advance wrapping across 128 words (8192) must clear stale bits.
	if !tryAccept(7800) || !tryAccept(8192) {
		t.Fatal("seq 7800 and 8192 should be accepted")
	}
	if !tryAccept(8193) {
		t.Fatal("seq 8193 should be accepted cleanly after ring wrap")
	}
	// Large jump (> window size) clears stale bits cleanly.
	if !tryAccept(20000) {
		t.Fatal("seq 20000 should be accepted")
	}
	if tryAccept(20000 - pfsReplayWindowSize) {
		t.Fatalf("seq %d (delta=%d) must be rejected", 20000-pfsReplayWindowSize, pfsReplayWindowSize)
	}
	if !tryAccept(20000 - pfsReplayWindowSize + 1) {
		t.Fatalf("seq %d (delta=%d) should be accepted", 20000-pfsReplayWindowSize+1, pfsReplayWindowSize-1)
	}
}
