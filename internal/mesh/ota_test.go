package mesh

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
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

func TestOTASignVerifyAndStoreAndForwardOfflinePeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()

	pubKey, privKey, err := GenerateOTAKeypair()
	if err != nil {
		t.Fatalf("GenerateOTAKeypair: %v", err)
	}
	wrongPub, wrongPriv, err := GenerateOTAKeypair()
	if err != nil {
		t.Fatalf("GenerateOTAKeypair(wrong): %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	userKey := "ota-store-forward-secret-key"
	cacheA := t.TempDir()
	cacheB := t.TempDir()
	cacheC := t.TempDir()

	nodeA := NewNode(Config{
		NodeID:           "ota-a",
		UserKey:          userKey,
		PrivateOnly:      true,
		Room:             config.DefaultGlobalMeshRoom,
		Token:            config.DefaultGlobalMeshToken,
		SignalURLs:       []string{sigURL},
		OTACacheDir:      cacheA,
		OTAMaxCacheBytes: 32 << 20,
	}, p2p.ICEOptions{DisableSTUN: true})
	nodeB := NewNode(Config{
		NodeID:           "ota-b",
		UserKey:          userKey,
		PrivateOnly:      true,
		Room:             config.DefaultGlobalMeshRoom,
		Token:            config.DefaultGlobalMeshToken,
		SignalURLs:       []string{sigURL},
		OTACacheDir:      cacheB,
		OTAMaxCacheBytes: 32 << 20,
	}, p2p.ICEOptions{DisableSTUN: true})

	if err := nodeA.SetOTAPublisherPublicKey(pubKey); err != nil {
		t.Fatalf("SetOTAPublisherPublicKey A: %v", err)
	}
	if err := nodeB.SetOTAPublisherPublicKey(pubKey); err != nil {
		t.Fatalf("SetOTAPublisherPublicKey B: %v", err)
	}

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()

	// Wait for A <-> B direct link.
	deadlineAB := time.Now().Add(25 * time.Second)
	readyAB := false
	for time.Now().Before(deadlineAB) {
		for _, p := range nodeA.Peers() {
			if p.NodeID == "ota-b" && p.Direct {
				readyAB = true
				break
			}
		}
		if readyAB {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !readyAB {
		t.Fatalf("timed out waiting for A <-> B direct link")
	}

	// Stage an offline Ed25519-signed release v9.9.9 on Node A (>256KB to exercise multi-chunk fetch).
	linuxPayload := bytes.Repeat([]byte("L"), 300*1024+17)
	darwinPayload := bytes.Repeat([]byte("D"), 64*1024+5)
	sumL := sha256.Sum256(linuxPayload)
	sumD := sha256.Sum256(darwinPayload)

	// Group-key signing via OTAStageAndPush without an Ed25519 key must be forbidden.
	if _, err := nodeA.OTAStageAndPush("v9.9.9", map[string][]byte{
		"linux/amd64/full": linuxPayload,
	}); err == nil {
		t.Fatalf("OTAStageAndPush unexpectedly allowed group-key signing without Ed25519 key")
	}

	manifest := protocol.OTAManifest{
		Version:   "v9.9.9",
		CreatedAt: time.Now().Unix(),
		Artifacts: map[string]protocol.OTAArtifact{
			"linux/amd64/full": {
				OS: "linux", Arch: "amd64", Variant: "full",
				SHA256: hex.EncodeToString(sumL[:]),
				Size:   int64(len(linuxPayload)),
			},
			"darwin/arm64/full": {
				OS: "darwin", Arch: "arm64", Variant: "full",
				SHA256: hex.EncodeToString(sumD[:]),
				Size:   int64(len(darwinPayload)),
			},
		},
	}
	if err := SignOTAManifestEd25519(privKey, &manifest); err != nil {
		t.Fatalf("SignOTAManifestEd25519 failed: %v", err)
	}

	// Verify Ed25519 signature check accepts valid key and rejects wrong key.
	if !VerifyOTAManifestEd25519(pubKey, manifest) {
		t.Fatalf("VerifyOTAManifestEd25519 rejected valid manifest")
	}
	if VerifyOTAManifestEd25519(wrongPub, manifest) {
		t.Fatalf("VerifyOTAManifestEd25519 unexpectedly accepted wrong public key")
	}

	if err := nodeA.OTAStageSignedAndPush(manifest, map[string][]byte{
		"linux/amd64/full":  linuxPayload,
		"darwin/arm64/full": darwinPayload,
	}); err != nil {
		t.Fatalf("OTAStageSignedAndPush failed: %v", err)
	}

	// Wait for Node B to fetch, SHA256-verify, and cache both artifacts.
	deadlineB := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadlineB) {
		st := nodeB.OTAStatus()
		if st.CachedVersion == "v9.9.9" && len(st.CachedKeys) == 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stB := nodeB.OTAStatus()
	if stB.CachedVersion != "v9.9.9" || len(stB.CachedKeys) != 2 {
		t.Fatalf("Node B did not cache full v9.9.9 release: %+v", stB)
	}

	// Shut down Node A completely (original publisher goes offline).
	_ = nodeA.Close()

	// Start Node C (previously offline!) and join the Mesh with Node B.
	nodeC := NewNode(Config{
		NodeID:           "ota-c",
		UserKey:          userKey,
		PrivateOnly:      true,
		Room:             config.DefaultGlobalMeshRoom,
		Token:            config.DefaultGlobalMeshToken,
		SignalURLs:       []string{sigURL},
		OTACacheDir:      cacheC,
		OTAMaxCacheBytes: 32 << 20,
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nodeC.SetOTAPublisherPublicKey(pubKey); err != nil {
		t.Fatalf("SetOTAPublisherPublicKey C: %v", err)
	}
	if err := nodeC.Start(ctx); err != nil {
		t.Fatalf("start nodeC: %v", err)
	}
	defer nodeC.Close()

	// Assert Node C automatically receives EventOTAManifest from Node B and caches v9.9.9.
	deadlineC := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadlineC) {
		stC := nodeC.OTAStatus()
		if stC.CachedVersion == "v9.9.9" && len(stC.CachedKeys) == 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stC := nodeC.OTAStatus()
	if stC.CachedVersion != "v9.9.9" || len(stC.CachedKeys) != 2 {
		t.Fatalf("Node C did not receive store-and-forward v9.9.9 from Node B: %+v", stC)
	}

	// Verify cached bytes on Node C match exact SHA256 of original payloads.
	artPath, err := nodeC.ota.artifactPath("v9.9.9", "linux/amd64/full")
	if err != nil {
		t.Fatalf("artifactPath on C: %v", err)
	}
	gotLinux, err := os.ReadFile(artPath)
	if err != nil {
		t.Fatalf("read cached linux artifact on C: %v", err)
	}
	sumLinux := sha256.Sum256(gotLinux)
	if hex.EncodeToString(sumLinux[:]) != manifest.Artifacts["linux/amd64/full"].SHA256 {
		t.Fatalf("Node C linux/amd64/full SHA256 mismatch")
	}

	// Verify SignOTAManifest (legacy group-key HMAC) is explicitly forbidden.
	forgedHMAC := protocol.OTAManifest{
		Version:   "v99.0.0",
		CreatedAt: manifest.CreatedAt + 1000,
		Artifacts: manifest.Artifacts,
	}
	if err := SignOTAManifest(nodeC.e2eKey, &forgedHMAC); err == nil {
		t.Fatalf("SignOTAManifest unexpectedly succeeded; group-key signing must be forbidden")
	}

	// Forge an HMAC-SHA256 signature using the actual shared group e2eKey and ensure Node C rejects it.
	mac := hmac.New(sha256.New, nodeC.e2eKey)
	mac.Write(canonicalManifestBytes(forgedHMAC))
	forgedHMAC.SigHex = hex.EncodeToString(mac.Sum(nil))
	if VerifyOTAManifestEd25519(pubKey, forgedHMAC) {
		t.Fatalf("VerifyOTAManifestEd25519 accepted forged group-key HMAC signature!")
	}
	nodeC.ota.OnManifest(nodeB.RouteID(), forgedHMAC)
	if nodeC.OTAStatus().CachedVersion != "v9.9.9" {
		t.Fatalf("Node C accepted forged group-key HMAC manifest!")
	}

	// Also verify Node C rejects a manifest signed with an untrusted Ed25519 private key.
	forgedEd := protocol.OTAManifest{
		Version:   "v99.0.0",
		CreatedAt: manifest.CreatedAt + 2000,
		Artifacts: manifest.Artifacts,
	}
	if err := SignOTAManifestEd25519(wrongPriv, &forgedEd); err != nil {
		t.Fatalf("SignOTAManifestEd25519(wrongPriv): %v", err)
	}
	nodeC.ota.OnManifest(nodeB.RouteID(), forgedEd)
	if nodeC.OTAStatus().CachedVersion != "v9.9.9" {
		t.Fatalf("Node C accepted manifest signed by untrusted Ed25519 key!")
	}
}

func TestOTAPathTraversalAndKeyValidation(t *testing.T) {
	cacheDir := t.TempDir()
	node := NewNode(Config{
		NodeID:      "ota-path-test",
		UserKey:     "ota-path-test-secret-key-1234",
		OTACacheDir: cacheDir,
	}, p2p.ICEOptions{DisableSTUN: true})
	pub, priv, err := GenerateOTAKeypair()
	if err != nil {
		t.Fatalf("GenerateOTAKeypair: %v", err)
	}
	if err := node.SetOTAPublisherPublicKey(pub); err != nil {
		t.Fatalf("SetOTAPublisherPublicKey: %v", err)
	}

	badVersions := []string{
		"",
		".",
		"..",
		"../evil",
		`..\evil`,
		"v1..2",
		"v1.0/../../etc",
		`v1.0\..\..\evil`,
		"v1.0.0;id",
		"v1.0.0 space",
		strings.Repeat("1", 65),
		"nonnumeric",
	}
	for _, bv := range badVersions {
		if err := ValidateOTAVersion(bv); err == nil {
			t.Errorf("ValidateOTAVersion(%q) unexpectedly succeeded", bv)
		}
		if _, err := node.ota.artifactPath(bv, "linux/amd64/full"); err == nil {
			t.Errorf("artifactPath(%q, ...) unexpectedly succeeded", bv)
		}
		if _, err := node.ota.HandleFetchChunk(protocol.OTAFetchChunkRequest{
			Version: bv,
			Key:     "linux/amd64/full",
			Offset:  0,
		}); err == nil {
			t.Errorf("HandleFetchChunk(%q) unexpectedly succeeded", bv)
		}
	}

	badKeys := []string{
		"",
		"linux/amd64",
		"../amd64/full",
		`..\amd64\full`,
		"linux/../full",
		"linux/amd64/..",
		"linux/amd64/full/extra",
		"plan9/amd64/full",
		"linux/z80/full",
		"linux/amd64/evil",
		" linux/amd64/full",
	}
	for _, bk := range badKeys {
		if _, _, _, err := ValidateOTAArtifactKey(bk); err == nil {
			t.Errorf("ValidateOTAArtifactKey(%q) unexpectedly succeeded", bk)
		}
		if _, err := node.ota.artifactPath("v1.0.0", bk); err == nil {
			t.Errorf("artifactPath(\"v1.0.0\", %q) unexpectedly succeeded", bk)
		}
	}

	// Direct filepath.Rel containment check must block escapes from cacheDir.
	if _, err := node.ota.safeCacheJoin("..", "outside"); err == nil {
		t.Fatalf("safeCacheJoin escaped cacheDir with ..")
	}
	if _, err := node.ota.safeCacheJoin("v1.0.0", "..", "..", "outside"); err == nil {
		t.Fatalf("safeCacheJoin escaped cacheDir with nested ..")
	}
	if _, err := node.ota.safeCacheJoin("."); err == nil {
		t.Fatalf("safeCacheJoin allowed cacheDir root itself")
	}
	p, err := node.ota.artifactPath("v1.0.0", "linux/amd64/full")
	if err != nil {
		t.Fatalf("valid artifactPath failed: %v", err)
	}
	rel, err := filepath.Rel(cacheDir, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("artifactPath %q not inside cacheDir %q (rel=%q, err=%v)", p, cacheDir, rel, err)
	}

	// Ensure a manually constructed manifest with traversal version or key cannot pass verification or OnManifest.
	payload := []byte("MZdummy")
	sum := sha256.Sum256(payload)
	evilManifest := protocol.OTAManifest{
		Version:   "../escape",
		CreatedAt: time.Now().Unix(),
		Artifacts: map[string]protocol.OTAArtifact{
			"linux/amd64/full": {
				OS: "linux", Arch: "amd64", Variant: "full",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
			},
		},
	}
	if err := SignOTAManifestEd25519(priv, &evilManifest); err == nil {
		t.Fatalf("SignOTAManifestEd25519 allowed traversal version")
	}
	if VerifyOTAManifestEd25519(pub, evilManifest) {
		t.Fatalf("VerifyOTAManifestEd25519 allowed traversal version")
	}
	node.ota.OnManifest("peer-1", evilManifest)
	if node.OTAStatus().CachedVersion != "" {
		t.Fatalf("OnManifest cached traversal manifest")
	}
}

func TestOTADowngradeAndRollbackRejection(t *testing.T) {
	cacheDir := t.TempDir()
	node := NewNode(Config{
		NodeID:      "ota-downgrade-test",
		UserKey:     "ota-downgrade-test-secret-1234",
		OTACacheDir: cacheDir,
	}, p2p.ICEOptions{DisableSTUN: true})
	pub, priv, err := GenerateOTAKeypair()
	if err != nil {
		t.Fatalf("GenerateOTAKeypair: %v", err)
	}
	if err := node.SetOTAPublisherPublicKey(pub); err != nil {
		t.Fatalf("SetOTAPublisherPublicKey: %v", err)
	}

	// Verify CompareOTAVersions ordering.
	if cmp, err := CompareOTAVersions("0.1.9", BuildVersion); err != nil || cmp >= 0 {
		t.Fatalf("expected 0.1.9 < %s, got cmp=%d err=%v", BuildVersion, cmp, err)
	}
	if cmp, err := CompareOTAVersions("v0.2.0-rc.1", "0.2.0"); err != nil || cmp >= 0 {
		t.Fatalf("expected v0.2.0-rc.1 < 0.2.0, got cmp=%d err=%v", cmp, err)
	}
	if cmp, err := CompareOTAVersions("v0.10.0", "0.2.0"); err != nil || cmp <= 0 {
		t.Fatalf("expected v0.10.0 > 0.2.0, got cmp=%d err=%v", cmp, err)
	}

	payload := []byte("MZtest-windows-binary")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	// 1. Reject manifest older than running BuildVersion (0.2.0), even with valid Ed25519 signature.
	olderThanBuild := protocol.OTAManifest{
		Version:   "0.1.9",
		CreatedAt: time.Now().Unix() + 100,
		Artifacts: map[string]protocol.OTAArtifact{
			"windows/amd64/full": {
				OS: "windows", Arch: "amd64", Variant: "full",
				SHA256: shaHex, Size: int64(len(payload)),
			},
		},
	}
	if err := SignOTAManifestEd25519(priv, &olderThanBuild); err != nil {
		t.Fatalf("SignOTAManifestEd25519 olderThanBuild: %v", err)
	}
	node.ota.OnManifest("peer-1", olderThanBuild)
	if st := node.OTAStatus(); st.CachedVersion != "" {
		t.Fatalf("OnManifest accepted version older than BuildVersion: %+v", st)
	}
	if err := VerifyOTABinaryManifest(pub, olderThanBuild, "windows", BuildVersion, shaHex, int64(len(payload))); err == nil {
		t.Fatalf("VerifyOTABinaryManifest accepted downgrade below BuildVersion")
	}

	// 2. Stage valid newer release v2.0.0, then reject rollback to v1.0.0 even with newer CreatedAt.
	v2 := protocol.OTAManifest{
		Version:   "v2.0.0",
		CreatedAt: time.Now().Unix(),
		Artifacts: map[string]protocol.OTAArtifact{
			"windows/amd64/full": {
				OS: "windows", Arch: "amd64", Variant: "full",
				SHA256: shaHex, Size: int64(len(payload)),
			},
		},
	}
	if err := SignOTAManifestEd25519(priv, &v2); err != nil {
		t.Fatalf("SignOTAManifestEd25519 v2: %v", err)
	}
	if err := node.OTAStageSignedAndPush(v2, map[string][]byte{"windows/amd64/full": payload}); err != nil {
		t.Fatalf("OTAStageSignedAndPush v2: %v", err)
	}

	// Verify VerifyOTABinaryManifest accepts valid v2 Windows binary and rejects forged HMAC / tampered hash.
	if err := VerifyOTABinaryManifest(pub, v2, "windows", BuildVersion, shaHex, int64(len(payload))); err != nil {
		t.Fatalf("VerifyOTABinaryManifest rejected valid Ed25519 Windows binary: %v", err)
	}
	if err := VerifyOTABinaryManifest(pub, v2, "windows", BuildVersion, strings.Repeat("0", 64), int64(len(payload))); err == nil {
		t.Fatalf("VerifyOTABinaryManifest accepted mismatched SHA-256")
	}

	rollbackV1 := protocol.OTAManifest{
		Version:   "v1.0.0",
		CreatedAt: v2.CreatedAt + 5000, // newer timestamp, older version
		Artifacts: v2.Artifacts,
	}
	if err := SignOTAManifestEd25519(priv, &rollbackV1); err != nil {
		t.Fatalf("SignOTAManifestEd25519 rollbackV1: %v", err)
	}
	node.ota.OnManifest("peer-1", rollbackV1)
	if st := node.OTAStatus(); st.CachedVersion != "v2.0.0" {
		t.Fatalf("OnManifest rolled back cached version from v2.0.0 to %q", st.CachedVersion)
	}
}

func TestOTADefaultAutoApplyFalseAndKeygenFiles(t *testing.T) {
	var cfg Config
	if cfg.OTAAutoApply {
		t.Fatalf("Config.OTAAutoApply must default to false")
	}
	node := NewNode(Config{
		NodeID:      "ota-defaults",
		UserKey:     "ota-defaults-secret-key-1234",
		OTACacheDir: t.TempDir(),
	}, p2p.ICEOptions{DisableSTUN: true})
	if node.OTAStatus().AutoApply {
		t.Fatalf("Node.OTAStatus().AutoApply must default to false")
	}

	keyDir := t.TempDir()
	privPath := filepath.Join(keyDir, "ota-publisher.key")
	pubPath := filepath.Join(keyDir, "ota-publisher.pub")
	pubHex, err := GenerateOTAKeypairFiles(privPath, pubPath)
	if err != nil {
		t.Fatalf("GenerateOTAKeypairFiles: %v", err)
	}
	pubKey, err := ParseOTAPublicKeyHex(pubHex)
	if err != nil {
		t.Fatalf("ParseOTAPublicKeyHex: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(privPath)
		if err != nil {
			t.Fatalf("stat private key: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected private key mode 0600, got %v", info.Mode().Perm())
		}
	}

	artifacts := map[string][]byte{
		"windows/amd64/full": []byte("MZ-offline-signed-release"),
		"linux/amd64/router": []byte("ELF-offline-signed-router"),
	}
	m, err := BuildAndSignOTAManifest(privPath, "v0.3.0", artifacts)
	if err != nil {
		t.Fatalf("BuildAndSignOTAManifest: %v", err)
	}
	if !VerifyOTAManifestEd25519(pubKey, m) {
		t.Fatalf("VerifyOTAManifestEd25519 failed on BuildAndSignOTAManifest output")
	}
}
