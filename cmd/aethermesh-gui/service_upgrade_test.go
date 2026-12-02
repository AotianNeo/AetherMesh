package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestComputeFileSHA256AndVerifySignedUpgradeBinary(t *testing.T) {
	dir := t.TempDir()
	cand := filepath.Join(dir, "aethermesh-new")
	payload := []byte("mock-binary-payload-v2")
	if err := os.WriteFile(cand, payload, 0o755); err != nil {
		t.Fatalf("write candidate: %v", err)
	}

	gotHash, err := computeFileSHA256(cand)
	if err != nil {
		t.Fatalf("computeFileSHA256: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	if gotHash != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("hash mismatch: got %s want %x", gotHash, wantSum)
	}

	// 1. Unsigned binary must be rejected (requires OS elevation).
	if _, err := verifySignedUpgradeBinary(cand, cand); err == nil {
		t.Fatal("expected unsigned binary to be rejected for silent upgrade")
	}

	// 2. Valid Ed25519 release signature must pass.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	origPub := releaseOTAPubKeyHex
	releaseOTAPubKeyHex = hex.EncodeToString(pub)
	defer func() { releaseOTAPubKeyHex = origPub }()

	sig := ed25519.Sign(priv, wantSum[:])
	if err := os.WriteFile(cand+".sig", []byte(hex.EncodeToString(sig)), 0o644); err != nil {
		t.Fatalf("write sig: %v", err)
	}
	method, err := verifySignedUpgradeBinary(cand, cand)
	if err != nil || method != "ed25519" {
		t.Fatalf("expected ed25519 verification to succeed, got method=%q err=%v", method, err)
	}

	// 3. Tampered binary must fail verification.
	if err := os.WriteFile(cand, []byte("tampered-payload"), 0o755); err != nil {
		t.Fatalf("tamper candidate: %v", err)
	}
	if _, err := verifySignedUpgradeBinary(cand, cand); err == nil {
		t.Fatal("expected tampered binary to fail Ed25519 verification")
	}
}

func TestFrontendShellDetectsBackendUpgradeNeeded(t *testing.T) {
	var backendHash string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "aether_token", Value: "tok-test"})
			_, _ = w.Write([]byte(`{"ok":true,"role":"backend"}`))
		case "/api/state":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connected":          true,
				"backend_build_hash": backendHash,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()

	sh := newFrontendShell(backend.Listener.Addr().String())
	sh.buildHash = "front-hash-123"
	sh.listenPort = "0"
	h := sh.routes()

	// Missing/old backend hash -> backend_upgrade_needed: true
	req1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:0/api/state", nil)
	req1.RemoteAddr = "127.0.0.1:50001"
	req1.AddCookie(&http.Cookie{Name: "aether_token", Value: sh.sessionToken})
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec1.Code, rec1.Body.String())
	}
	var out1 map[string]any
	if err := json.Unmarshal(rec1.Body.Bytes(), &out1); err != nil {
		t.Fatalf("decode out1: %v", err)
	}
	if out1["backend_upgrade_needed"] != true {
		t.Fatalf("expected backend_upgrade_needed=true, got %#v", out1["backend_upgrade_needed"])
	}

	// Matching hash -> backend_upgrade_needed: false
	backendHash = "front-hash-123"
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:0/api/state", nil)
	req2.RemoteAddr = "127.0.0.1:50001"
	req2.AddCookie(&http.Cookie{Name: "aether_token", Value: sh.sessionToken})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var out2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil {
		t.Fatalf("decode out2: %v", err)
	}
	if out2["backend_upgrade_needed"] != false {
		t.Fatalf("expected backend_upgrade_needed=false, got %#v", out2["backend_upgrade_needed"])
	}
}

func TestFrontendShellFeatureVersionSkipsUIOnlyRebuild(t *testing.T) {
	backendVer := currentDaemonFeatureVersion
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "aether_token", Value: "tok-ver"})
			_, _ = w.Write([]byte(`{"ok":true,"role":"backend"}`))
		case "/api/state":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connected":              true,
				"backend_build_hash":     "old-ui-hash-aaa",
				"daemon_feature_version": backendVer,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()

	sh := newFrontendShell(backend.Listener.Addr().String())
	sh.buildHash = "new-ui-hash-bbb"
	sh.listenPort = "0"
	h := sh.routes()

	// Same daemon_feature_version with different binary hash (UI-only rebuild) -> false.
	req1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:0/api/state", nil)
	req1.RemoteAddr = "127.0.0.1:50002"
	req1.AddCookie(&http.Cookie{Name: "aether_token", Value: sh.sessionToken})
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	var out1 map[string]any
	if err := json.Unmarshal(rec1.Body.Bytes(), &out1); err != nil {
		t.Fatalf("decode out1: %v", err)
	}
	if out1["backend_upgrade_needed"] != false {
		t.Fatalf("expected backend_upgrade_needed=false on matching feature version, got %#v", out1["backend_upgrade_needed"])
	}

	// Older daemon_feature_version -> true.
	backendVer = currentDaemonFeatureVersion - 1
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:0/api/state", nil)
	req2.RemoteAddr = "127.0.0.1:50002"
	req2.AddCookie(&http.Cookie{Name: "aether_token", Value: sh.sessionToken})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var out2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil {
		t.Fatalf("decode out2: %v", err)
	}
	if out2["backend_upgrade_needed"] != true {
		t.Fatalf("expected backend_upgrade_needed=true on older feature version, got %#v", out2["backend_upgrade_needed"])
	}
}
