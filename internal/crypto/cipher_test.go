package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
)

func TestDeriveKeyDeterminismIsolationAndValidation(t *testing.T) {
	if _, err := DeriveKey("", "valid-token"); err == nil {
		t.Fatal("expected error for empty room")
	}
	if _, err := DeriveKey("   ", "valid-token"); err == nil {
		t.Fatal("expected error for whitespace-only room")
	}
	if _, err := DeriveKey("valid-room", ""); err == nil {
		t.Fatal("expected error for empty token")
	}
	if _, err := DeriveKey("valid-room", "\t\n"); err == nil {
		t.Fatal("expected error for whitespace-only token")
	}

	k1, err := DeriveKey("room-alpha", "token-secret-1")
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}
	if len(k1) != 32 {
		t.Fatalf("expected 32-byte AES-256 key, got %d", len(k1))
	}

	k1Repeat, err := DeriveKey("room-alpha", "token-secret-1")
	if err != nil {
		t.Fatalf("DeriveKey repeat failed: %v", err)
	}
	if !bytes.Equal(k1, k1Repeat) {
		t.Fatal("expected deterministic key derivation")
	}

	kDiffRoom, err := DeriveKey("room-beta", "token-secret-1")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k1, kDiffRoom) {
		t.Fatal("distinct rooms produced identical key")
	}

	kDiffToken, err := DeriveKey("room-alpha", "token-secret-2")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k1, kDiffToken) {
		t.Fatal("distinct tokens produced identical key")
	}

	kSwapped, err := DeriveKey("token-secret-1", "room-alpha")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k1, kSwapped) {
		t.Fatal("swapping room and token produced identical key")
	}
}

func TestTopicHashProperties(t *testing.T) {
	h1 := TopicHash("room-123", "tok-abc")
	if len(h1) != 32 {
		t.Fatalf("expected 32 hex chars (16 bytes), got %d (%q)", len(h1), h1)
	}
	if _, err := hex.DecodeString(h1); err != nil {
		t.Fatalf("expected valid hex string, got %q: %v", h1, err)
	}
	if strings.Contains(strings.ToLower(h1), "room") || strings.Contains(strings.ToLower(h1), "aether") {
		t.Fatalf("TopicHash leaked plaintext identifier: %q", h1)
	}
	if TopicHash("room-123", "tok-abc") != h1 {
		t.Fatal("TopicHash must be deterministic")
	}
	if TopicHash("room-124", "tok-abc") == h1 {
		t.Fatal("TopicHash collision across distinct rooms")
	}
	if TopicHash("room-123", "tok-abd") == h1 {
		t.Fatal("TopicHash collision across distinct tokens")
	}
}

func TestEncryptDecryptRoundTripNonceUniquenessAndKeySizes(t *testing.T) {
	key, err := DeriveKey("room-gcm", "token-gcm-secret")
	if err != nil {
		t.Fatal(err)
	}

	// Strict AES-256 key size enforcement (must reject AES-128 / AES-192 / arbitrary sizes).
	for _, badLen := range []int{0, 1, 15, 16, 24, 31, 33, 64} {
		badKey := make([]byte, badLen)
		if _, err := Encrypt(badKey, []byte("msg"), nil); err == nil {
			t.Fatalf("Encrypt accepted invalid key length %d", badLen)
		}
		if _, err := Decrypt(badKey, "AAAA", nil); err == nil {
			t.Fatalf("Decrypt accepted invalid key length %d", badLen)
		}
	}

	// Empty plaintext (nil and zero-length) + large payload + AAD variations.
	cases := []struct {
		name  string
		plain []byte
		aad   []byte
	}{
		{name: "nil-plain-nil-aad", plain: nil, aad: nil},
		{name: "empty-plain-with-aad", plain: []byte{}, aad: []byte("topic-aad")},
		{name: "small-json", plain: []byte(`{"type":"offer","sdp":"v=0"}`), aad: []byte("0123456789abcdef")},
		{name: "large-128kb", plain: bytes.Repeat([]byte{0x5A, 0xA5, 0x00, 0xFF}, 32*1024), aad: []byte("bulk-aad")},
	}
	for _, tc := range cases {
		ct, err := Encrypt(key, tc.plain, tc.aad)
		if err != nil {
			t.Fatalf("%s: Encrypt failed: %v", tc.name, err)
		}
		pt, err := Decrypt(key, ct, tc.aad)
		if err != nil {
			t.Fatalf("%s: Decrypt failed: %v", tc.name, err)
		}
		if pt == nil {
			t.Fatalf("%s: expected non-nil slice from Decrypt", tc.name)
		}
		if !bytes.Equal(pt, tc.plain) {
			t.Fatalf("%s: plaintext mismatch", tc.name)
		}
	}

	// Nonce uniqueness across repeated encryptions of identical inputs.
	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		ct, err := Encrypt(key, []byte("same-plaintext"), []byte("same-aad"))
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[ct]; dup {
			t.Fatalf("duplicate nonce/ciphertext generated at iteration %d", i)
		}
		seen[ct] = struct{}{}
	}
}

func TestDecryptRejectsTamperingTruncationAndNonCanonicalBase64(t *testing.T) {
	key, err := DeriveKey("room-sec", "token-sec-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := DeriveKey("room-sec", "token-sec-different")
	if err != nil {
		t.Fatal(err)
	}

	// Length 1 byte -> sealed = 12 (nonce) + 1 (ct) + 16 (tag) = 29 bytes -> base64 ends with "=" (2 unused padding bits).
	aad := []byte("topic-binding-v1")
	ct, err := Encrypt(key, []byte("X"), aad)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Wrong key.
	if _, err := Decrypt(otherKey, ct, aad); err == nil {
		t.Fatal("expected wrong key to fail authentication")
	}

	// 2. Wrong / missing AAD.
	if _, err := Decrypt(key, ct, []byte("topic-binding-v2")); err == nil {
		t.Fatal("expected modified AAD to fail authentication")
	}
	if _, err := Decrypt(key, ct, nil); err == nil {
		t.Fatal("expected stripped AAD to fail authentication")
	}

	// 3. Bit-flip in nonce, ciphertext body, and GCM tag.
	raw, err := base64.StdEncoding.DecodeString(ct)
	if err != nil {
		t.Fatal(err)
	}
	for _, pos := range []int{0, 11, 12, len(raw) - 1} {
		mut := append([]byte(nil), raw...)
		mut[pos] ^= 0x01
		mutB64 := base64.StdEncoding.EncodeToString(mut)
		if _, err := Decrypt(key, mutB64, aad); err == nil {
			t.Fatalf("expected bit flip at byte %d to fail authentication", pos)
		}
	}

	// 4. Truncated ciphertexts.
	if _, err := Decrypt(key, "", aad); err == nil {
		t.Fatal("expected empty ciphertext to fail")
	}
	shortB64 := base64.StdEncoding.EncodeToString(raw[:27]) // < 12 + 16
	if _, err := Decrypt(key, shortB64, aad); err == nil {
		t.Fatal("expected truncated (<28B) ciphertext to fail")
	}

	// 5. Invalid base64, embedded newline, and non-canonical padding bit malleability.
	if _, err := Decrypt(key, "not-valid-base64!!!", aad); err == nil {
		t.Fatal("expected invalid base64 to fail")
	}
	if _, err := Decrypt(key, ct[:8]+"\r\n"+ct[8:], aad); err == nil {
		t.Fatal("expected embedded CRLF in base64 to be rejected by Strict decoder")
	}
	// Mutate the last character before '=' so unused low bit is non-zero while decoded bytes stay identical under non-strict base64.
	const stdAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	idx := strings.IndexByte(stdAlpha, ct[len(ct)-2])
	if idx < 0 {
		t.Fatalf("unexpected base64 char before '=': %q", ct)
	}
	malleated := ct[:len(ct)-2] + string(stdAlpha[idx^1]) + "="
	if _, err := Decrypt(key, malleated, aad); err == nil {
		t.Fatal("expected non-canonical base64 padding bits to be rejected")
	}
}

func TestConcurrentEncryptDecryptRace(t *testing.T) {
	key, err := DeriveKey("concurrent-room", "concurrent-token")
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("shared-aad")

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := []byte(strings.Repeat("payload-", (id%7)+1))
			for i := 0; i < 25; i++ {
				ct, err := Encrypt(key, msg, aad)
				if err != nil {
					t.Errorf("Encrypt failed: %v", err)
					return
				}
				pt, err := Decrypt(key, ct, aad)
				if err != nil {
					t.Errorf("Decrypt failed: %v", err)
					return
				}
				if !bytes.Equal(pt, msg) {
					t.Errorf("roundtrip mismatch")
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
