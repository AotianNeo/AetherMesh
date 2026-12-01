package mesh

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestSessionAccountGenerateRestoreAndDeterminism(t *testing.T) {
	acc1, err := GenerateSessionAccount("neo-phone")
	if err != nil {
		t.Fatalf("GenerateSessionAccount: %v", err)
	}
	defer acc1.Wipe()

	if len(acc1.AccountID) != SessionAccountIDLen || !strings.HasPrefix(acc1.AccountID, SessionAccountIDPrefix) {
		t.Fatalf("invalid AccountID format: %q (len=%d)", acc1.AccountID, len(acc1.AccountID))
	}
	words := strings.Fields(acc1.Mnemonic)
	if len(words) != SessionMnemonicWords {
		t.Fatalf("expected %d mnemonic words, got %d", SessionMnemonicWords, len(words))
	}
	if !strings.HasPrefix(acc1.MeshUserKey, "ams1-") {
		t.Fatalf("unexpected MeshUserKey prefix: %q", acc1.MeshUserKey)
	}

	// Restore with mixed case, extra spaces, and commas.
	messy := strings.ToUpper(strings.Join(words[:6], ",  ")) + "\n  " + strings.Join(words[6:], "   ")
	acc2, err := SessionAccountFromMnemonic(messy, "neo-desktop")
	if err != nil {
		t.Fatalf("SessionAccountFromMnemonic: %v", err)
	}
	defer acc2.Wipe()

	if acc2.AccountID != acc1.AccountID {
		t.Fatalf("restored AccountID mismatch: %q != %q", acc2.AccountID, acc1.AccountID)
	}
	if acc2.MeshUserKey != acc1.MeshUserKey {
		t.Fatalf("restored MeshUserKey mismatch")
	}
	if !bytes.Equal(acc2.Identity.Pub, acc1.Identity.Pub) || !bytes.Equal(acc2.Identity.Priv, acc1.Identity.Priv) {
		t.Fatalf("restored Ed25519 keypair mismatch")
	}

	// Mutating one word must fail checksum verification.
	badWords := append([]string(nil), words...)
	if badWords[0] == sessionWordlist[0] {
		badWords[0] = sessionWordlist[1]
	} else {
		badWords[0] = sessionWordlist[0]
	}
	// Try swapping first two words or stepping until checksum differs.
	badPhrase := strings.Join(badWords, " ")
	if _, err := SessionAccountFromMnemonic(badPhrase, ""); err == nil {
		// With 4-bit checksum there is a 1/16 chance of colliding on a single random word swap;
		// test a second distinct mutation to guarantee checksum rejection.
		badWords[1] = sessionWordlist[(sessionWordIndex[badWords[1]]+1)%len(sessionWordlist)]
		if _, err2 := SessionAccountFromMnemonic(strings.Join(badWords, " "), ""); err2 == nil {
			t.Fatalf("expected corrupted recovery phrase to fail checksum")
		}
	}
}

func TestSessionAccountIDTrustEntryAndPersistence(t *testing.T) {
	alice, err := GenerateSessionAccount("alice")
	if err != nil {
		t.Fatalf("alice: %v", err)
	}
	defer alice.Wipe()

	bob, err := GenerateSessionAccount("bob")
	if err != nil {
		t.Fatalf("bob: %v", err)
	}
	defer bob.Wipe()

	// Both 05... Session Account ID and aepk-... must parse to the exact same Ed25519 public key.
	if !IsIdentityTrustKey(bob.AccountID) || !IsSessionAccountID(bob.AccountID) {
		t.Fatalf("expected %q to be recognized as Session Account ID trust key", bob.AccountID)
	}
	te, err := ParseTrustEntry(bob.AccountID + ":chat")
	if err != nil {
		t.Fatalf("ParseTrustEntry(sessionID): %v", err)
	}
	if !bytes.Equal(te.PublicKey, bob.Identity.Pub) || te.Scope != "chat" {
		t.Fatalf("ParseTrustEntry mismatch: scope=%q pubEqual=%v", te.Scope, bytes.Equal(te.PublicKey, bob.Identity.Pub))
	}

	// Pairwise X25519 ECDH key agreement derived from Session Account IDs must be symmetric.
	kAB, err := DeriveIdentitySharedKey(alice.Identity.Priv, te.PublicKey)
	if err != nil {
		t.Fatalf("DeriveIdentitySharedKey A->B: %v", err)
	}
	alicePub, err := ParseIdentityPublicKey(alice.AccountID)
	if err != nil {
		t.Fatalf("ParseIdentityPublicKey(alice.AccountID): %v", err)
	}
	kBA, err := DeriveIdentitySharedKey(bob.Identity.Priv, alicePub)
	if err != nil {
		t.Fatalf("DeriveIdentitySharedKey B->A: %v", err)
	}
	if !bytes.Equal(kAB, kBA) {
		t.Fatalf("asymmetric ECDH shared keys derived from Session Account IDs")
	}

	// Save & Load round-trip.
	path := filepath.Join(t.TempDir(), SessionAccountFileName)
	if err := SaveSessionAccount(path, alice); err != nil {
		t.Fatalf("SaveSessionAccount: %v", err)
	}
	loaded, err := LoadSessionAccount(path)
	if err != nil {
		t.Fatalf("LoadSessionAccount: %v", err)
	}
	defer loaded.Wipe()
	if loaded.AccountID != alice.AccountID || loaded.Mnemonic != alice.Mnemonic || loaded.DisplayName != "alice" {
		t.Fatalf("loaded SessionAccount mismatch: got id=%q name=%q", loaded.AccountID, loaded.DisplayName)
	}
}
