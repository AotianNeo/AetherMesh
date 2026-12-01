package mesh

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/config"
)

const (
	// SessionAccountIDPrefix is the 2-hex-char ("05") prefix used by Session-style 66-hex Account IDs.
	SessionAccountIDPrefix = "05"
	// SessionAccountIDLen is the canonical length of a Session-style Account ID ("05" + 64 hex chars).
	SessionAccountIDLen = 66
	// SessionSeedBytes is the 128-bit cryptographic master entropy size (encoded as 12 BIP-39 words).
	SessionSeedBytes = 16
	// SessionMnemonicWords is the number of English words in a Session recovery phrase.
	SessionMnemonicWords = 12
	// SessionAccountFileName is the default persisted account file name under the app config directory.
	SessionAccountFileName = "session_account.json"
)

var (
	sessionWordOnce  sync.Once
	sessionWordIndex map[string]int
)

func initSessionWordIndex() {
	sessionWordOnce.Do(func() {
		sessionWordIndex = make(map[string]int, len(sessionWordlist))
		for i, w := range sessionWordlist {
			sessionWordIndex[w] = i
		}
	})
}

// SessionAccount represents a deterministic, mnemonic-backed Session-style anonymous identity.
// A single 12-word recovery phrase deterministically derives:
//   - AccountID: 66-hex "05..." public identifier (safe to share for adding contacts)
//   - Identity:  Ed25519 (and birational X25519) keypair for E2E encryption & signatures
//   - MeshUserKey: private zero-knowledge Mesh isolation key for multi-device sync
type SessionAccount struct {
	Seed        [SessionSeedBytes]byte
	Mnemonic    string
	AccountID   string
	Identity    *DeviceIdentity
	MeshUserKey string
	DisplayName string
	CreatedAt   time.Time
}

type sessionAccountFile struct {
	Version     int    `json:"version"`
	SeedHex     string `json:"seed_hex"`
	AccountID   string `json:"account_id"`
	DisplayName string `json:"display_name,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
}

// DefaultSessionAccountPath returns the default persisted Session account file path (~/.aethermesh/session_account.json).
func DefaultSessionAccountPath() string {
	return filepath.Join(config.DefaultConfigDir(), SessionAccountFileName)
}

// EncodeSessionAccountID formats a 32-byte Ed25519 public key as a 66-hex Session-style Account ID ("05...").
func EncodeSessionAccountID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	return SessionAccountIDPrefix + hex.EncodeToString(pub)
}

// ParseSessionAccountID validates and decodes a 66-hex "05..." Session-style Account ID into a 32-byte Ed25519 public key.
func ParseSessionAccountID(raw string) (ed25519.PublicKey, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != SessionAccountIDLen || !strings.HasPrefix(s, SessionAccountIDPrefix) {
		return nil, fmt.Errorf("session account id must be %d hex chars starting with %q", SessionAccountIDLen, SessionAccountIDPrefix)
	}
	pubBytes, err := hex.DecodeString(s[2:])
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid session account id hex encoding")
	}
	pub := ed25519.PublicKey(pubBytes)
	if _, err := ed25519PublicKeyToX25519(pub); err != nil {
		return nil, fmt.Errorf("invalid session account id curve point: %w", err)
	}
	return pub, nil
}

// IsSessionAccountID reports whether raw (before any optional :scope suffix) uses the 66-hex "05..." format.
func IsSessionAccountID(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		s = s[:idx]
	}
	if len(s) != SessionAccountIDLen || !strings.HasPrefix(s, SessionAccountIDPrefix) {
		return false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// EncodeSessionMnemonic encodes a 16-byte (128-bit) seed into a standard 12-word BIP-39 recovery phrase with 4-bit SHA-256 checksum.
func EncodeSessionMnemonic(seed [SessionSeedBytes]byte) string {
	hash := sha256.Sum256(seed[:])
	checksum := hash[0] >> 4 // 4 bits

	var bits [132]byte
	for i := 0; i < SessionSeedBytes; i++ {
		for b := 0; b < 8; b++ {
			bits[i*8+b] = (seed[i] >> uint(7-b)) & 1
		}
	}
	for b := 0; b < 4; b++ {
		bits[128+b] = (checksum >> uint(3-b)) & 1
	}

	words := make([]string, SessionMnemonicWords)
	for w := 0; w < SessionMnemonicWords; w++ {
		idx := 0
		for b := 0; b < 11; b++ {
			idx = (idx << 1) | int(bits[w*11+b])
		}
		words[w] = sessionWordlist[idx]
	}
	return strings.Join(words, " ")
}

// DecodeSessionMnemonic parses and checksum-verifies a 12-word recovery phrase back into its 16-byte master seed.
func DecodeSessionMnemonic(mnemonic string) ([SessionSeedBytes]byte, error) {
	initSessionWordIndex()

	normalized := strings.NewReplacer(",", " ", "，", " ", ";", " ", "\t", " ", "\n", " ", "\r", " ").Replace(mnemonic)
	words := strings.Fields(strings.ToLower(normalized))
	if len(words) != SessionMnemonicWords {
		return [SessionSeedBytes]byte{}, fmt.Errorf("recovery phrase must contain %d words, got %d", SessionMnemonicWords, len(words))
	}

	var bits [132]byte
	for w, word := range words {
		idx, ok := sessionWordIndex[word]
		if !ok {
			return [SessionSeedBytes]byte{}, fmt.Errorf("unknown recovery phrase word #%d: %q", w+1, word)
		}
		for b := 0; b < 11; b++ {
			bits[w*11+b] = byte((idx >> uint(10-b)) & 1)
		}
	}

	var seed [SessionSeedBytes]byte
	for i := 0; i < SessionSeedBytes; i++ {
		var val byte
		for b := 0; b < 8; b++ {
			val = (val << 1) | bits[i*8+b]
		}
		seed[i] = val
	}

	var gotChecksum byte
	for b := 0; b < 4; b++ {
		gotChecksum = (gotChecksum << 1) | bits[128+b]
	}
	wantChecksum := sha256.Sum256(seed[:])[0] >> 4
	if gotChecksum != wantChecksum {
		clear(seed[:])
		return [SessionSeedBytes]byte{}, errors.New("invalid recovery phrase checksum (please verify word order and spelling)")
	}
	return seed, nil
}

// SessionAccountFromSeed deterministically derives a SessionAccount from a 16-byte master seed.
func SessionAccountFromSeed(seed [SessionSeedBytes]byte, displayName string) (*SessionAccount, error) {
	var edInput [len("aethermesh-session-ed25519-v1:") + SessionSeedBytes]byte
	n := copy(edInput[:], "aethermesh-session-ed25519-v1:")
	copy(edInput[n:], seed[:])
	edSeed := sha256.Sum256(edInput[:])
	clear(edInput[:])

	priv := ed25519.NewKeyFromSeed(edSeed[:])
	clear(edSeed[:])
	pub := priv.Public().(ed25519.PublicKey)

	mac := hmac.New(sha256.New, seed[:])
	mac.Write([]byte("aethermesh-session-mesh-key-v1"))
	meshKey := "ams1-" + hex.EncodeToString(mac.Sum(nil))

	return &SessionAccount{
		Seed:        seed,
		Mnemonic:    EncodeSessionMnemonic(seed),
		AccountID:   EncodeSessionAccountID(pub),
		Identity:    &DeviceIdentity{Priv: priv, Pub: pub},
		MeshUserKey: meshKey,
		DisplayName: strings.TrimSpace(displayName),
		CreatedAt:   time.Now().UTC(),
	}, nil
}

// GenerateSessionAccount generates a brand-new 128-bit cryptographic SessionAccount and 12-word recovery phrase.
func GenerateSessionAccount(displayName string) (*SessionAccount, error) {
	var seed [SessionSeedBytes]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("generate session entropy: %w", err)
	}
	return SessionAccountFromSeed(seed, displayName)
}

// SessionAccountFromMnemonic restores an existing SessionAccount from a 12-word recovery phrase.
func SessionAccountFromMnemonic(mnemonic, displayName string) (*SessionAccount, error) {
	seed, err := DecodeSessionMnemonic(mnemonic)
	if err != nil {
		return nil, err
	}
	return SessionAccountFromSeed(seed, displayName)
}

// Wipe zeroes secret key material held by this SessionAccount.
func (a *SessionAccount) Wipe() {
	if a == nil {
		return
	}
	clear(a.Seed[:])
	a.Mnemonic = ""
	a.MeshUserKey = ""
	if a.Identity != nil {
		a.Identity.Wipe()
	}
}

// SaveSessionAccount atomically persists a SessionAccount with 0600 file permissions.
func SaveSessionAccount(path string, acc *SessionAccount) error {
	if acc == nil {
		return errors.New("nil session account")
	}
	if strings.TrimSpace(path) == "" {
		path = DefaultSessionAccountPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create session account dir: %w", err)
	}
	created := acc.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	raw, err := json.MarshalIndent(sessionAccountFile{
		Version:     1,
		SeedHex:     hex.EncodeToString(acc.Seed[:]),
		AccountID:   acc.AccountID,
		DisplayName: acc.DisplayName,
		CreatedAt:   created.Format(time.RFC3339),
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal session account: %w", err)
	}
	defer clear(raw)

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write session account temp: %w", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmp, 0o600)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace session account: %w", err)
	}
	return nil
}

// LoadSessionAccount loads and re-derives a persisted SessionAccount from path.
func LoadSessionAccount(path string) (*SessionAccount, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultSessionAccountPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	var sf sessionAccountFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, fmt.Errorf("parse session account: %w", err)
	}
	seedBytes, err := hex.DecodeString(strings.TrimSpace(sf.SeedHex))
	if err != nil || len(seedBytes) != SessionSeedBytes {
		return nil, errors.New("invalid session account seed length")
	}
	defer clear(seedBytes)

	var seed [SessionSeedBytes]byte
	copy(seed[:], seedBytes)
	acc, err := SessionAccountFromSeed(seed, sf.DisplayName)
	if err != nil {
		return nil, err
	}
	if sf.AccountID != "" && !strings.EqualFold(sf.AccountID, acc.AccountID) {
		acc.Wipe()
		return nil, errors.New("session account id mismatch")
	}
	if ts, perr := time.Parse(time.RFC3339, sf.CreatedAt); perr == nil {
		acc.CreatedAt = ts
	}
	return acc, nil
}
