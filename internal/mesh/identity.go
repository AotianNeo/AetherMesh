package mesh

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/crypto/hkdf"
	"aethermesh/internal/config"
)

const (
	// IdentityPublicKeyPrefix prefixes canonical base64url-encoded Ed25519 device public keys.
	IdentityPublicKeyPrefix = "aepk-"
	// IdentityKeyFileName is the filename under the config directory holding the device Ed25519 keypair.
	IdentityKeyFileName = "identity.key"
)

var curve25519P = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

// DeviceIdentity holds the node's persistent Ed25519 identity keypair.
type DeviceIdentity struct {
	mu   sync.RWMutex
	Priv ed25519.PrivateKey
	Pub  ed25519.PublicKey
}

type identityKeyFile struct {
	Version    int    `json:"version"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// TrustEntry represents a parsed aepk-<base64url>:<scope> trust specification.
type TrustEntry struct {
	PublicKey    ed25519.PublicKey
	PublicKeyStr string
	Scope        string
}

// DefaultIdentityKeyPath returns the default per-device Ed25519 identity keypair path (~/.aethermesh/identity.key).
func DefaultIdentityKeyPath() string {
	return filepath.Join(config.DefaultConfigDir(), IdentityKeyFileName)
}

// GenerateDeviceIdentity generates a fresh ephemeral Ed25519 DeviceIdentity.
func GenerateDeviceIdentity() (*DeviceIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 identity: %w", err)
	}
	return &DeviceIdentity{Priv: priv, Pub: pub}, nil
}

// LoadOrCreateDeviceIdentity loads the per-device Ed25519 identity keypair from path
// (defaulting to ~/.aethermesh/identity.key) or creates and persists one with 0600 permissions.
func LoadOrCreateDeviceIdentity(path string) (*DeviceIdentity, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultIdentityKeyPath()
	}

	if id, err := loadDeviceIdentityFile(path); err == nil {
		return id, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	id, err := GenerateDeviceIdentity()
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create identity dir: %w", err)
	}

	payload, err := json.MarshalIndent(identityKeyFile{
		Version:    1,
		PrivateKey: base64.RawURLEncoding.EncodeToString(id.Priv),
		PublicKey:  id.PublicKeyString(),
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal identity key: %w", err)
	}
	defer clear(payload)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			id.Wipe()
			return loadDeviceIdentityFile(path)
		}
		return nil, fmt.Errorf("create identity key %s: %w", path, err)
	}
	_, writeErr := f.Write(payload)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("write identity key %s: %w", path, writeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close identity key %s: %w", path, closeErr)
	}
	return id, nil
}

func loadDeviceIdentityFile(path string) (*DeviceIdentity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("restrict identity key permissions %s: %w", path, err)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	var kf identityKeyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, fmt.Errorf("parse identity key %s: %w", path, err)
	}
	privBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(kf.PrivateKey), "="))
	if err != nil {
		return nil, fmt.Errorf("decode identity private key: %w", err)
	}
	var priv ed25519.PrivateKey
	switch len(privBytes) {
	case ed25519.PrivateKeySize:
		priv = ed25519.PrivateKey(privBytes)
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(privBytes)
		clear(privBytes)
	default:
		clear(privBytes)
		return nil, fmt.Errorf("invalid identity private key length %d", len(privBytes))
	}
	pub := priv.Public().(ed25519.PublicKey)
	if kf.PublicKey != "" {
		parsedPub, err := ParseIdentityPublicKey(kf.PublicKey)
		if err != nil || !bytes.Equal(parsedPub, pub) {
			clear(priv)
			return nil, errors.New("identity key file public_key mismatch")
		}
	}
	return &DeviceIdentity{Priv: priv, Pub: pub}, nil
}

// PublicKeyString returns the canonical aepk-<base64url> string for this device.
func (id *DeviceIdentity) PublicKeyString() string {
	if id == nil {
		return ""
	}
	return EncodeIdentityPublicKey(id.Pub)
}

// SessionAccountID returns the 66-hex Session-style "05..." Account ID for this device.
func (id *DeviceIdentity) SessionAccountID() string {
	if id == nil {
		return ""
	}
	return EncodeSessionAccountID(id.Pub)
}

// RouteID returns the deterministic overlay RouteID derived from this device's Ed25519 public key.
func (id *DeviceIdentity) RouteID() string {
	if id == nil {
		return ""
	}
	return DeriveIdentityRouteID(id.Pub)
}

// HasPrivateKey reports whether this identity holds an active Ed25519 private key.
func (id *DeviceIdentity) HasPrivateKey() bool {
	if id == nil {
		return false
	}
	id.mu.RLock()
	ok := len(id.Priv) == ed25519.PrivateKeySize
	id.mu.RUnlock()
	return ok
}

// SignTranscriptBase64 signs a domain-separated transcript while holding the
// identity read lock so concurrent Wipe() during shutdown never data-races.
func (id *DeviceIdentity) SignTranscriptBase64(domain string, parts ...[]byte) (string, error) {
	if id == nil {
		return "", errors.New("invalid ed25519 private key")
	}
	id.mu.RLock()
	defer id.mu.RUnlock()
	return SignTranscriptBase64(id.Priv, domain, parts...)
}

// Wipe zeroes the private key bytes held in memory.
func (id *DeviceIdentity) Wipe() {
	if id == nil {
		return
	}
	id.mu.Lock()
	clear(id.Priv)
	id.Priv = nil
	id.mu.Unlock()
}

// EncodeIdentityPublicKey formats an Ed25519 public key as aepk-<base64url>.
func EncodeIdentityPublicKey(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	return IdentityPublicKeyPrefix + base64.RawURLEncoding.EncodeToString(pub)
}

// ParseIdentityPublicKey parses either a 66-hex Session-style "05..." Account ID
// or an aepk-<base64url> string into a 32-byte Ed25519 public key.
func ParseIdentityPublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if IsSessionAccountID(s) {
		return ParseSessionAccountID(s)
	}
	if !strings.HasPrefix(s, IdentityPublicKeyPrefix) {
		return nil, fmt.Errorf("identity public key must start with %q or %q", SessionAccountIDPrefix, IdentityPublicKeyPrefix)
	}
	b64 := strings.TrimRight(strings.TrimPrefix(s, IdentityPublicKeyPrefix), "=")
	if b64 == "" {
		return nil, errors.New("empty identity public key")
	}
	b, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode identity public key: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key size %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}

// IsIdentityTrustKey reports whether raw uses either the Session-style "05..." Account ID
// or the aepk-<base64url> public key format.
func IsIdentityTrustKey(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.HasPrefix(s, IdentityPublicKeyPrefix) || IsSessionAccountID(s)
}

// NormalizeTrustScopeStrict validates and normalizes a trust scope ("chat", "tcp", "all", "control").
func NormalizeTrustScopeStrict(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "all", "tcp", "chat", "control":
		return strings.ToLower(strings.TrimSpace(s)), true
	default:
		return "", false
	}
}

// ParseTrustEntry parses either a 05<64hex>[:scope] Session Account ID
// or an aepk-<base64url>[:scope] trust entry (defaulting scope to "chat").
func ParseTrustEntry(raw string) (TrustEntry, error) {
	s := strings.TrimSpace(raw)
	if !IsIdentityTrustKey(s) {
		return TrustEntry{}, fmt.Errorf("trust entry must be a 66-hex %q account id or start with %q", SessionAccountIDPrefix, IdentityPublicKeyPrefix)
	}
	keyPart := s
	scope := "chat"
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		keyPart = s[:idx]
		rawScope := s[idx+1:]
		sc, ok := NormalizeTrustScopeStrict(rawScope)
		if !ok {
			return TrustEntry{}, fmt.Errorf("invalid trust scope %q (allowed: chat, tcp, all, control)", rawScope)
		}
		scope = sc
	}
	pub, err := ParseIdentityPublicKey(keyPart)
	if err != nil {
		return TrustEntry{}, err
	}
	return TrustEntry{
		PublicKey:    pub,
		PublicKeyStr: EncodeIdentityPublicKey(pub),
		Scope:        scope,
	}, nil
}

// DeriveIdentityRouteID derives an opaque overlay RouteID ("n-<16hex>") from an Ed25519 public key.
func DeriveIdentityRouteID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("aethermesh-identity-route:"))
	h.Write(pub)
	sum := h.Sum(nil)
	return "n-" + hex.EncodeToString(sum[:8])
}

// BuildTranscript builds a length-prefixed, domain-separated canonical byte sequence for signing/hashing.
func BuildTranscript(domain string, parts ...[]byte) []byte {
	total := 4 + len(domain)
	for _, p := range parts {
		total += 4 + len(p)
	}
	out := make([]byte, 0, total)
	out = binary.BigEndian.AppendUint32(out, uint32(len(domain)))
	out = append(out, domain...)
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// SignTranscript signs a domain-separated, length-prefixed transcript using an Ed25519 private key.
func SignTranscript(priv ed25519.PrivateKey, domain string, parts ...[]byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key")
	}
	msg := BuildTranscript(domain, parts...)
	return ed25519.Sign(priv, msg), nil
}

// VerifyTranscript verifies an Ed25519 signature over a domain-separated, length-prefixed transcript.
func VerifyTranscript(pub ed25519.PublicKey, sig []byte, domain string, parts ...[]byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := BuildTranscript(domain, parts...)
	return ed25519.Verify(pub, msg, sig)
}

// SignTranscriptBase64 signs a domain-separated transcript and returns standard base64 signature string.
func SignTranscriptBase64(priv ed25519.PrivateKey, domain string, parts ...[]byte) (string, error) {
	sig, err := SignTranscript(priv, domain, parts...)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyTranscriptBase64 verifies a base64-encoded Ed25519 signature over a domain-separated transcript.
func VerifyTranscriptBase64(pub ed25519.PublicKey, sigB64, domain string, parts ...[]byte) bool {
	if sigB64 == "" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return VerifyTranscript(pub, sig, domain, parts...)
}

func reverseBytes32(src []byte) [32]byte {
	var out [32]byte
	for i := 0; i < 32; i++ {
		out[i] = src[31-i]
	}
	return out
}

func ed25519PublicKeyToX25519(pub ed25519.PublicKey) (*ecdh.PublicKey, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key length")
	}
	var yLE [32]byte
	copy(yLE[:], pub)
	yLE[31] &= 0x7f
	yBE := reverseBytes32(yLE[:])
	y := new(big.Int).SetBytes(yBE[:])
	if y.Cmp(curve25519P) >= 0 {
		return nil, errors.New("non-canonical ed25519 y-coordinate")
	}

	one := big.NewInt(1)
	num := new(big.Int).Add(one, y)
	num.Mod(num, curve25519P)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, curve25519P)
	if den.Sign() == 0 {
		return nil, errors.New("degenerate ed25519 public key")
	}
	denInv := new(big.Int).ModInverse(den, curve25519P)
	if denInv == nil {
		return nil, errors.New("degenerate ed25519 public key")
	}
	u := new(big.Int).Mul(num, denInv)
	u.Mod(u, curve25519P)
	if u.Sign() == 0 {
		return nil, errors.New("degenerate x25519 u-coordinate")
	}

	var uBE [32]byte
	u.FillBytes(uBE[:])
	uLE := reverseBytes32(uBE[:])
	return ecdh.X25519().NewPublicKey(uLE[:])
}

func ed25519PrivateKeyToX25519(priv ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key length")
	}
	h := sha512.Sum512(priv.Seed())
	defer clear(h[:])
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return ecdh.X25519().NewPrivateKey(h[:32])
}

// DeriveIdentitySharedKey derives a symmetric 32-byte pairwise key between myPriv and peerPub
// using Ed25519->X25519 birational key agreement and HKDF-SHA256 bound to both public keys.
func DeriveIdentitySharedKey(myPriv ed25519.PrivateKey, peerPub ed25519.PublicKey) ([]byte, error) {
	xPriv, err := ed25519PrivateKeyToX25519(myPriv)
	if err != nil {
		return nil, err
	}
	xPub, err := ed25519PublicKeyToX25519(peerPub)
	if err != nil {
		return nil, err
	}
	shared, err := xPriv.ECDH(xPub)
	if err != nil {
		return nil, fmt.Errorf("identity ecdh: %w", err)
	}
	defer clear(shared)

	myPub := myPriv.Public().(ed25519.PublicKey)
	first, second := myPub, peerPub
	if bytes.Compare(first, second) > 0 {
		first, second = second, first
	}
	info := BuildTranscript("aethermesh-identity-shared-key", first, second)
	r := hkdf.New(sha256.New, shared, []byte("aethermesh-identity-ecdh-salt"), info)
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, fmt.Errorf("hkdf identity shared key: %w", err)
	}
	return out, nil
}
