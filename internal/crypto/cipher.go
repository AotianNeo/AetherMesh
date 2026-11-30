package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// DeriveKey derives a 32-byte AES-256 key from room and token using HKDF-SHA256.
func DeriveKey(room, token string) ([]byte, error) {
	salt := sha256.Sum256([]byte("aethermesh/salt/v1/" + room))
	reader := hkdf.New(sha256.New, []byte(token), salt[:], []byte("aethermesh/signal-aead/v1"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("hkdf derive key: %w", err)
	}
	return key, nil
}

// TopicHash derives an opaque signaling topic name from room and token so
// public brokers never see the plaintext room id.
func TopicHash(room, token string) string {
	h := sha256.Sum256([]byte("aethermesh/topic/v1/" + room + ":" + token))
	return hex.EncodeToString(h[:16])
}

// Encrypt encrypts plaintext with AES-256-GCM and returns base64(nonce || ciphertext).
func Encrypt(key, plaintext, aad []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt decodes base64(nonce || ciphertext) and authenticates with AES-256-GCM.
func Decrypt(key []byte, encoded string, aad []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	plaintext, err := gcm.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed (invalid token or corrupted payload): %w", err)
	}
	return plaintext, nil
}
