package mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"aethermesh/internal/config"
	"golang.org/x/crypto/argon2"
)

const (
	e2eArgonTime    uint32 = 3
	e2eArgonMemory  uint32 = 32 * 1024
	e2eArgonThreads uint8  = 2
	e2eArgonKeyLen  uint32 = 32

	leaseSetIdentityDomain = "aethermesh-leaseset-id"
)

type trustedKeyEntry struct {
	peerE2E     []byte
	sessionKey  []byte
	scope       string
	identityPub ed25519.PublicKey
	identityStr string
	isPublicKey bool
}

func normalizeTrustScope(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "all", "tcp", "chat", "control":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "chat"
	}
}

func deriveFriendSessionKey(keyA, keyB []byte) []byte {
	first, second := keyA, keyB
	if bytes.Compare(keyA, keyB) > 0 {
		first, second = keyB, keyA
	}
	mac := hmac.New(sha256.New, first)
	mac.Write([]byte("aethermesh-friend-pair:"))
	mac.Write(second)
	return mac.Sum(nil)
}

func buildTrustedKeyEntries(userKey string, e2eKey []byte, selfID *DeviceIdentity, trustedMap map[string]string) ([]trustedKeyEntry, error) {
	if len(trustedMap) == 0 {
		return nil, nil
	}
	var entries []trustedKeyEntry
	for rawKey, rawScope := range trustedMap {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			continue
		}
		if IsIdentityTrustKey(k) {
			spec := k
			if !strings.Contains(k, ":") && strings.TrimSpace(rawScope) != "" {
				spec = k + ":" + strings.TrimSpace(rawScope)
			}
			te, err := ParseTrustEntry(spec)
			if err != nil {
				return nil, fmt.Errorf("parse trusted identity %q: %w", rawKey, err)
			}
			if selfID != nil && bytes.Equal(te.PublicKey, selfID.Pub) {
				continue
			}
			var pairKey []byte
			if selfID != nil && len(selfID.Priv) == ed25519.PrivateKeySize {
				pairKey, err = DeriveIdentitySharedKey(selfID.Priv, te.PublicKey)
				if err != nil {
					return nil, fmt.Errorf("derive pairwise key for %s: %w", te.PublicKeyStr, err)
				}
			}
			entries = append(entries, trustedKeyEntry{
				peerE2E:     pairKey,
				sessionKey:  pairKey,
				scope:       te.Scope,
				identityPub: te.PublicKey,
				identityStr: te.PublicKeyStr,
				isPublicKey: true,
			})
			continue
		}

		if k == userKey {
			continue
		}
		peerKey := DeriveE2EKey(k)
		sc := normalizeTrustScope(rawScope)
		var sessKey []byte
		if len(e2eKey) > 0 {
			sessKey = deriveFriendSessionKey(e2eKey, peerKey)
			if sc == "control" {
				// One-way control: controller encrypts/decrypts using target's own E2E key,
				// so target never needs controller's UserKey and cannot decrypt controller's LeaseSet.
				sessKey = peerKey
			}
		} else {
			sessKey = peerKey
		}
		entries = append(entries, trustedKeyEntry{
			peerE2E:    peerKey,
			sessionKey: sessKey,
			scope:      sc,
		})
	}
	return entries, nil
}

type leaseSetMeta struct {
	RealNodeID    string   `json:"real_node_id"`
	OS            string   `json:"os,omitempty"`
	Arch          string   `json:"arch,omitempty"`
	IsAdmin       bool     `json:"is_admin,omitempty"`
	Hidden        bool     `json:"hidden,omitempty"`
	IdentityPub   string   `json:"id_pub,omitempty"`
	IdentitySig   string   `json:"id_sig,omitempty"`
	DirectAddrs   []string `json:"direct_addrs,omitempty"`
	VisionTCPPort int      `json:"visiontcp_port,omitempty"`
	BinaryDataV1  bool     `json:"binary_data_v1,omitempty"`
}

type leaseSetEnvelope struct {
	Group   string            `json:"g,omitempty"`
	Friends map[string]string `json:"f,omitempty"`
}

// DeriveRouteID derives the blinded overlay RouteID for a node under userKey.
func DeriveRouteID(userKey, realNodeID string) string {
	mac := hmac.New(sha256.New, []byte(userKey))
	mac.Write([]byte("aethermesh-route:"))
	mac.Write([]byte(realNodeID))
	sum := mac.Sum(nil)
	return "n-" + hex.EncodeToString(sum[:6])
}

func deriveRouteID(userKey, realNodeID string) string {
	return DeriveRouteID(userKey, realNodeID)
}

// DeriveE2EKey derives a 32-byte E2E encryption key from userKey using Argon2id.
func DeriveE2EKey(userKey string) []byte {
	if strings.TrimSpace(userKey) == "" {
		return nil
	}
	salt := sha256.Sum256([]byte("aethermesh-e2e-argon2id"))
	return argon2.IDKey([]byte(userKey), salt[:], e2eArgonTime, e2eArgonMemory, e2eArgonThreads, e2eArgonKeyLen)
}

func deriveE2EKey(userKey string) []byte {
	return DeriveE2EKey(userKey)
}

// DeriveCodeE2EKey derives a 32-byte E2E encryption key from a --code room and random token
// using Argon2id. Returns nil for empty tokens or the public DefaultGlobalMeshToken.
func DeriveCodeE2EKey(room, token string) []byte {
	tok := strings.TrimSpace(token)
	if tok == "" || tok == config.DefaultGlobalMeshToken {
		return nil
	}
	salt := sha256.Sum256([]byte("aethermesh-code-e2e-argon2id:" + strings.TrimSpace(room)))
	return argon2.IDKey([]byte(tok), salt[:], e2eArgonTime, e2eArgonMemory, e2eArgonThreads, e2eArgonKeyLen)
}

func computeFriendLeaseTag(pairKey []byte, routeID string) string {
	mac := hmac.New(sha256.New, pairKey)
	mac.Write([]byte("aethermesh-friend-lease-tag:"))
	mac.Write([]byte(routeID))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func verifyLeaseSetIdentity(routeID string, meta leaseSetMeta) bool {
	if meta.IdentityPub == "" {
		return meta.IdentitySig == ""
	}
	pub, err := ParseIdentityPublicKey(meta.IdentityPub)
	if err != nil {
		return false
	}
	return VerifyTranscriptBase64(pub, meta.IdentitySig, leaseSetIdentityDomain, []byte(routeID), []byte(meta.RealNodeID), []byte(meta.IdentityPub))
}

func sealE2E(key []byte, aad string, plain []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, plain, []byte(aad))
	return base64.StdEncoding.EncodeToString(ct), nil
}

func openE2E(key []byte, aad, encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("empty e2e ciphertext")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(raw) < ns+aead.Overhead() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
}

func (n *Node) sealLeaseSet(meta leaseSetMeta) string {
	trusted := n.trustedEntries()
	var hasPubFriends bool
	for _, tk := range trusted {
		if tk.isPublicKey && len(tk.peerE2E) > 0 {
			hasPubFriends = true
			break
		}
	}
	if len(n.e2eKey) == 0 && !hasPubFriends {
		return ""
	}

	if n.pfs != nil && n.pfs.identity != nil && n.pfs.identity.HasPrivateKey() {
		meta.IdentityPub = n.pfs.identity.PublicKeyString()
		if sig, err := n.pfs.identity.SignTranscriptBase64(
			leaseSetIdentityDomain,
			[]byte(n.cfg.NodeID),
			[]byte(meta.RealNodeID),
			[]byte(meta.IdentityPub),
		); err == nil {
			meta.IdentitySig = sig
		}
	}

	b, err := json.Marshal(meta)
	if err != nil {
		return ""
	}
	aad := "aethermesh-leaseset:" + n.cfg.NodeID
	if !hasPubFriends {
		s, err := sealE2E(n.e2eKey, aad, b)
		if err != nil {
			return ""
		}
		return s
	}

	env := leaseSetEnvelope{
		Friends: make(map[string]string),
	}
	if len(n.e2eKey) > 0 {
		if s, err := sealE2E(n.e2eKey, aad, b); err == nil {
			env.Group = s
		}
	}
	for _, tk := range trusted {
		if !tk.isPublicKey || len(tk.peerE2E) == 0 {
			continue
		}
		if s, err := sealE2E(tk.peerE2E, aad, b); err == nil {
			env.Friends[computeFriendLeaseTag(tk.peerE2E, n.cfg.NodeID)] = s
		}
	}
	rawEnv, err := json.Marshal(env)
	if err != nil {
		return ""
	}
	return string(rawEnv)
}

func (n *Node) tryOpenLeaseSet(routeID, encMeta string) (leaseSetMeta, []byte, bool, string, bool) {
	var meta leaseSetMeta
	if encMeta == "" {
		return meta, nil, false, "", false
	}
	trusted := n.trustedEntries()
	aad := "aethermesh-leaseset:" + routeID

	if strings.HasPrefix(encMeta, "{") {
		var env leaseSetEnvelope
		if json.Unmarshal([]byte(encMeta), &env) != nil {
			return meta, nil, false, "", false
		}
		if len(n.e2eKey) > 0 && env.Group != "" {
			if plain, err := openE2E(n.e2eKey, aad, env.Group); err == nil {
				if json.Unmarshal(plain, &meta) == nil && meta.RealNodeID != "" && verifyLeaseSetIdentity(routeID, meta) {
					return meta, n.e2eKey, false, "all", true
				}
			}
		}
		for _, tk := range trusted {
			if !tk.isPublicKey || len(tk.peerE2E) == 0 {
				continue
			}
			ct := env.Friends[computeFriendLeaseTag(tk.peerE2E, routeID)]
			if ct == "" {
				continue
			}
			if plain, err := openE2E(tk.peerE2E, aad, ct); err == nil {
				var m leaseSetMeta
				if json.Unmarshal(plain, &m) == nil && m.RealNodeID != "" && m.IdentityPub == tk.identityStr && verifyLeaseSetIdentity(routeID, m) {
					return m, tk.sessionKey, true, tk.scope, true
				}
			}
		}
		return meta, nil, false, "", false
	}

	if len(n.e2eKey) > 0 {
		if plain, err := openE2E(n.e2eKey, aad, encMeta); err == nil {
			if json.Unmarshal(plain, &meta) == nil && meta.RealNodeID != "" && verifyLeaseSetIdentity(routeID, meta) {
				return meta, n.e2eKey, false, "all", true
			}
		}
	}
	for _, tk := range trusted {
		if tk.isPublicKey || len(tk.peerE2E) == 0 {
			continue
		}
		if plain, err := openE2E(tk.peerE2E, aad, encMeta); err == nil {
			var m leaseSetMeta
			if json.Unmarshal(plain, &m) == nil && m.RealNodeID != "" && verifyLeaseSetIdentity(routeID, m) {
				return m, tk.sessionKey, true, tk.scope, true
			}
		}
	}
	return meta, nil, false, "", false
}
