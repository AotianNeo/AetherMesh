package mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	pfsRekeyMaxAge      = 15 * time.Minute
	pfsRekeyMaxBytes    = 1024 * 1024 * 1024
	pfsRekeyMinInterval = 5 * time.Second
	pfsPrevGracePeriod  = 30 * time.Second
	pfsHalfOpenTTL      = 30 * time.Second
	pfsMaxPendingInits  = 8
	pfsMaxHalfOpens     = 8

	pfsInitSigDomain    = "aethermesh-pfs-init"
	pfsRespFinSigDomain = "aethermesh-pfs-resp-fin"
	pfsInitFinSigDomain = "aethermesh-pfs-init-fin"
)

var errUnknownPFSKey = errors.New("unknown pfs key")

type rekeyPayload struct {
	Phase        string `json:"phase"`
	KeyID        string `json:"kid"`
	PubKeyBase64 string `json:"pub,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
	IdentityPub  string `json:"id_pub,omitempty"`
	MAC          string `json:"mac,omitempty"`
	Sig          string `json:"sig,omitempty"`
}

const (
	// pfsReplayWindowWords is 2x the active window's word span (power of 2) so
	// advancing the RFC 6479 ring bitmap never clears a word still holding live bits.
	pfsReplayWindowWords = 128
	pfsReplayWindowSize  = 4096 // 4096-packet RFC 6479 sliding anti-replay window for 8-socket trans-oceanic pools
)

type pfsSlot struct {
	keyID           string
	txKey           []byte
	rxKey           []byte
	txAEAD          cipher.AEAD
	rxAEAD          cipher.AEAD
	txCounter       uint64
	rxMaxSeq        uint64
	rxBitmap        [pfsReplayWindowWords]uint64
	rxInitialized   bool
	createdAt       time.Time
	txBytes         uint64
	retiredAt       time.Time
	initiatedBySelf bool
}

func (s *pfsSlot) wipe() {
	if s == nil {
		return
	}
	clear(s.txKey)
	clear(s.rxKey)
	s.txKey = nil
	s.rxKey = nil
	s.txAEAD = nil
	s.rxAEAD = nil
}

func (s *pfsSlot) ensureTXAEADLocked() (cipher.AEAD, error) {
	if s.txAEAD != nil {
		return s.txAEAD, nil
	}
	block, err := aes.NewCipher(s.txKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s.txAEAD = aead
	return aead, nil
}

func (s *pfsSlot) ensureRXAEADLocked() (cipher.AEAD, error) {
	if s.rxAEAD != nil {
		return s.rxAEAD, nil
	}
	block, err := aes.NewCipher(s.rxKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s.rxAEAD = aead
	return aead, nil
}

func (s *pfsSlot) checkReplayWindow(seq uint64) bool {
	if !s.rxInitialized {
		return true
	}
	if seq > s.rxMaxSeq {
		return true
	}
	if s.rxMaxSeq-seq >= pfsReplayWindowSize {
		return false
	}
	word := (seq >> 6) & (pfsReplayWindowWords - 1)
	bit := uint64(1) << (seq & 63)
	return (s.rxBitmap[word] & bit) == 0
}

func (s *pfsSlot) acceptReplayWindow(seq uint64) {
	if !s.rxInitialized {
		s.rxInitialized = true
		s.rxMaxSeq = seq
		clear(s.rxBitmap[:])
		s.rxBitmap[(seq>>6)&(pfsReplayWindowWords-1)] = uint64(1) << (seq & 63)
		return
	}
	if seq > s.rxMaxSeq {
		if seq-s.rxMaxSeq >= pfsReplayWindowSize {
			clear(s.rxBitmap[:])
		} else {
			oldWord := s.rxMaxSeq >> 6
			newWord := seq >> 6
			for w := oldWord + 1; w <= newWord; w++ {
				s.rxBitmap[w&(pfsReplayWindowWords-1)] = 0
			}
		}
		s.rxMaxSeq = seq
		s.rxBitmap[(seq>>6)&(pfsReplayWindowWords-1)] |= uint64(1) << (seq & 63)
		return
	}
	if s.rxMaxSeq-seq < pfsReplayWindowSize {
		s.rxBitmap[(seq>>6)&(pfsReplayWindowWords-1)] |= uint64(1) << (seq & 63)
	}
}

type pfsHalfOpen struct {
	slot            *pfsSlot
	expectedInitMAC []byte
	transcriptHash  []byte
	peerEdPub       ed25519.PublicKey
	createdAt       time.Time
}

func (h *pfsHalfOpen) wipe() {
	if h == nil {
		return
	}
	h.slot.wipe()
	h.slot = nil
	clear(h.expectedInitMAC)
	clear(h.transcriptHash)
	h.expectedInitMAC = nil
	h.transcriptHash = nil
	h.peerEdPub = nil
}

type pfsPendingInit struct {
	priv      *ecdh.PrivateKey
	keyID     string
	nonce     []byte
	pub       []byte
	createdAt time.Time
}

func (p *pfsPendingInit) wipe() {
	if p == nil {
		return
	}
	p.priv = nil
	clear(p.nonce)
	clear(p.pub)
	p.nonce = nil
	p.pub = nil
}

type pfsPeerState struct {
	current          *pfsSlot
	prev             *pfsSlot
	halfOpens        map[string]*pfsHalfOpen
	pendingInits     map[string]*pfsPendingInit
	lastRekeyAttempt time.Time
}

func (st *pfsPeerState) pruneLocked(now time.Time) {
	for kid, p := range st.pendingInits {
		if now.Sub(p.createdAt) > pfsHalfOpenTTL {
			p.wipe()
			delete(st.pendingInits, kid)
		}
	}
	for kid, ho := range st.halfOpens {
		if now.Sub(ho.createdAt) > pfsHalfOpenTTL {
			ho.wipe()
			delete(st.halfOpens, kid)
		}
	}
}

func (st *pfsPeerState) hasRecentPendingInitLocked(now time.Time, window time.Duration) bool {
	for _, p := range st.pendingInits {
		if now.Sub(p.createdAt) < window {
			return true
		}
	}
	return false
}

func (st *pfsPeerState) clearPendingInitsLocked() {
	for kid, p := range st.pendingInits {
		p.wipe()
		delete(st.pendingInits, kid)
	}
}

func (st *pfsPeerState) clearHalfOpensLocked() {
	for kid, ho := range st.halfOpens {
		ho.wipe()
		delete(st.halfOpens, kid)
	}
}

// pfsManager manages per-peer ephemeral X25519 PFS sessions, 3-step Ed25519-authenticated
// confirmation, and 64-bit anti-replay windows.
type pfsManager struct {
	mu       sync.Mutex
	selfID   string
	identity *DeviceIdentity
	peers    map[string]*pfsPeerState
}

func newPFSManager(selfID string, id *DeviceIdentity) *pfsManager {
	return &pfsManager{
		selfID:   selfID,
		identity: id,
		peers:    make(map[string]*pfsPeerState),
	}
}

func (m *pfsManager) peerStateLocked(peerID string) *pfsPeerState {
	st, ok := m.peers[peerID]
	if !ok {
		st = &pfsPeerState{
			halfOpens:    make(map[string]*pfsHalfOpen),
			pendingInits: make(map[string]*pfsPendingInit),
		}
		m.peers[peerID] = st
		return st
	}
	if st.halfOpens == nil {
		st.halfOpens = make(map[string]*pfsHalfOpen)
	}
	if st.pendingInits == nil {
		st.pendingInits = make(map[string]*pfsPendingInit)
	}
	return st
}

func (m *pfsManager) installSlotLocked(st *pfsPeerState, slot *pfsSlot) {
	if st.prev != nil {
		st.prev.wipe()
		st.prev = nil
	}
	if st.current != nil {
		st.current.retiredAt = time.Now()
		st.prev = st.current
	}
	st.current = slot
}

func (m *pfsManager) hasActiveSession(peerID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.peers[peerID]
	return st != nil && st.current != nil && len(st.current.txKey) > 0 && len(st.current.rxKey) > 0
}

func (m *pfsManager) needsRekey(peerID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.peers[peerID]
	if st != nil && !st.lastRekeyAttempt.IsZero() && time.Since(st.lastRekeyAttempt) < pfsRekeyMinInterval {
		return false
	}
	if st == nil || st.current == nil {
		return true
	}
	return time.Since(st.current.createdAt) >= pfsRekeyMaxAge ||
		st.current.txBytes >= pfsRekeyMaxBytes ||
		st.current.txCounter >= (1<<28)
}

func (m *pfsManager) currentKeyID(peerID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.peers[peerID]
	if st == nil || st.current == nil {
		return ""
	}
	return st.current.keyID
}

func (m *pfsManager) startInit(peerID string, force bool) (rekeyPayload, bool, error) {
	if m.identity == nil || !m.identity.HasPrivateKey() {
		return rekeyPayload{}, false, errors.New("pfs requires device ed25519 identity")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.peerStateLocked(peerID)
	if !force && !st.lastRekeyAttempt.IsZero() && time.Since(st.lastRekeyAttempt) < pfsRekeyMinInterval {
		return rekeyPayload{}, false, nil
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return rekeyPayload{}, false, err
	}
	var kidBytes [8]byte
	if _, err := io.ReadFull(rand.Reader, kidBytes[:]); err != nil {
		return rekeyPayload{}, false, err
	}
	nonceBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, nonceBytes); err != nil {
		return rekeyPayload{}, false, err
	}

	kid := hex.EncodeToString(kidBytes[:])
	pubBytes := priv.PublicKey().Bytes()
	sigB64, err := m.identity.SignTranscriptBase64(
		pfsInitSigDomain,
		[]byte(kid),
		[]byte(m.selfID),
		[]byte(peerID),
		nonceBytes,
		pubBytes,
		m.identity.Pub,
	)
	if err != nil {
		return rekeyPayload{}, false, err
	}

	now := time.Now()
	st.pruneLocked(now)
	if len(st.pendingInits) >= pfsMaxPendingInits {
		var oldestKID string
		var oldestTime time.Time
		for k, p := range st.pendingInits {
			if oldestKID == "" || p.createdAt.Before(oldestTime) {
				oldestKID = k
				oldestTime = p.createdAt
			}
		}
		if oldestKID != "" {
			st.pendingInits[oldestKID].wipe()
			delete(st.pendingInits, oldestKID)
		}
	}
	st.pendingInits[kid] = &pfsPendingInit{
		priv:      priv,
		keyID:     kid,
		nonce:     nonceBytes,
		pub:       append([]byte(nil), pubBytes...),
		createdAt: now,
	}
	st.lastRekeyAttempt = now

	return rekeyPayload{
		Phase:        "init",
		KeyID:        kid,
		PubKeyBase64: base64.StdEncoding.EncodeToString(pubBytes),
		Nonce:        hex.EncodeToString(nonceBytes),
		IdentityPub:  m.identity.PublicKeyString(),
		Sig:          sigB64,
	}, true, nil
}

func (m *pfsManager) handleInit(peerID string, staticKey []byte, expectedPeerPub ed25519.PublicKey, req rekeyPayload) (rekeyPayload, error) {
	if m.identity == nil || !m.identity.HasPrivateKey() {
		return rekeyPayload{}, errors.New("pfs requires device ed25519 identity")
	}
	if len(staticKey) == 0 {
		return rekeyPayload{}, errors.New("pfs requires non-empty static session key")
	}
	if req.Phase != "init" || req.KeyID == "" || req.PubKeyBase64 == "" || req.Nonce == "" || req.IdentityPub == "" || req.Sig == "" {
		return rekeyPayload{}, errors.New("invalid pfs init payload")
	}

	initNonce, err := hex.DecodeString(req.Nonce)
	if err != nil || len(initNonce) < 12 {
		return rekeyPayload{}, errors.New("invalid pfs init nonce")
	}
	peerPubBytes, err := base64.StdEncoding.DecodeString(req.PubKeyBase64)
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("decode peer pubkey: %w", err)
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("parse peer x25519 pubkey: %w", err)
	}
	peerEdPub, err := ParseIdentityPublicKey(req.IdentityPub)
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("parse peer ed25519 pubkey: %w", err)
	}
	if len(expectedPeerPub) > 0 && !bytes.Equal(peerEdPub, expectedPeerPub) {
		return rekeyPayload{}, errors.New("pfs init peer identity mismatch")
	}
	if !VerifyTranscriptBase64(
		peerEdPub,
		req.Sig,
		pfsInitSigDomain,
		[]byte(req.KeyID),
		[]byte(peerID),
		[]byte(m.selfID),
		initNonce,
		peerPubBytes,
		peerEdPub,
	) {
		return rekeyPayload{}, errors.New("invalid pfs init ed25519 signature")
	}

	m.mu.Lock()
	now := time.Now()
	st := m.peerStateLocked(peerID)
	st.pruneLocked(now)
	if m.selfID < peerID && st.hasRecentPendingInitLocked(now, 2*time.Second) {
		m.mu.Unlock()
		return rekeyPayload{}, errors.New("simultaneous pfs init tie-break: local init wins")
	}
	m.mu.Unlock()

	myPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return rekeyPayload{}, err
	}
	shared, err := myPriv.ECDH(peerPub)
	myPubBytes := myPriv.PublicKey().Bytes()
	myPriv = nil // drop ephemeral private key immediately after computing shared secret
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("x25519 ecdh: %w", err)
	}
	defer clear(shared)

	respNonce := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, respNonce); err != nil {
		return rekeyPayload{}, err
	}

	txKey, rxKey, respMAC, expectedInitMAC, transcriptHash := derivePFSSessionKeys(
		staticKey, shared, req.KeyID,
		peerID, m.selfID,
		initNonce, respNonce,
		peerPubBytes, myPubBytes,
		peerEdPub, m.identity.Pub,
		false,
	)

	respSigB64, err := m.identity.SignTranscriptBase64(pfsRespFinSigDomain, transcriptHash, respMAC)
	if err != nil {
		clear(txKey)
		clear(rxKey)
		clear(expectedInitMAC)
		clear(transcriptHash)
		return rekeyPayload{}, err
	}

	slot := &pfsSlot{
		keyID:     req.KeyID,
		txKey:     txKey,
		rxKey:     rxKey,
		createdAt: time.Now(),
	}

	// Stage half-open slot only; install into current ONLY after handleFin verifies peer's Finished MAC + Ed25519 sig.
	m.mu.Lock()
	now = time.Now()
	st = m.peerStateLocked(peerID)
	st.pruneLocked(now)
	if old := st.halfOpens[req.KeyID]; old != nil {
		old.wipe()
		delete(st.halfOpens, req.KeyID)
	}
	if len(st.halfOpens) >= pfsMaxHalfOpens {
		var oldestKID string
		var oldestTime time.Time
		for k, ho := range st.halfOpens {
			if oldestKID == "" || ho.createdAt.Before(oldestTime) {
				oldestKID = k
				oldestTime = ho.createdAt
			}
		}
		if oldestKID != "" {
			st.halfOpens[oldestKID].wipe()
			delete(st.halfOpens, oldestKID)
		}
	}
	st.halfOpens[req.KeyID] = &pfsHalfOpen{
		slot:            slot,
		expectedInitMAC: expectedInitMAC,
		transcriptHash:  transcriptHash,
		peerEdPub:       append(ed25519.PublicKey(nil), peerEdPub...),
		createdAt:       now,
	}
	m.mu.Unlock()

	return rekeyPayload{
		Phase:        "resp",
		KeyID:        req.KeyID,
		PubKeyBase64: base64.StdEncoding.EncodeToString(myPubBytes),
		Nonce:        hex.EncodeToString(respNonce),
		IdentityPub:  m.identity.PublicKeyString(),
		MAC:          base64.StdEncoding.EncodeToString(respMAC),
		Sig:          respSigB64,
	}, nil
}

func (m *pfsManager) handleResp(peerID string, staticKey []byte, expectedPeerPub ed25519.PublicKey, resp rekeyPayload) (rekeyPayload, error) {
	if m.identity == nil || !m.identity.HasPrivateKey() {
		return rekeyPayload{}, errors.New("pfs requires device ed25519 identity")
	}
	if len(staticKey) == 0 {
		return rekeyPayload{}, errors.New("pfs requires non-empty static session key")
	}
	if resp.Phase != "resp" || resp.KeyID == "" || resp.PubKeyBase64 == "" || resp.Nonce == "" || resp.IdentityPub == "" || resp.MAC == "" || resp.Sig == "" {
		return rekeyPayload{}, errors.New("invalid pfs resp payload")
	}

	respNonce, err := hex.DecodeString(resp.Nonce)
	if err != nil || len(respNonce) < 12 {
		return rekeyPayload{}, errors.New("invalid pfs resp nonce")
	}
	peerPubBytes, err := base64.StdEncoding.DecodeString(resp.PubKeyBase64)
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("decode peer pubkey: %w", err)
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("parse peer x25519 pubkey: %w", err)
	}
	peerEdPub, err := ParseIdentityPublicKey(resp.IdentityPub)
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("parse peer ed25519 pubkey: %w", err)
	}
	if len(expectedPeerPub) > 0 && !bytes.Equal(peerEdPub, expectedPeerPub) {
		return rekeyPayload{}, errors.New("pfs resp peer identity mismatch")
	}
	respMAC, err := base64.StdEncoding.DecodeString(resp.MAC)
	if err != nil || len(respMAC) != sha256.Size {
		return rekeyPayload{}, errors.New("invalid pfs resp mac")
	}

	m.mu.Lock()
	st := m.peers[peerID]
	var pending *pfsPendingInit
	if st != nil {
		st.pruneLocked(time.Now())
		pending = st.pendingInits[resp.KeyID]
	}
	if pending == nil || pending.priv == nil {
		m.mu.Unlock()
		return rekeyPayload{}, errors.New("no matching pending pfs init")
	}
	myPriv := pending.priv
	initNonce := append([]byte(nil), pending.nonce...)
	initPubBytes := append([]byte(nil), pending.pub...)
	m.mu.Unlock()
	defer clear(initNonce)
	defer clear(initPubBytes)

	shared, err := myPriv.ECDH(peerPub)
	myPriv = nil
	if err != nil {
		return rekeyPayload{}, fmt.Errorf("x25519 ecdh: %w", err)
	}
	defer clear(shared)

	txKey, rxKey, expectedRespMAC, initMAC, transcriptHash := derivePFSSessionKeys(
		staticKey, shared, resp.KeyID,
		m.selfID, peerID,
		initNonce, respNonce,
		initPubBytes, peerPubBytes,
		m.identity.Pub, peerEdPub,
		true,
	)
	defer clear(expectedRespMAC)
	defer clear(initMAC)
	defer clear(transcriptHash)

	if !hmac.Equal(respMAC, expectedRespMAC) {
		clear(txKey)
		clear(rxKey)
		return rekeyPayload{}, errors.New("pfs resp finished mac mismatch")
	}
	if !VerifyTranscriptBase64(peerEdPub, resp.Sig, pfsRespFinSigDomain, transcriptHash, respMAC) {
		clear(txKey)
		clear(rxKey)
		return rekeyPayload{}, errors.New("invalid pfs resp ed25519 signature")
	}

	finSigB64, err := m.identity.SignTranscriptBase64(pfsInitFinSigDomain, transcriptHash, initMAC)
	if err != nil {
		clear(txKey)
		clear(rxKey)
		return rekeyPayload{}, err
	}

	slot := &pfsSlot{
		keyID:           resp.KeyID,
		txKey:           txKey,
		rxKey:           rxKey,
		createdAt:       time.Now(),
		initiatedBySelf: true,
	}

	m.mu.Lock()
	st = m.peerStateLocked(peerID)
	if p, ok := st.pendingInits[resp.KeyID]; ok {
		p.wipe()
		delete(st.pendingInits, resp.KeyID)
	}
	m.installSlotLocked(st, slot)
	m.mu.Unlock()

	return rekeyPayload{
		Phase:       "fin",
		KeyID:       resp.KeyID,
		IdentityPub: m.identity.PublicKeyString(),
		MAC:         base64.StdEncoding.EncodeToString(initMAC),
		Sig:         finSigB64,
	}, nil
}

func (m *pfsManager) handleFin(peerID string, expectedPeerPub ed25519.PublicKey, fin rekeyPayload) error {
	if fin.Phase != "fin" || fin.KeyID == "" || fin.MAC == "" || fin.Sig == "" {
		return errors.New("invalid pfs fin payload")
	}
	initMAC, err := base64.StdEncoding.DecodeString(fin.MAC)
	if err != nil || len(initMAC) != sha256.Size {
		return errors.New("invalid pfs fin mac")
	}
	var finEdPub ed25519.PublicKey
	if fin.IdentityPub != "" {
		finEdPub, err = ParseIdentityPublicKey(fin.IdentityPub)
		if err != nil {
			return fmt.Errorf("parse fin ed25519 pubkey: %w", err)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.peers[peerID]
	var ho *pfsHalfOpen
	if st != nil {
		ho = st.halfOpens[fin.KeyID]
	}
	if ho == nil || ho.slot == nil {
		return errors.New("no matching half-open pfs session")
	}
	if time.Since(ho.createdAt) > pfsHalfOpenTTL {
		ho.wipe()
		delete(st.halfOpens, fin.KeyID)
		return errors.New("half-open pfs session expired")
	}
	if len(finEdPub) > 0 && !bytes.Equal(finEdPub, ho.peerEdPub) {
		return errors.New("pfs fin peer identity mismatch")
	}
	if len(expectedPeerPub) > 0 && !bytes.Equal(ho.peerEdPub, expectedPeerPub) {
		return errors.New("pfs fin expected identity mismatch")
	}
	if !hmac.Equal(initMAC, ho.expectedInitMAC) {
		return errors.New("pfs fin finished mac mismatch")
	}
	if !VerifyTranscriptBase64(ho.peerEdPub, fin.Sig, pfsInitFinSigDomain, ho.transcriptHash, initMAC) {
		return errors.New("invalid pfs fin ed25519 signature")
	}

	slot := ho.slot
	ho.slot = nil
	delete(st.halfOpens, fin.KeyID)
	ho.wipe()
	st.clearPendingInitsLocked()
	m.installSlotLocked(st, slot)
	return nil
}

func (m *pfsManager) seal(peerID, aad string, plain []byte) (keyID string, encoded string, ok bool) {
	keyID, out, ok := m.sealBinary(peerID, aad, plain)
	if !ok {
		return "", "", false
	}
	return keyID, base64.StdEncoding.EncodeToString(out), true
}

func (m *pfsManager) sealBinary(peerID, aad string, plain []byte) (keyID string, raw []byte, ok bool) {
	return m.sealBinaryWithPrefix(peerID, aad, plain, func(_ string, payloadCap int) ([]byte, error) {
		return make([]byte, 0, payloadCap), nil
	})
}

func (m *pfsManager) sealBinaryWithPrefix(
	peerID, aad string,
	plain []byte,
	makePrefix func(keyID string, payloadCap int) ([]byte, error),
) (keyID string, out []byte, ok bool) {
	m.mu.Lock()
	st := m.peers[peerID]
	if st == nil || st.current == nil || len(st.current.txKey) == 0 {
		m.mu.Unlock()
		return "", nil, false
	}
	slot := st.current
	if slot.txCounter >= (1 << 32) {
		m.mu.Unlock()
		return "", nil, false
	}
	aead, err := slot.ensureTXAEADLocked()
	if err != nil {
		m.mu.Unlock()
		return "", nil, false
	}
	seq := slot.txCounter
	slot.txCounter++
	slot.txBytes += uint64(len(plain))
	keyID = slot.keyID
	m.mu.Unlock()

	payloadCap := 8 + len(plain) + aead.Overhead()
	dst, err := makePrefix(keyID, payloadCap)
	if err != nil {
		return "", nil, false
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)

	dst = binary.BigEndian.AppendUint64(dst, seq)
	dst = aead.Seal(dst, nonce[:], plain, []byte(aad))
	return keyID, dst, true
}

func (m *pfsManager) open(peerID, keyID, aad, encoded string) ([]byte, error) {
	if keyID == "" || encoded == "" {
		return nil, errors.New("empty pfs key_id or payload")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return m.openBinary(peerID, keyID, aad, raw)
}

func (m *pfsManager) openBinary(peerID, keyID, aad string, raw []byte) ([]byte, error) {
	if keyID == "" || len(raw) < 8 {
		if keyID == "" {
			return nil, errors.New("empty pfs key_id or payload")
		}
		return nil, errors.New("pfs ciphertext too short")
	}
	seq := binary.BigEndian.Uint64(raw[:8])

	m.mu.Lock()
	st := m.peers[peerID]
	if st == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: unknown pfs peer", errUnknownPFSKey)
	}
	if st.prev != nil && !st.prev.retiredAt.IsZero() && time.Since(st.prev.retiredAt) > pfsPrevGracePeriod {
		st.prev.wipe()
		st.prev = nil
	}
	var slot *pfsSlot
	if st.current != nil && st.current.keyID == keyID {
		slot = st.current
	} else if st.prev != nil && st.prev.keyID == keyID {
		slot = st.prev
	}
	if slot == nil || len(slot.rxKey) == 0 {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %q", errUnknownPFSKey, keyID)
	}
	if !slot.checkReplayWindow(seq) {
		m.mu.Unlock()
		return nil, errors.New("pfs replay or out-of-window sequence")
	}
	aead, err := slot.ensureRXAEADLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(raw) < 8+aead.Overhead() {
		return nil, errors.New("pfs ciphertext too short")
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)

	plain, err := aead.Open(nil, nonce[:], raw[8:], []byte(aad))
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	// Re-check that the peer/slot were not wiped or evicted while aead.Open ran unlocked,
	// and commit the replay window only after AEAD authentication succeeds.
	curSt := m.peers[peerID]
	if curSt == nil || (curSt.current != slot && curSt.prev != slot) || len(slot.rxKey) == 0 {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %q", errUnknownPFSKey, keyID)
	}
	if !slot.checkReplayWindow(seq) {
		m.mu.Unlock()
		return nil, errors.New("pfs duplicate sequence")
	}
	slot.acceptReplayWindow(seq)
	m.mu.Unlock()
	return plain, nil
}

// resetPeer zeroes and removes PFS session state for a single peer.
func (m *pfsManager) resetPeer(peerID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.peers[peerID]; ok {
		st.current.wipe()
		st.prev.wipe()
		st.clearHalfOpensLocked()
		st.clearPendingInitsLocked()
		st.current = nil
		st.prev = nil
		delete(m.peers, peerID)
	}
}

// WipeAll zeroes and removes all PFS session keys, half-open slots, and pending ephemeral keys.
func (m *pfsManager) WipeAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, st := range m.peers {
		st.current.wipe()
		st.prev.wipe()
		st.clearHalfOpensLocked()
		st.clearPendingInitsLocked()
		st.current = nil
		st.prev = nil
		delete(m.peers, id)
	}
}

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(prk, info []byte, length int) []byte {
	var out []byte
	var prev []byte
	counter := byte(1)
	for len(out) < length {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
		counter++
	}
	return out[:length]
}

func derivePFSSessionKeys(
	staticSessionKey, shared []byte,
	keyID, initID, respID string,
	initNonce, respNonce []byte,
	initEphPub, respEphPub []byte,
	initEdPub, respEdPub ed25519.PublicKey,
	isInitiator bool,
) (txKey, rxKey, respMAC, initMAC, transcriptHash []byte) {
	transcript := BuildTranscript(
		"aethermesh-pfs-transcript",
		[]byte(keyID),
		[]byte(initID),
		[]byte(respID),
		initNonce,
		respNonce,
		initEphPub,
		respEphPub,
		initEdPub,
		respEdPub,
	)
	th := sha256.Sum256(transcript)
	transcriptHash = append([]byte(nil), th[:]...)

	prk := hkdfExtract(staticSessionKey, shared)
	defer clear(prk)

	i2r := hkdfExpand(prk, append([]byte("aethermesh-pfs-i2r:"), transcriptHash...), 32)
	r2i := hkdfExpand(prk, append([]byte("aethermesh-pfs-r2i:"), transcriptHash...), 32)
	respMacKey := hkdfExpand(prk, append([]byte("aethermesh-pfs-mac-resp:"), transcriptHash...), 32)
	defer clear(respMacKey)
	initMacKey := hkdfExpand(prk, append([]byte("aethermesh-pfs-mac-init:"), transcriptHash...), 32)
	defer clear(initMacKey)

	rm := hmac.New(sha256.New, respMacKey)
	rm.Write([]byte("resp-finished:"))
	rm.Write(transcriptHash)
	respMAC = rm.Sum(nil)

	im := hmac.New(sha256.New, initMacKey)
	im.Write([]byte("init-finished:"))
	im.Write(transcriptHash)
	initMAC = im.Sum(nil)

	if isInitiator {
		return i2r, r2i, respMAC, initMAC, transcriptHash
	}
	return r2i, i2r, respMAC, initMAC, transcriptHash
}
