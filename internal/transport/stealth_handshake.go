package transport

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

const (
	stealthNonceLen       = 16
	stealthMACLen         = 32
	stealthMinPad         = 16
	stealthMaxPad         = 96
	stealthSkewTolerance  = 120 * time.Second
	stealthReplayTTL      = 5 * time.Minute
	stealthReplayMaxItems = 4096
	stealthRejectMinMs    = 20
	stealthRejectMaxMs    = 120
)

type nonceReplayCache struct {
	mu   sync.Mutex
	seen map[[stealthNonceLen]byte]time.Time
}

func newNonceReplayCache() *nonceReplayCache {
	return &nonceReplayCache{
		seen: make(map[[stealthNonceLen]byte]time.Time),
	}
}

func (c *nonceReplayCache) checkAndMark(nonce [stealthNonceLen]byte, now time.Time) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.seen) >= stealthReplayMaxItems {
		for k, ts := range c.seen {
			if now.Sub(ts) > stealthReplayTTL {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= stealthReplayMaxItems {
			// Evict oldest half if flooded within TTL.
			count := 0
			for k := range c.seen {
				delete(c.seen, k)
				count++
				if count >= stealthReplayMaxItems/2 {
					break
				}
			}
		}
	}
	if ts, exists := c.seen[nonce]; exists && now.Sub(ts) <= stealthReplayTTL {
		return false
	}
	c.seen[nonce] = now
	return true
}

func deriveStealthStreamMask(linkKey []byte, nonce []byte, length int) []byte {
	out := make([]byte, 0, length)
	var counter uint32
	for len(out) < length {
		mac := hmac.New(sha256.New, linkKey)
		mac.Write([]byte("aethermesh-stealth-enc-v1"))
		mac.Write(nonce)
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], counter)
		mac.Write(ctr[:])
		out = append(out, mac.Sum(nil)...)
		counter++
	}
	return out[:length]
}

func computeStealthMAC(linkKey, nonce, ciphertext []byte) []byte {
	mac := hmac.New(sha256.New, linkKey)
	mac.Write([]byte("aethermesh-stealth-mac-v1"))
	mac.Write(nonce)
	mac.Write(ciphertext)
	return mac.Sum(nil)
}

func buildStealthHelloFrame(localRouteID string, linkKey []byte, now time.Time) ([]byte, error) {
	if len(localRouteID) == 0 || len(localRouteID) > maxRouteIDLen {
		return nil, fmt.Errorf("invalid route id length")
	}
	var nonce [stealthNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	var padByte [1]byte
	_, _ = rand.Read(padByte[:])
	padLen := stealthMinPad + int(padByte[0])%(stealthMaxPad-stealthMinPad+1)
	pad := make([]byte, padLen)
	_, _ = rand.Read(pad)

	// plaintext = ts(8B) + idLen(1B) + routeID + padLen(1B) + pad
	plain := make([]byte, 8+1+len(localRouteID)+1+padLen)
	binary.BigEndian.PutUint64(plain[0:8], uint64(now.Unix()))
	plain[8] = uint8(len(localRouteID))
	copy(plain[9:9+len(localRouteID)], localRouteID)
	plain[9+len(localRouteID)] = uint8(padLen)
	copy(plain[10+len(localRouteID):], pad)

	mask := deriveStealthStreamMask(linkKey, nonce[:], len(plain))
	cipherText := make([]byte, len(plain))
	for i := range plain {
		cipherText[i] = plain[i] ^ mask[i]
	}
	tag := computeStealthMAC(linkKey, nonce[:], cipherText)

	frame := make([]byte, 0, stealthNonceLen+len(cipherText)+stealthMACLen)
	frame = append(frame, nonce[:]...)
	frame = append(frame, cipherText...)
	frame = append(frame, tag...)
	return frame, nil
}

func parseStealthHelloFrame(frame, linkKey []byte, now time.Time, replay *nonceReplayCache) (string, error) {
	minLen := stealthNonceLen + 8 + 1 + 1 + 1 + stealthMinPad + stealthMACLen
	if len(frame) < minLen || len(frame) > stealthNonceLen+512+stealthMACLen {
		return "", errors.New("invalid stealth handshake frame length")
	}
	var nonce [stealthNonceLen]byte
	copy(nonce[:], frame[:stealthNonceLen])
	cipherText := frame[stealthNonceLen : len(frame)-stealthMACLen]
	tag := frame[len(frame)-stealthMACLen:]

	expectedTag := computeStealthMAC(linkKey, nonce[:], cipherText)
	if subtle.ConstantTimeCompare(tag, expectedTag) != 1 {
		return "", errors.New("stealth handshake mac mismatch")
	}

	mask := deriveStealthStreamMask(linkKey, nonce[:], len(cipherText))
	plain := make([]byte, len(cipherText))
	for i := range cipherText {
		plain[i] = cipherText[i] ^ mask[i]
	}

	ts := int64(binary.BigEndian.Uint64(plain[0:8]))
	diff := now.Sub(time.Unix(ts, 0))
	if diff < 0 {
		diff = -diff
	}
	if diff > stealthSkewTolerance {
		return "", errors.New("stealth handshake timestamp out of window")
	}

	if !replay.checkAndMark(nonce, now) {
		return "", errors.New("stealth handshake replay detected")
	}

	idLen := int(plain[8])
	if idLen == 0 || idLen > maxRouteIDLen || 10+idLen > len(plain) {
		return "", errors.New("invalid stealth route id length")
	}
	routeID := string(plain[9 : 9+idLen])
	padLen := int(plain[9+idLen])
	if 10+idLen+padLen != len(plain) {
		return "", errors.New("invalid stealth padding length")
	}
	return routeID, nil
}

// stealthRejectJitter sleeps a cryptographically random 20..120ms duration
// (bounded by ctx) before silently closing a failed inbound handshake to mask
// timing side-channels between length, MAC, timestamp, and replay checks.
func stealthRejectJitter(ctx context.Context) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	delayMs := int64(stealthRejectMinMs)
	if nBig, err := rand.Int(rand.Reader, big.NewInt(stealthRejectMaxMs-stealthRejectMinMs+1)); err == nil {
		delayMs += nBig.Int64()
	}
	d := time.Duration(delayMs) * time.Millisecond
	if ctx == nil {
		time.Sleep(d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// exchangeRouteIDStealthMulti performs server-side authenticated, zero-plaintext, anti-probe
// RouteID exchange accepting any key in linkKeys (supporting owner + trusted friend keys).
func exchangeRouteIDStealthMulti(
	ctx context.Context,
	conn FrameConn,
	localRouteID string,
	linkKeys [][]byte,
	replay *nonceReplayCache,
) (string, error) {
	if len(linkKeys) == 0 {
		return "", errors.New("no stealth link keys configured")
	}
	var stop func() bool
	if ctx != nil {
		stop = context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		defer func() {
			if stop != nil {
				stop()
			}
		}()
	}

	peerFrame, err := conn.ReadFrame()
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		stealthRejectJitter(ctx)
		return "", err
	}

	now := time.Now().UTC()
	var (
		remoteID   string
		matchedKey []byte
		lastErr    error
	)
	for _, k := range linkKeys {
		if len(k) == 0 {
			continue
		}
		id, perr := parseStealthHelloFrame(peerFrame, k, now, replay)
		if perr == nil {
			remoteID = id
			matchedKey = k
			break
		}
		lastErr = perr
	}
	if len(matchedKey) == 0 {
		stealthRejectJitter(ctx)
		if lastErr == nil {
			lastErr = errors.New("stealth handshake mac mismatch")
		}
		return "", lastErr
	}

	respFrame, err := buildStealthHelloFrame(localRouteID, matchedKey, now)
	if err != nil {
		return "", err
	}
	if err := conn.WriteFrame(respFrame); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	if stop != nil && !stop() {
		_ = conn.Close()
		return "", ctx.Err()
	}
	stop = nil
	return remoteID, nil
}

// exchangeRouteIDStealth performs an authenticated, zero-plaintext, anti-probe and
// anti-replay RouteID exchange. Client speaks first; server sends zero bytes until verified.
func exchangeRouteIDStealth(
	ctx context.Context,
	conn FrameConn,
	localRouteID string,
	linkKey []byte,
	isServer bool,
	replay *nonceReplayCache,
) (string, error) {
	var stop func() bool
	if ctx != nil {
		stop = context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		defer func() {
			if stop != nil {
				stop()
			}
		}()
	}

	now := time.Now().UTC()
	if isServer {
		peerFrame, err := conn.ReadFrame()
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				return "", ctx.Err()
			}
			stealthRejectJitter(ctx)
			return "", err
		}
		remoteID, err := parseStealthHelloFrame(peerFrame, linkKey, now, replay)
		if err != nil {
			stealthRejectJitter(ctx)
			return "", err
		}
		respFrame, err := buildStealthHelloFrame(localRouteID, linkKey, now)
		if err != nil {
			return "", err
		}
		if err := conn.WriteFrame(respFrame); err != nil {
			if ctx != nil && ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", err
		}
		if stop != nil && !stop() {
			_ = conn.Close()
			return "", ctx.Err()
		}
		stop = nil
		return remoteID, nil
	}

	helloFrame, err := buildStealthHelloFrame(localRouteID, linkKey, now)
	if err != nil {
		return "", err
	}
	if err := conn.WriteFrame(helloFrame); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	peerFrame, err := conn.ReadFrame()
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	remoteID, err := parseStealthHelloFrame(peerFrame, linkKey, now, replay)
	if err != nil {
		return "", err
	}
	if stop != nil && !stop() {
		_ = conn.Close()
		return "", ctx.Err()
	}
	stop = nil
	return remoteID, nil
}
