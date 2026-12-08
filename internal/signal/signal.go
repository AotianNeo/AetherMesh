package signal

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	wcrypto "aethermesh/internal/crypto"
	"github.com/google/uuid"
)

// Message is the plaintext signaling message exchanged between peers
// after AES-256-GCM decryption.
type Message struct {
	SessionID     string   `json:"session_id"`
	Role          string   `json:"role"`                // "client", "host", or "mesh"
	FromNode      string   `json:"from_node,omitempty"` // Mesh source NodeID
	ToNode        string   `json:"to_node,omitempty"`   // Mesh destination NodeID (empty for broadcast announce)
	Type          string   `json:"type"`                // "offer", "answer", "candidates", or "announce"
	SDP           string   `json:"sdp,omitempty"`
	Candidates    []string `json:"candidates,omitempty"`
	Neighbors     []string `json:"neighbors,omitempty"` // Advertised direct neighbors for Mesh routing
	OS            string   `json:"os,omitempty"`
	Arch          string   `json:"arch,omitempty"`
	IsAdmin       bool     `json:"is_admin,omitempty"`
	CanRelay      bool     `json:"can_relay,omitempty"`
	Hidden        bool     `json:"hidden,omitempty"`
	DirectAddrs   []string `json:"direct_addrs,omitempty"`
	VisionTCPPort int      `json:"visiontcp_port,omitempty"`
	EncMeta       string   `json:"enc_meta,omitempty"` // Encrypted LeaseSet metadata for zero-knowledge Mesh discovery
	Timestamp     int64    `json:"ts"`
}

// WirePacket is the opaque encrypted packet sent over untrusted signaling brokers.
type WirePacket struct {
	SenderID string `json:"sender_id"`
	Payload  string `json:"payload"`
}

// Channel is a bidirectional encrypted signaling channel for a specific room.
type Channel interface {
	Send(ctx context.Context, msg Message) error
	Receive() <-chan Message
	Close() error
}

// NetworkRefresher is optionally implemented by signaling channels that can
// rebind sockets and refresh bootstrap discovery immediately on network switches
// (e.g. mobile Wi-Fi <-> 5G handover).
type NetworkRefresher interface {
	RefreshNetwork()
}

// Options configures a signaling channel.
type Options struct {
	URL   string
	Room  string
	Token string
}

// Connect opens a decentralized, LAN, or in-process memory signaling channel based on the URL.
func Connect(ctx context.Context, opts Options) (Channel, error) {
	if opts.URL == "" {
		return nil, errors.New("signal URL is empty")
	}
	if opts.Room == "" || opts.Token == "" {
		return nil, errors.New("room and token are required")
	}
	lower := strings.ToLower(opts.URL)
	if strings.HasPrefix(lower, "lan://") {
		return connectLAN(ctx, opts)
	}
	if strings.HasPrefix(lower, "dht://") {
		return connectDHT(ctx, opts)
	}
	if strings.HasPrefix(lower, "mem://") {
		return connectMem(ctx, opts)
	}
	return nil, fmt.Errorf("unsupported signal URL scheme: %s", opts.URL)
}

const (
	signalSkewWindowSeconds = 180
	signalReplayTTL         = 360 * time.Second
	signalReplayMaxItems    = 2048
)

type codec struct {
	senderID string
	topic    string
	key      []byte

	replayMu sync.Mutex
	seen     map[[16]byte]time.Time
}

func newCodec(room, token string) (*codec, error) {
	key, err := wcrypto.DeriveKey(room, token)
	if err != nil {
		return nil, err
	}
	return &codec{
		senderID: uuid.NewString(),
		topic:    wcrypto.TopicHash(room, token),
		key:      key,
		seen:     make(map[[16]byte]time.Time),
	}, nil
}

func (c *codec) encode(msg Message) ([]byte, error) {
	if msg.Timestamp == 0 {
		msg.Timestamp = time.Now().Unix()
	}
	plain, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	enc, err := wcrypto.Encrypt(c.key, plain, []byte(c.topic))
	if err != nil {
		return nil, err
	}
	pkt := WirePacket{
		SenderID: c.senderID,
		Payload:  enc,
	}
	return json.Marshal(pkt)
}

func (c *codec) decode(raw []byte) (Message, bool, error) {
	var pkt WirePacket
	if err := json.Unmarshal(raw, &pkt); err != nil {
		return Message{}, false, err
	}
	if pkt.SenderID == c.senderID {
		return Message{}, false, nil
	}
	plain, err := wcrypto.Decrypt(c.key, pkt.Payload, []byte(c.topic))
	if err != nil {
		return Message{}, false, err
	}
	var msg Message
	if err := json.Unmarshal(plain, &msg); err != nil {
		return Message{}, false, err
	}
	// Reject stale signaling packets older than 180s or missing timestamp to prevent replay.
	now := time.Now()
	if msg.Timestamp <= 0 || math.Abs(float64(now.Unix()-msg.Timestamp)) > signalSkewWindowSeconds {
		return Message{}, false, nil
	}
	if !c.markCiphertextFresh(pkt.Payload, now) {
		return Message{}, false, nil
	}
	return msg, true, nil
}

func (c *codec) markCiphertextFresh(payload string, now time.Time) bool {
	sum := sha256.Sum256([]byte(payload))
	var tag [16]byte
	copy(tag[:], sum[:16])

	c.replayMu.Lock()
	defer c.replayMu.Unlock()
	if c.seen == nil {
		c.seen = make(map[[16]byte]time.Time)
	}
	if ts, exists := c.seen[tag]; exists && now.Sub(ts) <= signalReplayTTL {
		return false
	}
	if len(c.seen) >= signalReplayMaxItems {
		for k, ts := range c.seen {
			if now.Sub(ts) > signalReplayTTL {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= signalReplayMaxItems {
			evicted := 0
			for k := range c.seen {
				delete(c.seen, k)
				evicted++
				if evicted >= signalReplayMaxItems/2 {
					break
				}
			}
		}
	}
	c.seen[tag] = now
	return true
}
